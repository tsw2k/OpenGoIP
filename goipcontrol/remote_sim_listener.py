"""Protected Remote SIM device registration. Card traffic has a separate admission path."""

import asyncio
from contextlib import AsyncExitStack
from dataclasses import dataclass, field, replace
from datetime import datetime
from errno import ETIMEDOUT
from functools import partial
from ipaddress import IPv4Address
import hmac
import logging
import socket
import struct

from cryptography.exceptions import InvalidTag
from psycopg import Error as DatabaseError
from psycopg_pool import ConnectionPool
from goipcore.card_transport import ATR
from goipcore import sim_transport as wire
from portal.db import uid

from .database import CONNECTION_OPTIONS, Connection, require_current_schema
from .device_networks import DeviceNetworks
from .gateway_registration import wrapping_key
from . import device_connections, device_identity, native_sim_relay, native_simbank, remote_sim_registration as records


LOG = logging.getLogger(__name__)
CONNECTION_LIMIT = 256
FRAME_REJECTION_LIMIT = 3
FIRST_REGISTRATION_SECONDS = 5
# Startup reports can precede the SMBT32's next 20-second A1.
BANK_STARTUP_REGISTRATION_SECONDS = 25
# GHSFVT sends A1 every 20 seconds. Allow a missed A1 and time for the next one.
GATEWAY_TCP_IDLE_SECONDS = 60
MAX_PACKET = wire.MAX_FRAME - 4
PLAIN_TCP_CARD_GAP = 0.020
PLAIN_TCP_REPORT_GAP = 0.100
PLAIN_TCP_PARTIAL_HEADER_GAP = 0.250
MODULE_PATH_REQUESTS = {50: 'card_reset_pending', 200: 'peer_type_pending'}
MODULE_REPORTS = {**dict.fromkeys(wire.MODULE_TEXT_REPORTS, 'gateway_diagnostic'), wire.MODULE_SMS_ID: 'gateway_sms_id'}
BANK_STATE_REPORTS = {
    10: 'bank_sim_change_report', 11: 'bank_sim_unavailable_report', 93: 'bank_enable_report',
    76: 'bank_imsi_report', 77: 'bank_iccid_report',
}
ADMITTED_COMMANDS = (*wire.REGISTER, *wire.BANK_REPORTS, *wire.MODULE_STATE, *MODULE_PATH_REQUESTS, *wire.MODULE_TEXT_REPORTS)
MATCHING_SOURCE = records.ENABLED_ENDPOINTS + 'AND (c.source_ip=? OR c.source_ip IS NULL) AND c.transport=?'


@dataclass(frozen=True)
class PlainIdentity:
    wire_id: int
    role: int
    password: bytes = field(repr=False)


@dataclass(frozen=True)
class Admitted:
    reply: bytes | None
    generation: str
    cipher: bytes = field(repr=False)
    wire_id: int
    role: int
    password: bytes = field(repr=False)
    frame: wire.SignedFrame = field(repr=False)
    device_id: str
    ordinal: int
    registered_at: datetime | None = None
    smbt32: bool = False


@dataclass(frozen=True)
class Rejected:
    reason: str
    wire_id: int | None = None
    role: int | None = None
    command: int | None = None


def reject(reason, normalized=b''):
    if len(normalized) >= wire.HEADER.size:
        magic, wire_id, command, role, _ = wire.HEADER.unpack_from(normalized)
        if magic == wire.DEVICE_MAGIC:
            return Rejected(reason, wire_id, role, command)
    return Rejected(reason)


def supports_command(transport, command):
    return command in ADMITTED_COMMANDS or (
        transport in native_sim_relay.TCP_MODES and command in wire.RELAY_COMMANDS
    )


def normalize(packet, transport, cipher=b''):
    if transport == 'tcp_rc4':
        decoder = wire.EncryptedFrames(cipher, max_frame=MAX_PACKET + 4)
        frames = decoder.feed(packet)
        decoder.eof()
        if len(frames) != 1:
            raise ValueError('Expected one encrypted SIM registration')
        return frames[0]
    return wire.udp_frame(packet, transport, cipher) if transport == 'udp_rc4' else packet


def startup_credentials(db, source, transport):
    # Each configured device uses one transport key for all of its lines or slots.
    return db.execute('SELECT DISTINCT ON (device_id) * FROM (' + MATCHING_SOURCE +
                      ') AS candidates ORDER BY device_id,ordinal', (source, transport)).fetchall()


def accepted(db, frame, entry, password, cipher, transport, generation, peer, connection_id, established,
             startup_identities):
    def failure(reason):
        return Rejected(reason, frame.wire_id, frame.source_role, frame.command)

    if (frame.source_role, frame.wire_id) != (entry['role'], entry['wire_id']):
        return failure('endpoint_mismatch')
    if not supports_command(transport, frame.command):
        return failure('unsupported_message')
    if generation and entry['generation'] != generation:
        return failure('endpoint_mismatch')
    if not frame.authentic(password):
        return failure('signature_mismatch')
    registration = frame.command in wire.REGISTER
    path_request = MODULE_PATH_REQUESTS.get(frame.command)
    observation = wire.MODULE_STATE.get(frame.command) or MODULE_REPORTS.get(frame.command)
    # A bank can send its startup ATR before A1 and before its identity reports.
    early_card_data = (frame.command == 0 and frame.source_role == wire.BANK
                       and transport.startswith('tcp') and not established)
    if early_card_data:
        observation = 'bank_startup_data_observed'
    early_module_report = frame.source_role == wire.MODULE and observation is not None
    registered_at = None
    smbt32 = False
    with db.write_transaction():
        current = db.execute(records.ENABLED_ENDPOINTS + 'AND c.generation=?', (entry['generation'],)).fetchone()
        if not current:
            return failure('endpoint_mismatch')
        tcp_line = frame.source_role == wire.MODULE and connection_id is not None
        if tcp_line and established and current['tcp_connection_id'] != connection_id:
            return failure('stale_connection')
        if path_request or observation or frame.command in wire.RELAY_COMMANDS:
            if (transport.startswith('tcp') and not (established or early_card_data or early_module_report)) or (
                transport.startswith('udp') and not db.execute(
                    "SELECT 1 FROM remote_sim_credentials WHERE generation=? AND last_seen>clock_timestamp()-interval '120 seconds'",
                    (entry['generation'],),
                ).fetchone()
            ):
                return failure('registration_required')
            if observation or (path_request and transport not in native_sim_relay.TCP_MODES):
                device_connections.write(
                    db, 'sim', transport, 'pending' if path_request else 'observed', peer,
                    entry['device_id'], entry['ordinal'], reason=path_request or observation,
                    wire_id=frame.wire_id, role=frame.source_role, command=frame.command,
                    payload_bytes=len(frame.payload),
                )
            if frame.command == wire.MODULE_IMEI and (established or transport.startswith('udp')):
                device_identity.save_imei(db, entry['device_id'], entry['ordinal'], 'sim',
                                          entry['generation'], frame.payload.decode('ascii', errors='replace'))
        if frame.source_role == wire.BANK and not native_simbank.record(
            db, entry, frame, peer, connection_id, established, startup_identities,
        ):
            return failure('stale_connection')
        if frame.source_role == wire.BANK and (bank_report := BANK_STATE_REPORTS.get(frame.command)):
            device_connections.write(db, 'sim', transport, 'observed', peer, entry['device_id'], entry['ordinal'],
                                     reason=bank_report, wire_id=frame.wire_id, role=frame.source_role,
                                     command=frame.command, payload_bytes=len(frame.payload))
        if registration:
            seen = db.execute(
                'UPDATE remote_sim_credentials SET last_seen=clock_timestamp(),last_command=?,tcp_connection_id=? '
                'WHERE generation=? RETURNING last_seen', (frame.command, connection_id if tcp_line else None,
                                                           entry['generation']),
            ).fetchone()['last_seen']
            if connection_id is not None and not established:
                registered_at = seen
                if frame.source_role == wire.BANK:
                    smbt32 = db.execute(
                        'SELECT 1 FROM devices d LEFT JOIN device_setup s ON s.device_id=d.id WHERE d.id=? AND ('
                        "s.profile='smbt32' OR upper(d.model) IN ('SMBT32','SMB32TVS') "
                        "OR starts_with(upper(d.firmware),'SMBT32-') "
                        "OR upper(COALESCE(NULLIF(d.serial,''),d.name)) ~ '^SMB32TVS[0-9]+$')", (entry['device_id'],),
                    ).fetchone() is not None
            device_connections.write(db, 'sim', transport, 'accepted', peer, entry['device_id'], entry['ordinal'],
                                     wire_id=frame.wire_id, role=frame.source_role, command=frame.command,
                                     payload_bytes=len(frame.payload))
    reply = None
    if registration:
        reply = (wire.encode_transport(frame.encode(), transport, cipher)
                 if transport.endswith('_rc4') else frame.encode())
    return Admitted(reply, entry['generation'], cipher, frame.wire_id, frame.source_role, password,
                    frame, entry['device_id'], entry['ordinal'], registered_at, smbt32)


def register(settings, key, packet, source, transport, generation=None, *, port=None,
             connection_id=None, established=False, startup_identities=None, connect=Connection):
    peer = (source, port)
    offset = 4 if transport == 'tcp_rc4' else 0
    if not records.SIGNED_LENGTH + offset <= len(packet) <= MAX_PACKET + offset:
        return reject('invalid_frame', packet)
    with connect(settings) as db:
        if not transport.endswith('_rc4'):
            try:
                frame = wire.SignedFrame.decode(packet)
            except ValueError:
                metadata = reject('invalid_frame', packet)
                if metadata.command is not None and not supports_command(transport, metadata.command):
                    return reject('unsupported_message', packet)
                return metadata
            if not supports_command(transport, frame.command):
                return reject('unsupported_message', packet)
            entry = db.execute(
                records.ENABLED_ENDPOINTS + 'AND c.role=? AND c.wire_id=?', (frame.source_role, frame.wire_id),
            ).fetchone()
            if entry is None:
                return reject('unknown_endpoint', packet)
            if entry['transport'] != transport:
                return reject('transport_mismatch', packet)
            if entry['source_ip'] is not None and entry['source_ip'] != source:
                return reject('source_mismatch', packet)
            try:
                password, cipher = records.decrypt(key, entry)
            except InvalidTag:
                return reject('credential_unavailable', packet)
            return accepted(db, frame, entry, password, cipher, transport, generation, peer,
                            connection_id, established, startup_identities)

        if generation is not None:
            entries = db.execute(MATCHING_SOURCE + ' AND c.generation=?', (source, transport, generation)).fetchall()
        else:
            entries = startup_credentials(db, source, transport)
        failure = reject('encrypted_frame')
        for candidate in entries:
            try:
                password, cipher = records.decrypt(key, candidate)
                frame = wire.SignedFrame.decode(normalize(packet, transport, cipher))
                entry = candidate
                if generation is None and (frame.source_role, frame.wire_id) != (candidate['role'], candidate['wire_id']):
                    entry = db.execute(
                        MATCHING_SOURCE + ' AND c.device_id=? AND c.role=? AND c.wire_id=?',
                        (source, transport, candidate['device_id'], frame.source_role, frame.wire_id),
                    ).fetchone()
                    if entry is None:
                        if failure.reason == 'encrypted_frame':
                            failure = Rejected('unknown_endpoint', frame.wire_id, frame.source_role, frame.command)
                        continue
                    password, entry_cipher = records.decrypt(key, entry)
                    if entry_cipher != cipher:
                        continue
                result = accepted(db, frame, entry, password, cipher, transport, generation, peer,
                                  connection_id, established, startup_identities)
                if isinstance(result, Admitted):
                    return result
                failure = result
            except (ValueError, InvalidTag):
                continue
    return failure


async def read_encrypted_packet(reader, cipher, *, established=False):
    first = await reader.readexactly(1) if established else b''
    async with asyncio.timeout(FIRST_REGISTRATION_SECONDS if established else None):
        prefix = first + await reader.readexactly(8 - len(first))
        size = wire.encrypted_frame_size(prefix, cipher, MAX_PACKET + 4)
        return prefix + await reader.readexactly(size - len(prefix))


def startup_packet_size(settings, key, source, prefix, connect=Connection):
    sizes = set()
    with connect(settings) as db:
        for entry in startup_credentials(db, source, 'tcp_rc4'):
            try:
                _, cipher = records.decrypt(key, entry)
                size = wire.encrypted_frame_size(prefix, cipher, MAX_PACKET + 4)
            except (ValueError, InvalidTag):
                continue
            if size >= records.SIGNED_LENGTH + 4:
                sizes.add(size)
    return sizes.pop() if len(sizes) == 1 else None


async def read_encrypted_startup(reader, settings, key, source, connect=Connection):
    prefix = await reader.readexactly(8)
    size = await asyncio.to_thread(startup_packet_size, settings, key, source, prefix, connect)
    if size is None:
        return None
    return prefix + await reader.readexactly(size - len(prefix))


def authenticated_header(header, session):
    magic, endpoint, command, role, sequence = wire.HEADER.unpack_from(header)
    return (magic == wire.DEVICE_MAGIC and endpoint == session.wire_id and role == session.role
            and role in wire.SIGNED_ROLES.get(command, ()) and supports_command('tcp', command)
            and hmac.compare_digest(header[wire.HEADER.size:], wire.signature(session.password, sequence, endpoint)))


def plain_startup_identity(settings, key, source, header, connect=Connection):
    # Authenticate the header before consuming a variable-length startup body.
    magic, wire_id, _, role, _ = wire.HEADER.unpack_from(header)
    if magic != wire.DEVICE_MAGIC or wire_id == 0:
        return None
    try:
        with connect(settings) as db:
            entry = db.execute(MATCHING_SOURCE + ' AND c.role=? AND c.wire_id=?',
                               (source, 'tcp', role, wire_id)).fetchone()
        if entry:
            password, _ = records.decrypt(key, entry)
            identity = PlainIdentity(wire_id, role, password)
            if authenticated_header(header, identity):
                return identity
    except (ValueError, InvalidTag):
        pass
    return None


def established_frame(packet, mode, admitted):
    try:
        raw = normalize(packet, mode, admitted.cipher)
    except (ValueError, InvalidTag):
        return reject('invalid_frame')
    try:
        frame = wire.SignedFrame.decode(raw)
    except ValueError:
        return reject('invalid_frame', raw)
    if (frame.wire_id, frame.source_role) != (admitted.wire_id, admitted.role):
        return reject('endpoint_mismatch', raw)
    if not frame.authentic(admitted.password):
        return reject('signature_mismatch', raw)
    return frame


def keep_socket_alive(writer):
    sock = writer.get_extra_info('socket')
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
    for option, value in (('TCP_KEEPIDLE', 45), ('TCP_KEEPINTVL', 15), ('TCP_KEEPCNT', 3)):
        if (setting := getattr(socket, option, None)) is not None:
            sock.setsockopt(socket.IPPROTO_TCP, setting, value)


class PlainTcpPackets:
    """Read fixed layouts and the bounded legacy SIM data and text reports."""

    def __init__(self, reader):
        self.reader = reader
        self.pending = bytearray()
        self.command = None
        self.bad_header = None

    def take(self, size):
        value = bytes(self.pending[:size])
        del self.pending[:size]
        return value

    async def exact(self, size):
        prefix = self.take(size)
        try:
            return prefix + await self.reader.readexactly(size - len(prefix))
        except asyncio.IncompleteReadError as error:
            raise asyncio.IncompleteReadError(prefix + error.partial, size) from error

    async def read(self, session, startup_identity, *, established=False, expecting_bank_atr, get_response_size=None):
        self.command = None
        self.bad_header = None
        first = await self.exact(1) if established or session is not None else b''
        async with asyncio.timeout(FIRST_REGISTRATION_SECONDS if first else None):
            try:
                header = first + await self.exact(records.SIGNED_LENGTH - len(first))
            except asyncio.IncompleteReadError as error:
                if first:
                    raise asyncio.IncompleteReadError(first + error.partial, records.SIGNED_LENGTH) from error
                raise
            _, _, command, role, _ = wire.HEADER.unpack_from(header)
            if not session and ((role == wire.MODULE and command in wire.MODULE_TEXT_REPORTS)
                                or (role == wire.BANK and command in (0, 77))):
                session = await startup_identity(header)
                if session is None:
                    # The normal registration path records the authentication rejection from this header.
                    return header
            if session:
                if not authenticated_header(header, session):
                    if established:
                        self.bad_header = header
                    return header
                self.command = command
            try:
                if self.command == 77:
                    return header + await self.iccid_body(session)
                if self.command in (0, *wire.MODULE_TEXT_REPORTS):
                    bank_atr = command == 0 and role == wire.BANK and (not established or expecting_bank_atr())
                    read_size = get_response_size() if command == 0 and role == wire.BANK and get_response_size else None
                    return header + await self.variable_body(session, command, bank_atr=bank_atr, read_size=read_size)
                size = wire.BANK_TEXT_LENGTHS.get(command, (0,))[0] if role == wire.BANK else 0
                return header + await self.exact(size)
            except asyncio.IncompleteReadError as error:
                # EOF after the header still leaves an incomplete frame.
                expected = len(header) + error.expected if error.expected is not None else None
                raise asyncio.IncompleteReadError(header + error.partial, expected) from error

    async def recover_header(self, session, deadline):
        # A corrupt header cannot supply the payload length. Discard its bytes
        # only when the next complete header authenticates on this same socket.
        width = records.SIGNED_LENGTH
        limit = wire.LEGACY_TCP_MAX_FRAME - 1
        marker = struct.pack('<II', wire.DEVICE_MAGIC, session.wire_id)
        self.pending[:0] = self.bad_header[1:]
        frame_deadline = min(deadline, asyncio.get_running_loop().time() + FIRST_REGISTRATION_SECONDS)
        try:
            async with asyncio.timeout_at(frame_deadline):
                while True:
                    index = self.pending.find(marker)
                    while 0 <= index < limit and index + width <= len(self.pending):
                        if authenticated_header(bytes(self.pending[index:index + width]), session):
                            del self.pending[:index]
                            return True
                        index = self.pending.find(marker, index + 1)
                    remaining = limit + width - 1 - len(self.pending)
                    if remaining <= 0 or not (chunk := await self.reader.read(remaining)):
                        return False
                    self.pending.extend(chunk)
        except TimeoutError as error:
            if error.errno == ETIMEDOUT:
                raise
            return False

    async def iccid_body(self, session):
        lengths = wire.BANK_TEXT_LENGTHS[77]
        body = bytearray(await self.exact(lengths[0]))
        gap = asyncio.timeout(PLAIN_TCP_PARTIAL_HEADER_GAP)
        try:
            async with gap:
                while len(body) < lengths[-1]:
                    next_byte = await self.exact(1)
                    if next_byte[0] not in wire.HEX_DIGITS:
                        break
                    body.extend(next_byte)
                else:
                    return bytes(body)
        except TimeoutError:
            if gap.expired():
                return bytes(body)
            raise
        except asyncio.IncompleteReadError:
            return bytes(body)
        if next_byte != struct.pack('<I', wire.DEVICE_MAGIC)[:1]:
            raise ValueError('Invalid plain TCP ICCID boundary')
        # Preserve the following signed frame, even when its header arrives in parts.
        following = next_byte + await self.exact(records.SIGNED_LENGTH - 1)
        if not authenticated_header(following, session):
            raise ValueError('Invalid header following a plain TCP ICCID')
        self.pending[:0] = following
        return bytes(body)

    async def variable_body(self, session, command, *, bank_atr, read_size=None):
        marker = struct.pack('<II', wire.DEVICE_MAGIC, session.wire_id)
        width = records.SIGNED_LENGTH
        card = command == 0
        limit = wire.LEGACY_TCP_MAX_FRAME - width if card else wire.MAX_MODULE_LOG
        while True:
            index = self.pending.find(marker)
            incomplete_header = False
            while 0 <= index <= limit:
                candidate = bytes(self.pending[index:index + width])
                if len(candidate) < width:
                    incomplete_header = True
                    break
                if authenticated_header(candidate, session):
                    # Preserve the next header even if this A0 had no payload.
                    return self.take(index)
                index = self.pending.find(marker, index + 1)
            room = limit + width - len(self.pending)
            if room <= 0:
                raise ValueError('Plain TCP variable frame exceeds the compatibility limit')
            atr_pending = False
            if bank_atr and self.pending[:1] == b'\x3b':
                try:
                    layout = ATR.layout(self.pending)
                    atr_pending = layout is None or len(self.pending) < layout[0]
                    if not atr_pending:
                        length = layout[0]
                        ATR.parse(self.pending[:length])
                        tail = self.pending[length:]
                        if len(tail) < width and tail.startswith(marker[:len(tail)]):
                            # The ATR length gives the boundary even when the next signed header is split.
                            return self.take(length)
                except ValueError:
                    pass
            read_pending = False
            # Keep a partial Long Command block after the C0 procedure byte.
            if read_size and len(self.pending) > 1 and self.pending[0] == 0xC0:
                read_pending = len(self.pending) < read_size
                if not read_pending:
                    tail = self.pending[read_size:]
                    sw1 = self.pending[read_size - 2]
                    if sw1 != 0x60 and sw1 >> 4 in (6, 9) and marker.startswith(tail):
                        return self.take(read_size)
            # Plain firmware omits lengths. Prefer authenticated headers between frames.
            # A lone variable-length frame uses a receive gap.
            if not incomplete_header:
                # The full magic can precede a split endpoint ID. Keep it
                # until the signed header arrives or the frame deadline expires.
                incomplete_header = any(self.pending.endswith(marker[:size])
                                        for size in range(4, len(marker)))
            gap = PLAIN_TCP_CARD_GAP if card else PLAIN_TCP_REPORT_GAP
            waiting = atr_pending or incomplete_header or read_pending or (card and not self.pending)
            timeout = FIRST_REGISTRATION_SECONDS if waiting else gap
            if not waiting and any(
                self.pending.endswith(marker[:size]) for size in range(1, 4)
            ):
                # A following header can split inside the magic or endpoint ID.
                timeout = max(timeout, PLAIN_TCP_PARTIAL_HEADER_GAP)
            receive_deadline = asyncio.timeout(timeout)
            try:
                async with receive_deadline:
                    chunk = await self.reader.read(room)
            except TimeoutError:
                if receive_deadline.expired() and not waiting and len(self.pending) <= limit:
                    return self.take(len(self.pending))
                raise
            if not chunk:
                if not card and not incomplete_header and len(self.pending) <= limit:
                    return self.take(len(self.pending))
                raise asyncio.IncompleteReadError(bytes(self.pending), None)
            self.pending.extend(chunk)


class SimDatagrams(asyncio.DatagramProtocol):
    def __init__(self, settings, key, allowed, mode, *, connect=Connection):
        self.settings = settings
        self.key = key
        self.allowed = allowed
        self.mode = mode
        self.connect = connect
        self.queue = asyncio.Queue(maxsize=64)

    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, packet, peer):
        if (records.SIGNED_LENGTH <= len(packet) <= MAX_PACKET
                and IPv4Address(peer[0]) in self.allowed and not self.queue.full()):
            self.queue.put_nowait((packet, peer))

    async def run(self):
        while True:
            packet, peer = await self.queue.get()
            try:
                try:
                    result = await asyncio.to_thread(register, self.settings, self.key, packet, peer[0], self.mode,
                                                     port=peer[1], connect=self.connect)
                except (ValueError, InvalidTag):
                    result = reject('invalid_frame')
                if isinstance(result, Rejected):
                    await asyncio.to_thread(device_connections.rejected, self.settings, 'sim', self.mode, peer,
                                            reason=result.reason, wire_id=result.wire_id,
                                            role=result.role, command=result.command)
                elif result.reply is not None:
                    self.transport.sendto(result.reply, peer)
            except Exception:
                LOG.error('Remote SIM UDP registration processing failed')


class SimConnections:
    def __init__(self, settings, key, allowed, *, connect=Connection):
        self.settings = settings
        self.key = key
        self.allowed = allowed
        self.clients = 0
        self.connect = connect
        self.relay = native_sim_relay.NativeRelay(settings, connect=connect)
        self.writers = set()

    async def handle(self, reader, writer, mode):
        peer = writer.get_extra_info('peername')
        if not peer or IPv4Address(peer[0]) not in self.allowed or self.clients >= CONNECTION_LIMIT:
            writer.close()
            return
        self.clients += 1
        self.writers.add(writer)
        admitted = None
        connection_id = uid()
        established = False
        startup_identities = {}
        bank_registration_until = None
        loop = asyncio.get_running_loop()
        relay_session = None
        bank_update = None
        rejections = 0
        close_reason = 'gateway_sim_disconnected'
        plaintext = PlainTcpPackets(reader) if mode == 'tcp' else None

        async def startup_identity(header):
            return await asyncio.to_thread(plain_startup_identity, self.settings, self.key, peer[0], header,
                                           self.connect)

        def expecting_bank_atr():
            return self.relay.expects_bank_atr(relay_session)

        def get_response_size():
            return self.relay.bank_get_response_size(relay_session)

        try:
            while True:
                generation = admitted.generation if admitted else None
                idle_seconds = FIRST_REGISTRATION_SECONDS
                gateway_registered = relay_session is not None and relay_session.role == wire.MODULE
                if relay_session is not None:
                    idle_seconds = (GATEWAY_TCP_IDLE_SECONDS if gateway_registered
                                    else native_sim_relay.BANK_TCP_IDLE_SECONDS)
                elif bank_registration_until is not None:
                    idle_seconds = max(0, bank_registration_until - loop.time())
                deadline = asyncio.timeout(idle_seconds)
                packet = None
                try:
                    async with deadline:
                        if plaintext:
                            packet = await plaintext.read(admitted, startup_identity, established=established,
                                                          expecting_bank_atr=expecting_bank_atr,
                                                          get_response_size=get_response_size)
                        elif admitted:
                            packet = await read_encrypted_packet(reader, admitted.cipher, established=True)
                        else:
                            packet = await read_encrypted_startup(reader, self.settings, self.key, peer[0],
                                                                  self.connect)
                    frame = None
                    if packet is not None and relay_session is not None:
                        frame = established_frame(packet, mode, admitted)
                        if (isinstance(frame, wire.SignedFrame) and frame.source_role == wire.BANK
                                and frame.command not in wire.REGISTER):
                            relay_session.idle_binding = None
                    if packet is None:
                        result = reject('encrypted_frame')
                    elif isinstance(frame, Rejected):
                        result = frame
                    elif frame is not None and frame.command == 1 and self.relay.keepalive(relay_session, frame, peer):
                        rejections = 0
                        continue
                    elif (frame is not None and frame.command in wire.RELAY_COMMANDS
                          and (self.relay.physical_route(relay_session) or self.relay.leg_of(relay_session))):
                        # A card frame of a live route, local or a card leg, takes no database round trip.
                        result = replace(admitted, reply=None, frame=frame)
                    else:
                        if frame is not None and frame.command in (11, 93, *wire.BANK_TEXT_LENGTHS):
                            bank_update = relay_session.bank_update = asyncio.Event()
                            if route := self.relay.physical_route(relay_session):
                                route.authorized_until = -loop.time()
                        result = await asyncio.to_thread(
                            register, self.settings, self.key, packet, peer[0], mode, generation, port=peer[1],
                            connection_id=connection_id, established=established, startup_identities=startup_identities,
                            connect=self.connect,
                        )
                except asyncio.IncompleteReadError as error:
                    if established and not error.partial:
                        return
                    result = reject('incomplete_frame')
                except TimeoutError as error:
                    if error.errno == ETIMEDOUT:
                        raise
                    if relay_session is not None and deadline.expired():
                        if gateway_registered:
                            close_reason = 'gateway_sim_idle_timeout'
                        else:
                            close_reason = native_sim_relay.BANK_SLOT_IDLE_TIMEOUT
                        self.relay.expire_tcp_socket(relay_session)
                        return
                    if not established and bank_registration_until is not None and deadline.expired():
                        await asyncio.to_thread(device_connections.rejected, self.settings, 'sim', mode, peer,
                                                reason='bank_registration_timeout', wire_id=admitted.wire_id,
                                                role=admitted.role)
                        return
                    reason = 'tcp_frame_timeout' if established else 'incomplete_frame'
                    if established and plaintext and plaintext.command is None:
                        reason = 'tcp_header_timeout'
                    result = reject(reason)
                except (ValueError, InvalidTag):
                    result = reject('invalid_frame')
                if isinstance(result, Rejected):
                    if established:
                        rejections += 1
                        command = plaintext.command if plaintext else None
                        if plaintext is not None and rejections < FRAME_REJECTION_LIMIT:
                            complete = packet is not None and command is not None
                            if plaintext.bad_header is not None and result.reason != 'endpoint_mismatch':
                                complete = await plaintext.recover_header(admitted, deadline.when())
                            if complete and result.reason in ('invalid_frame', 'signature_mismatch', 'unsupported_message'):
                                self.relay.note_event(relay_session, peer, command, None, result.reason, result='rejected')
                                continue
                        try:
                            await asyncio.to_thread(self.record_tcp_rejection, relay_session, peer, result, command)
                        except DatabaseError:
                            LOG.warning('Remote SIM rejected frame observation failed for endpoint %s',
                                        relay_session.wire_id)
                        if (plaintext is None and packet is not None and rejections < FRAME_REJECTION_LIMIT
                                and result.reason in ('invalid_frame', 'signature_mismatch', 'unsupported_message')):
                            continue
                    else:
                        await asyncio.to_thread(device_connections.rejected, self.settings, 'sim', mode, peer,
                                                reason=result.reason, wire_id=result.wire_id,
                                                role=result.role, command=result.command)
                    close_reason = 'gateway_sim_frame_rejected'
                    return
                rejections = 0
                admitted = result
                if relay_session is not None and relay_session.role == wire.BANK and admitted.frame.command in (1, 11):
                    relay_session.bank_requires_registration = admitted.frame.command == 11
                if admitted.reply is not None:
                    established = True
                    startup_identities.clear()
                    initializing_bank = False
                    if relay_session is None:
                        relay_session = native_sim_relay.Session(
                            connection_id, admitted.generation, admitted.wire_id, admitted.role,
                            admitted.device_id, admitted.ordinal, mode, admitted.cipher, writer,
                            registered_at=admitted.registered_at, smbt32=admitted.smbt32,
                        )
                        keep_socket_alive(writer)
                        await self.relay.register(relay_session)
                        if admitted.smbt32:
                            # Scheduler enables a newly admitted bank slot before it echoes A1.
                            if not relay_session.send(wire.ControlFrame(admitted.wire_id, 92).encode()):
                                return
                            initializing_bank = True
                    relay_session.write(admitted.reply)
                    await asyncio.wait_for(writer.drain(), FIRST_REGISTRATION_SECONDS)
                    if initializing_bank:
                        await asyncio.to_thread(self.relay.control_event, relay_session, 92, 'bank_slot_enable_sent')
                elif not established and admitted.role == wire.BANK:
                    if bank_registration_until is None:
                        bank_registration_until = loop.time() + BANK_STARTUP_REGISTRATION_SECONDS
                    native_simbank.remember_startup_identity(startup_identities, admitted.frame)
                    if {'atr', 'iccid', 'imsi'} <= startup_identities.keys():
                        await asyncio.to_thread(self.observe_atr_before_registration, admitted, startup_identities)
                if relay_session is not None:
                    await self.relay.handle(relay_session, admitted.frame, peer)
                if bank_update is not None:
                    relay_session.bank_update = None
                    bank_update.set()
                    bank_update = None
        except TimeoutError as error:
            if error.errno == ETIMEDOUT:
                close_reason = native_sim_relay.TCP_TRANSPORT_TIMEOUT
        except ConnectionResetError:
            close_reason = native_sim_relay.TCP_PEER_RESET
        except (asyncio.IncompleteReadError, ConnectionError, ValueError, InvalidTag):
            pass
        except Exception:
            LOG.error('Remote SIM TCP registration processing failed')
        finally:
            self.clients -= 1
            self.writers.discard(writer)
            writer.close()
            if bank_update is not None:
                relay_session.bank_update = None
                bank_update.set()
            if relay_session is not None:
                await self.relay.disconnect(relay_session, peer, relay_session.disconnect_reason or close_reason)

    def record_tcp_rejection(self, session, peer, result, command):
        with self.connect(self.settings) as db:
            device_connections.write(db, 'sim', session.mode, 'rejected', peer, session.device_id, session.ordinal,
                                     reason=result.reason, wire_id=session.wire_id, role=session.role, command=command)

    def observe_atr_before_registration(self, admitted, identities):
        with self.connect(self.settings) as db, db.write_transaction():
            native_simbank.observe_atr_before_registration(db, admitted.generation, identities)


class NodeStopped(Exception):
    """The listener's Node Link node stopped on SIGTERM or SIGINT."""


async def listen(settings, host, network, node=None):
    """Accept Remote SIM devices on `host`. With `node`, a `node_card.NodeOptions` whose epoch is
    committed, the listener also runs this server's Node Link node: its bank slots serve the
    card legs of routes that other nodes own, and it forwards the routes it is transit node for."""
    host, allowed = str(IPv4Address(host)), DeviceNetworks(network)
    key = wrapping_key(settings)
    with Connection(settings) as db:
        require_current_schema(db)
    servers = []
    datagrams = []
    async with AsyncExitStack() as stack:
        pool = ConnectionPool(settings.database_url.get_secret_value(), kwargs=CONNECTION_OPTIONS,
                              min_size=1, max_size=8, open=True, name='remote-sim')
        stack.push_async_callback(asyncio.to_thread, pool.close)
        connect = partial(Connection, pool=pool)
        connections = SimConnections(settings, key, allowed, connect=connect)
        for mode, port in records.TRANSPORTS.items():
            if mode.startswith('tcp'):
                server = await asyncio.start_server(
                    lambda reader, writer, mode=mode: connections.handle(reader, writer, mode),
                    host, port, family=socket.AF_INET, start_serving=False,
                )
                await stack.enter_async_context(server)
                servers.append(server)
            else:
                listener = SimDatagrams(settings, key, allowed, mode, connect=connect)
                transport, _ = await asyncio.get_running_loop().create_datagram_endpoint(
                    lambda: listener, local_addr=(host, port), family=socket.AF_INET,
                )
                stack.callback(transport.close)
                datagrams.append(listener)
        await asyncio.to_thread(connections.relay.close_previous_sessions)
        for server in servers:
            await server.start_serving()
        LOG.info('Remote SIM device registration listeners are active')
        try:
            async with asyncio.TaskGroup() as tasks:
                tasks.create_task(connections.relay.maintenance())
                for listener in datagrams:
                    tasks.create_task(listener.run())
                if node is not None:
                    tasks.create_task(run_node(node, connections.relay))
        except* NodeStopped:
            # The servers wait for their connections when they close.
            for writer in list(connections.writers):
                writer.transport.abort()


async def run_node(options, relay):
    from .node_card import NodeRoutes
    from .node_transit import run, stop_on_signals

    routes = NodeRoutes(options.node, options.epoch, relay)
    await run(options.node, options.epoch, options.address, options.listen, options.authority, routes,
              stop_on_signals(), interval=options.interval, wireguard_peers=options.wireguard_peers,
              **options.timers)
    raise NodeStopped
