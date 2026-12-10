"""Carry an admitted SIM assignment over two authenticated TCP sessions."""

import asyncio
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
import logging
import socket
import struct
import sys
from time import monotonic

from psycopg import Error as DatabaseError

from goipcore import sim_transport as wire
from portal.db import uid

from . import card_diagnostics, device_connections, jobs, native_simbank, native_softsim, remote_sim_registration
from .database import Connection
from .simbank_observations import matches_card
from .softsim_lab import SoftSimError
from .softsim_secrets import VaultError


LOG = logging.getLogger(__name__)
TCP_MODES = ('tcp', 'tcp_rc4')
TCP_TRANSPORT_TIMEOUT = 'tcp_transport_timeout'
TCP_PEER_RESET = 'tcp_peer_reset'
BANK_SLOT_IDLE_TIMEOUT = 'bank_slot_idle_timeout'
ASSIGNMENT_RECONNECT = 'sim_assignment_reconnect'
TCP_ESTABLISHED = b'\x01'
BANK_TCP_IDLE_SECONDS = 35
BANK_RESPONSE_SILENCE_SECONDS = 35
BANK_RESET_REPEAT_GAP_SECONDS = 5
GET_RESPONSE_REPEAT_GAP_SECONDS = 2
GET_RESPONSE_CACHE_SECONDS = 2
ATTEMPT_SECONDS = 90
CARD_REPORT_SECONDS = 180
MAX_ASSIGNMENT_SECONDS = 300
MAX_SOFTSIM_STARTUP_ATTEMPTS = 3
ROUTE_CHECK_INTERVAL = 2
ROUTE_AUTHORIZATION_SECONDS = 10
ROUTE_HANDSHAKE_WAIT_SECONDS = 10
INTERRUPTED_EXCHANGE = (
    'route.closed_at IS NOT NULL '
    "AND job.kind='sim.bind' AND job.status='unknown' AND attempt.phase='unknown' "
    'AND (route.slot_id IS NOT NULL OR (route.card_started_at IS NULL '
    'AND (SELECT COUNT(*) FROM job_attempts prior WHERE prior.job_id=job.id '
    f'AND prior.dispatch_started_at IS NOT NULL)<{MAX_SOFTSIM_STARTUP_ATTEMPTS}))'
)
ACTIVE_ASSIGNMENT = (
    "(a.phase='dispatching' AND a.lease_until>clock_timestamp() "
    "OR (r.bank_session IS NOT NULL AND a.phase IN ('dispatching','unknown')))"
)
BUFFER_LIMIT = 32 * wire.MAX_FRAME
# The mode of a route's bank side that is a Node Link leg (`node_link_session`): it has no
# device on this node, so nothing is recorded for it here.
PEER_MODE = 'node_link'
KEEPALIVE_QUEUE_LIMIT = 512
ROUTE_DISCOVERY = (*wire.REGISTER, 10, *wire.BANK_TEXT_LENGTHS)
LIVE_PAIR = (
    "SELECT b.id,b.generation,b.desired_state,b.created_at::timestamptz AS requested_at,s.id AS sim_id,s.slot_id,s.iccid,s.imsi,"
    "m.wire_id AS line_wire,m.generation AS line_generation,m.tcp_connection_id AS line_session,"
    "n.wire_id AS bank_wire,n.generation AS bank_generation,"
    "ns.connection_id AS bank_session,ns.iccid AS bank_iccid,ns.imsi AS bank_imsi,"
    "b.line_id,d.capacity,d.firmware,m.data_format "
    "FROM bindings b JOIN lines l ON l.id=b.line_id JOIN devices d ON d.id=l.device_id AND d.enabled=1 "
    "JOIN sims s ON s.id=b.sim_id AND s.enabled=1 "
    "LEFT JOIN sim_sources src ON src.id=s.source_id "
    "JOIN slots p ON p.id=s.slot_id JOIN devices bank ON bank.id=p.device_id AND bank.enabled=1 "
    "LEFT JOIN device_profiles gp ON gp.id=d.profile_id LEFT JOIN device_profiles bp ON bp.id=bank.profile_id "
    f"JOIN remote_sim_credentials m ON m.device_id=d.id AND m.ordinal=l.ordinal AND m.role=2 AND {jobs.SIM_LINE_TCP} "
    f"{native_simbank.LIVE_SLOT_JOINS}"
    "WHERE b.desired_state='bound' AND ns.connection_id IS NOT NULL "
    "AND (s.source_id IS NULL OR (src.enabled=1 AND src.kind='dbl_sim_bank' AND src.device_id=bank.id)) "
    "AND gp.evidence_kind IS DISTINCT FROM 'synthetic' AND bp.evidence_kind IS DISTINCT FROM 'synthetic' "
    "AND d.group_id IS NOT DISTINCT FROM bank.group_id AND d.group_id IS NOT DISTINCT FROM s.group_id "
    "AND m.tcp_connection_id IS NOT NULL "
)
GHSFVT_SOFTSIM = (f"({jobs.ghsfvt_softsim_ready('m')} AND "
                  f'({jobs.SOFTSIM_BENCH_REQUEST} OR NOT {jobs.SOFTSIM_HARDWARE}))')
LIVE_SOFTSIM = (
    'SELECT b.id,b.generation,b.line_id,b.sim_id,p.template,p.revision,p.credential_version,p.mnc_length,'
    'm.wire_id AS line_wire,m.generation AS line_generation,m.tcp_connection_id AS line_session,m.data_format,d.firmware,'
    f"{jobs.ghsfvt_softsim_ready('m')} AS ghsfvt,"
    f'{GHSFVT_SOFTSIM} AS bench '
    'FROM bindings b JOIN lines l ON l.id=b.line_id JOIN devices d ON d.id=l.device_id AND d.enabled=1 '
    'LEFT JOIN device_profiles f ON f.id=d.profile_id '
    'JOIN sims s ON s.id=b.sim_id AND s.enabled=1 AND s.group_id IS NOT DISTINCT FROM d.group_id '
    'JOIN sim_sources src ON src.id=s.source_id AND src.enabled=1 '
    'JOIN softsim_profiles p ON p.sim_id=s.id AND p.source_id=src.id AND p.enabled AND p.removed_at IS NULL '
    f'JOIN remote_sim_credentials m ON m.device_id=d.id AND m.ordinal=l.ordinal AND m.role=2 AND {jobs.SIM_LINE_TCP} '
    f"WHERE b.desired_state='bound' AND ({jobs.SOFTSIM_HARDWARE} OR {GHSFVT_SOFTSIM}) "
    "AND m.tcp_connection_id IS NOT NULL "
)


@dataclass
class Session:
    connection_id: str
    generation: str
    wire_id: int
    role: int
    device_id: str
    ordinal: int
    mode: str
    cipher: bytes = field(repr=False)
    writer: asyncio.StreamWriter = field(repr=False)
    registered_at: datetime | None = None
    smbt32: bool = False
    disconnect_reason: str | None = None
    last_received_at: float = field(default_factory=monotonic, init=False)
    response_timeout: str | None = None
    reset_tcp_acknowledged: bool | None = None
    card_tcp_acknowledged: bool | None = None
    card_repeat_tcp_acknowledged: bool | None = None
    bytes_written: int = 0
    bank_reset_dispatched: bool = False
    notify_unbound: bool = False
    bank_update: asyncio.Event | None = field(default=None, repr=False)
    bank_requires_registration: bool = False
    idle_binding: tuple[str, int] | None = None
    discovery_task: asyncio.Task | None = field(default=None, repr=False)

    def write(self, data):
        self.writer.write(data)
        self.bytes_written += len(data)

    def tcp_acknowledged(self, end_offset):
        if sys.platform != 'linux':
            return None
        from fcntl import ioctl
        from termios import TIOCOUTQ

        conn = self.writer.get_extra_info('socket')
        if conn is None:
            return None
        buffered = self.writer.transport.get_write_buffer_size()
        try:
            queued, = struct.unpack('=i', ioctl(conn.fileno(), TIOCOUTQ, bytes(4)))
            if conn.getsockopt(socket.IPPROTO_TCP, socket.TCP_INFO, 1) != TCP_ESTABLISHED:
                return None
        except OSError:
            return None
        # TCP acknowledges a contiguous prefix. Later writes can remain
        # outstanding after the frame at end_offset has been acknowledged.
        return self.bytes_written - buffered - queued >= end_offset

    def send(self, *frames):
        if self.writer.is_closing() or self.writer.transport.get_write_buffer_size() >= BUFFER_LIMIT:
            self.writer.close()
            return False
        if self.mode == 'tcp_rc4':
            frames = tuple(wire.encode_transport(frame, self.mode, self.cipher) for frame in frames)
        elif any(len(frame) > wire.LEGACY_TCP_MAX_FRAME for frame in frames):
            self.writer.close()
            return False
        self.write(b''.join(frames))
        return True


@dataclass(frozen=True)
class PhysicalStartup:
    reset_at: datetime
    atr_at: datetime | None = None
    atr: bytes | None = field(default=None, repr=False)


@dataclass
class Route:
    binding_id: str
    generation: int
    line: Session
    bank: Session | None
    reset_sent: bool = False
    bank_data: bool = False
    card_request: bool = False
    card_started: bool = False
    card_response: bool = False
    bank_card_pending: bool = False
    pending_get_response: bytes | None = field(default=None, repr=False)
    get_response_sequence: int | None = None
    get_response_repeat_after: float | None = None
    completed_get_response: tuple[bytes, int, bytes, float] | None = field(default=None, repr=False)
    bank_wait_since: float | None = None
    bank_reset_since: float | None = None
    bank_reset_repeated: bool = False
    bank_reset_end: int | None = None
    bank_card_end: int | None = None
    bank_card_repeat_end: int | None = None
    peer_pending: bool = False
    restart_after_peer: bool = False
    bank_identity_fields: tuple[str, ...] = ()
    bank_refreshing: bool = False
    pending_atr: tuple[wire.SignedFrame, tuple[str, int]] | None = field(default=None, repr=False)
    local: native_softsim.LocalCard | None = field(default=None, repr=False)
    ghsfvt_long: bool = False
    authorized_until: float = 0
    revoked: bool = False
    startup: PhysicalStartup | None = field(default=None, repr=False)
    reset_task: asyncio.Task | None = field(default=None, repr=False)
    require_bank_atr: bool = False
    card_report: tuple[tuple[str, int], int, datetime] | None = field(default=None, repr=False)
    trace: card_diagnostics.Trace = field(default_factory=card_diagnostics.Trace, repr=False)
    # The Node Link leg that is the bank side (`node_owner.OwnedLeg`); its authorization and
    # its close come from the owner end, not from this node's database.
    remote: object = field(default=None, repr=False)

    def other(self, session):
        return self.bank if session is self.line else self.line


def slot_matches(pair):
    return matches_card(pair, pair['bank_iccid'], pair['bank_imsi'])


def needs_modem_restart(db, pair):
    if 'bank_wire' not in pair:
        return pair['ghsfvt']
    if pair['capacity'] != 1 or pair['data_format'] != 'long':
        return False
    if pair['firmware']:
        return pair['firmware'] == jobs.GHSFVT_BENCH_FIRMWARE
    return jobs.softsim_bench_confirmed(db, pair['line_id'])


def pending_job(db, binding_id):
    return db.execute(
        'SELECT id,status,NOT EXISTS (SELECT 1 FROM job_attempts a WHERE a.job_id=jobs.id '
        'AND a.dispatch_started_at IS NOT NULL) AS first_dispatch FROM jobs '
        "WHERE target_id=? AND kind='sim.bind' "
        "AND status IN ('waiting_adapter','queued') ORDER BY _row_order DESC LIMIT 1", (binding_id,),
    ).fetchone()


def end_route(db, binding_id, *, reason='The authenticated SIM path closed'):
    route = db.execute(
        'UPDATE native_sim_routes SET closed_at=clock_timestamp() WHERE binding_id=? AND closed_at IS NULL '
        'RETURNING attempt_id,job_id,softsim_fence', (binding_id,),
    ).fetchone()
    if route and route['softsim_fence'] is not None:
        db.execute('UPDATE softsim_sessions SET ended_at=clock_timestamp() WHERE fence=? AND ended_at IS NULL',
                   (route['softsim_fence'],))
    if route and db.execute(
        "SELECT 1 FROM job_attempts WHERE id=? AND phase='dispatching'", (route['attempt_id'],),
    ).fetchone():
        jobs.close_attempt(db, route['attempt_id'], 'unknown')
        jobs.change_status(db, route['job_id'], 'unknown', reason)


def interrupted_exchange(db, pair, *, reuse_bank=False):
    prior = db.execute(
        'SELECT job.id,(route.slot_id IS NOT NULL AND route.card_started_at IS NOT NULL '
        'AND route.bank_session=?) AS refresh_bank FROM native_sim_routes route JOIN jobs job ON job.id=route.job_id '
        'JOIN job_attempts attempt ON attempt.id=route.attempt_id '
        'WHERE route.binding_id=? AND route.generation=? AND route.slot_id IS NOT DISTINCT FROM ? '
        'AND (route.line_session<>? OR route.bank_session IS DISTINCT FROM ?) '
        f'AND {INTERRUPTED_EXCHANGE}',
        (pair.get('bank_session'), pair['id'], pair['generation'], pair.get('slot_id'), pair['line_session'],
         pair.get('bank_session')),
    ).fetchone()
    if prior and jobs.snapshot_matches(db, prior['id']):
        if prior['refresh_bank'] and not reuse_bank:
            return prior
        jobs.change_status(db, prior['id'], 'queued', 'Starting SIM negotiation on a new authenticated TCP session')
        return {'id': prior['id'], 'status': 'queued', 'reuse_bank': prior['refresh_bank']}


def observe_gateway(db, line_id, iccid, imsi):
    link = db.execute(
        'SELECT r.binding_id,r.job_id,r.attempt_id,r.line_session,r.bank_session,s.iccid,s.imsi,'
        '(r.softsim_fence IS NOT NULL OR NOT EXISTS (SELECT 1 FROM sims other WHERE other.id<>s.id AND other.imsi=s.imsi '
        'AND other.group_id IS NOT DISTINCT FROM s.group_id AND NOT EXISTS (SELECT 1 FROM softsim_profiles p '
        'WHERE p.sim_id=other.id))) AS unique_imsi FROM native_sim_routes r '
        'JOIN bindings b ON b.id=r.binding_id AND b.generation=r.generation '
        'JOIN lines l ON l.id=b.line_id JOIN remote_sim_credentials m ON m.device_id=l.device_id AND m.ordinal=l.ordinal '
        'AND m.role=2 AND m.tcp_connection_id=r.line_session '
        'JOIN sims s ON s.id=b.sim_id AND s.slot_id IS NOT DISTINCT FROM r.slot_id AND s.enabled=1 '
        'JOIN job_attempts a ON a.id=r.attempt_id '
        'JOIN jobs j ON j.id=r.job_id AND j.status=a.phase '
        'JOIN gateway_sim_observations g ON g.line_id=b.line_id '
        "WHERE b.line_id=? AND b.desired_state='bound' AND r.closed_at IS NULL AND g.observed_at>=r.card_at "
        'AND (r.bank_session IS NULL OR EXISTS (SELECT 1 FROM simbank_native_slots n '
        'WHERE n.slot_id=r.slot_id AND n.connection_id=r.bank_session)) '
        f'AND {ACTIVE_ASSIGNMENT} FOR UPDATE OF r', (line_id,),
    ).fetchone()
    if link and matches_card(link, iccid, imsi) and (iccid == link['iccid'] or link['unique_imsi']):
        if link['bank_session'] is not None:
            pair = db.execute(LIVE_PAIR + 'AND b.id=? AND m.tcp_connection_id=? AND ns.connection_id=?',
                              (link['binding_id'], link['line_session'], link['bank_session'])).fetchone()
            if not pair or not slot_matches(pair):
                return
        jobs.close_attempt(db, link['attempt_id'], 'succeeded', require_lease=link['bank_session'] is None)
        jobs.change_status(db, link['job_id'], 'succeeded', 'The gateway reported the assigned card after SIM data exchange')


class NativeRelay:
    def __init__(self, settings, *, connect=Connection):
        self.settings = settings
        self.connect = connect
        self.worker = 'sim-tcp-' + uid()
        self.queue = jobs.JobQueue(settings, connect=connect)
        self.sessions = {}
        self.routes = {}
        self.lock = asyncio.Lock()
        self.card_events = deque(maxlen=256)
        self.keepalives = deque(maxlen=KEEPALIVE_QUEUE_LIMIT)
        # The card legs of this node's Node Link node (`node_card.CardLegs`), if it runs one.
        self.legs = None
        # The legs this node's Node Link node opens for its lines (`node_owner.OwnerEnd`).
        self.owner = None

    def leg_of(self, session):
        return None if self.legs is None or session is None else self.legs.leg_of(session)

    def current(self, session):
        """The registered session of its endpoint, or the leg of a route over Node Link."""
        if self.sessions.get((session.role, session.wire_id)) is session:
            return True
        route = self.routes.get(session.connection_id)
        return route is not None and route.remote is not None and route.bank is session

    async def register(self, session):
        key = session.role, session.wire_id
        async with self.lock:
            previous = self.sessions.get(key)
            if previous is not None:
                previous.writer.close()
                if self.leg_of(previous) is not None:
                    # A new registration replaced the slot: the leg closes without a loss (NL-37).
                    self.legs.slot_closed(previous, lost=False)
                await self.close_route(previous)
            self.sessions[key] = session

    def keepalive(self, session, frame, peer):
        if session.bank_requires_registration:
            return False
        now = monotonic()
        if self.sessions.get((session.role, session.wire_id)) is not session or session.writer.is_closing():
            return True
        if session.send(frame.encode()):
            session.last_received_at = now
            route = self.routes.get(session.connection_id)
            if self.leg_of(session) is not None:
                # Answered here and forwarded, so that the owner end sees the bank alive (NL-34).
                self.legs.keepalive(session, frame)
            elif route is None:
                if session.discovery_task is None:
                    session.discovery_task = asyncio.create_task(self.discover_after_keepalive(session))
            elif session is route.bank and route.bank_wait_since is not None:
                route.bank_wait_since = now
            self.keepalives.append((session, peer, datetime.now(timezone.utc)))
        return True

    async def discover_after_keepalive(self, session):
        try:
            async with self.lock:
                if (self.sessions.get((session.role, session.wire_id)) is not session
                        or session.writer.is_closing() or session.connection_id in self.routes):
                    return
                if not await self.attach(session, 1) and session.connection_id not in self.routes:
                    self.report_unbound(session)
        except DatabaseError:
            LOG.warning('Remote SIM discovery after A1 failed for endpoint %s', session.wire_id)
        finally:
            session.discovery_task = None

    async def disconnect(self, session, peer, reason):
        async with self.lock:
            key = session.role, session.wire_id
            if self.sessions.get(key) is session:
                del self.sessions[key]
            if self.leg_of(session) is not None:
                self.legs.slot_closed(session, lost=True)
            # Save the final exchange before the endpoint is reported offline.
            try:
                await self.close_route(session, notify_bank_loss=session.role == wire.BANK)
            finally:
                if session.role == wire.BANK:
                    await asyncio.to_thread(self.close_bank_slot, session, peer, reason)
                else:
                    await asyncio.to_thread(self.close_line_session, session, peer, reason)

    @staticmethod
    def record_assignment_reconnect(db, session, peer, reason):
        # A fresh registration can replace the socket before its close is saved.
        if reason == ASSIGNMENT_RECONNECT and db.execute(
            'SELECT 1 FROM remote_sim_credentials WHERE generation=?', (session.generation,),
        ).fetchone():
            device_connections.write(db, 'sim', session.mode, 'closed', peer, session.device_id, session.ordinal,
                                     reason=reason, wire_id=session.wire_id, role=session.role)

    def close_line_session(self, session, peer, reason):
        with self.connect(self.settings) as db, db.write_transaction():
            closed = db.execute('UPDATE remote_sim_credentials SET tcp_connection_id=NULL '
                                'WHERE generation=? AND tcp_connection_id=? RETURNING generation',
                                (session.generation, session.connection_id)).fetchone()
            if closed:
                device_connections.write(db, 'sim', session.mode, 'closed', peer, session.device_id, session.ordinal,
                                         reason=reason, wire_id=session.wire_id, role=wire.MODULE)
            else:
                self.record_assignment_reconnect(db, session, peer, reason)

    def close_bank_slot(self, session, peer, reason):
        with self.connect(self.settings) as db, db.write_transaction():
            slot = db.execute(
                'UPDATE simbank_native_slots SET connection_id=NULL WHERE generation=? AND connection_id=? '
                'RETURNING host(peer_ip) AS peer_ip,peer_port',
                (session.generation, session.connection_id),
            ).fetchone()
            if slot:
                if session.response_timeout:
                    bank_reason = session.response_timeout
                elif reason == 'gateway_sim_frame_rejected':
                    bank_reason = 'bank_slot_frame_rejected'
                elif reason in (TCP_TRANSPORT_TIMEOUT, TCP_PEER_RESET, BANK_SLOT_IDLE_TIMEOUT, ASSIGNMENT_RECONNECT):
                    bank_reason = reason
                else:
                    bank_reason = 'bank_slot_disconnected'
                peer = (slot['peer_ip'], slot['peer_port'])
                if session.reset_tcp_acknowledged is not None:
                    delivery = 'bank_reset_tcp_acked' if session.reset_tcp_acknowledged else 'bank_reset_tcp_unacked'
                    device_connections.write(db, 'sim', session.mode, 'observed', peer,
                                             session.device_id, session.ordinal, reason=delivery,
                                             wire_id=session.wire_id, role=wire.BANK)
                if session.card_tcp_acknowledged is not None:
                    delivery = 'bank_card_tcp_acked' if session.card_tcp_acknowledged else 'bank_card_tcp_unacked'
                    device_connections.write(db, 'sim', session.mode, 'observed', peer,
                                             session.device_id, session.ordinal, reason=delivery,
                                             wire_id=session.wire_id, role=wire.BANK, command=0)
                if session.card_repeat_tcp_acknowledged is not None:
                    delivery = ('bank_card_repeat_tcp_acked' if session.card_repeat_tcp_acknowledged
                                else 'bank_card_repeat_tcp_unacked')
                    device_connections.write(db, 'sim', session.mode, 'observed', peer,
                                             session.device_id, session.ordinal, reason=delivery,
                                             wire_id=session.wire_id, role=wire.BANK, command=0)
                device_connections.write(db, 'sim', session.mode, 'closed', peer,
                                         session.device_id, session.ordinal, reason=bank_reason,
                                         wire_id=session.wire_id, role=wire.BANK)
            else:
                self.record_assignment_reconnect(db, session, peer, reason)

    async def close_route(self, session, *, notify_bank_loss=False, removal=None):
        route = self.routes.get(session.connection_id)
        if route:
            if (session is route.line and session.writer.is_closing() and route.bank is not None
                    and route.card_started and route.bank_data and route.trace.phase == 'ready'
                    and not route.bank_card_pending and not route.peer_pending and route.pending_atr is None
                    and route.reset_task is None and route.bank.bank_update is None and not route.revoked):
                # The last APDU ended before GoIP disconnected. A fresh reset can
                # reuse this bank socket without mixing responses from two exchanges.
                route.bank.idle_binding = (route.binding_id, route.generation)
            self.forget(route)
            if route.remote is not None:
                self.owner.route_ended(route)
            notify = await asyncio.to_thread(self.close_db_route, route,
                                             notify_bank_loss=notify_bank_loss or removal is not None)
            if route.local and not route.line.writer.is_closing():
                route.line.send(wire.ControlFrame(route.line.wire_id, 90).encode())
            elif notify and self.sessions.get((wire.MODULE, route.line.wire_id)) is route.line:
                if removal is not None:
                    if route.line.send(removal.relay(route.line.wire_id)):
                        peer = session.writer.get_extra_info('peername')[:2]
                        await asyncio.to_thread(self.event, session, peer, removal, 'observed', 'bank_card_unavailable_relay')
                elif route.line.send(wire.ControlFrame(route.line.wire_id, 91, 0).encode()):
                    route.line.notify_unbound = True
                    await asyncio.to_thread(self.control_event, route.line, 91, 'bank_binding_lost_sent')

    def forget(self, route):
        if route.reset_task is not None:
            route.reset_task.cancel()
        for endpoint in (route.line, route.bank):
            if endpoint is not None and self.routes.get(endpoint.connection_id) is route:
                del self.routes[endpoint.connection_id]

    def close_db_route(self, route, *, notify_bank_loss=False):
        if route.remote is not None:
            return self.owner.route_closed(route, notify_bank_loss)
        with self.connect(self.settings) as db, db.write_transaction():
            if not db.execute(
                'SELECT 1 FROM native_sim_routes WHERE binding_id=? AND generation=? AND line_session=? '
                'AND bank_session IS NOT DISTINCT FROM ? AND closed_at IS NULL',
                (route.binding_id, route.generation, route.line.connection_id,
                 route.bank.connection_id if route.bank else None),
            ).fetchone():
                return False
            notify = notify_bank_loss and db.execute(
                'SELECT 1 FROM native_sim_routes r JOIN bindings b ON b.id=r.binding_id '
                'JOIN lines l ON l.id=b.line_id JOIN devices d ON d.id=l.device_id AND d.enabled=1 '
                'JOIN remote_sim_credentials c ON c.device_id=d.id AND c.ordinal=l.ordinal AND c.role=2 '
                "WHERE b.desired_state='bound' AND b.generation=r.generation AND r.closed_at IS NULL "
                'AND r.binding_id=? AND r.generation=? AND r.line_session=? AND r.bank_session=? '
                'AND c.generation=? AND c.tcp_connection_id=r.line_session',
                (route.binding_id, route.generation, route.line.connection_id, route.bank.connection_id, route.line.generation),
            ).fetchone()
            if route.startup is not None:
                self.write_physical_startup(db, route, route.startup)
            if route.card_report is not None:
                self.write_physical_card_report(db, route, route.card_report)
            if route.trace.dirty:
                route.trace.persist(db, route)
            end_route(db, route.binding_id)
            return bool(notify)

    def candidates(self, session):
        column = 'm' if session.role == wire.MODULE else 'n'
        with self.connect(self.settings) as db:
            pairs = db.execute(LIVE_PAIR + f'AND {column}.generation=?', (session.generation,)).fetchall()
            if session.role == wire.MODULE and self.settings.softsim_wrapping_key is not None:
                pairs.extend(db.execute(LIVE_SOFTSIM + 'AND m.generation=?', (session.generation,)).fetchall())
            return pairs

    @staticmethod
    def current_pair(db, route):
        return db.execute((LIVE_PAIR if route.bank else LIVE_SOFTSIM) + 'AND b.id=?', (route.binding_id,)).fetchone()

    def plan(self, route):
        with self.connect(self.settings) as db, db.write_transaction():
            pair = self.current_pair(db, route)
            if not self.valid_pair(pair, route):
                return None
            job = pending_job(db, pair['id'])
            new_assignment = job and job['first_dispatch']
            reuse_bank = route.bank is not None and route.bank.idle_binding == (route.binding_id, route.generation)
            if job and not new_assignment and route.bank and db.execute(
                'SELECT 1 FROM native_sim_routes WHERE binding_id=? AND generation=? AND bank_session=? '
                'AND closed_at IS NOT NULL AND card_started_at IS NOT NULL',
                (route.binding_id, route.generation, route.bank.connection_id),
            ).fetchone():
                if not reuse_bank:
                    return None, False, (route.bank,)
                route.require_bank_atr = True
            job = job or interrupted_exchange(db, pair, reuse_bank=reuse_bank)
            if not job:
                return None
            if job.get('refresh_bank'):
                # Discard the old bank stream before starting a new card reset.
                return None, False, (route.bank,)
            route.require_bank_atr = route.require_bank_atr or bool(job.get('reuse_bank'))
            if job['status'] == 'waiting_adapter':
                try:
                    jobs.queue_in_transaction(db, job['id'], 'sim_native')
                except jobs.QueueError:
                    return None
            if new_assignment and route.bank and route.bank.smbt32:
                # The original fixed binding expires both previous clients when the pair changes.
                stale = tuple(session for session in (route.bank, route.line)
                              if session.registered_at is not None and session.registered_at < pair['requested_at'])
                if stale and jobs.snapshot_matches(db, job['id']):
                    return None, False, stale
            return job['id'], needs_modem_restart(db, pair), ()

    def resume(self, route):
        with self.connect(self.settings) as db, db.write_transaction():
            pair = self.current_pair(db, route)
            if not self.valid_pair(pair, route):
                return False
            previous = db.execute(
                'SELECT r.job_id,r.apdu_trace FROM native_sim_routes r,job_attempts a,job_plans p,devices d,device_profiles f '
                'WHERE r.binding_id=? AND r.generation=? AND r.slot_id IS NOT DISTINCT FROM ? AND r.closed_at IS NOT NULL '
                "AND a.id=r.attempt_id AND a.phase='succeeded' AND p.job_id=r.job_id "
                f'AND d.id=p.device_id AND f.id=p.profile_id AND {jobs.SIM_ROUTE_PROFILE}',
                (route.binding_id, route.generation, pair.get('slot_id')),
            ).fetchone()
            if not previous:
                return False
            if route.bank is None:
                if not jobs.snapshot_matches(db, previous['job_id']):
                    return False
                try:
                    route.local = native_softsim.open_card(db, self.settings, pair, previous['job_id'])
                except (SoftSimError, VaultError):
                    return False
            db.execute(
                'UPDATE native_sim_routes SET line_session=?,bank_session=?,softsim_fence=?,reset_at=NULL,atr_at=NULL,card_at=NULL,'
                "card_started_at=NULL,closed_at=NULL,observed_at=clock_timestamp() WHERE binding_id=?",
                (route.line.connection_id, route.bank.connection_id if route.bank else None,
                 route.local.card.grant.fence if route.local else None, route.binding_id),
            )
            if route.bank:
                route.bank_identity_fields = self.bank_identity_fields(pair)
            route.trace.items.extend(previous['apdu_trace'])
            route.restart_after_peer = needs_modem_restart(db, pair)
            return True

    def start(self, lease, route):
        with self.connect(self.settings) as db, db.write_transaction():
            pair = self.current_pair(db, route)
            if not self.valid_pair(pair, route):
                jobs.close_attempt(db, lease.attempt_id, 'abandoned', require_lease=True)
                jobs.change_status(db, lease.job_id, 'queued', 'Waiting for the assigned card and gateway session')
                return False
            if not jobs.start_attempt(db, lease):
                return False
            if route.bank is None:
                try:
                    route.local = native_softsim.open_card(db, self.settings, pair, lease.job_id)
                except (VaultError, SoftSimError):
                    jobs.close_attempt(db, lease.attempt_id, 'failed', require_lease=True)
                    jobs.change_status(db, lease.job_id, 'failed', 'The SoftSIM credential store or card is unavailable')
                    return False
            saved = db.execute(
                'INSERT INTO native_sim_routes (binding_id,generation,job_id,attempt_id,line_session,bank_session,slot_id,softsim_fence) '
                'VALUES (?,?,?,?,?,?,?,?) ON CONFLICT (binding_id) DO UPDATE SET generation=EXCLUDED.generation,'
                'job_id=EXCLUDED.job_id,attempt_id=EXCLUDED.attempt_id,line_session=EXCLUDED.line_session,'
                'bank_session=EXCLUDED.bank_session,slot_id=EXCLUDED.slot_id,softsim_fence=EXCLUDED.softsim_fence,'
                'reset_at=NULL,atr_at=NULL,card_at=NULL,card_started_at=NULL,'
                "apdu_trace=CASE WHEN native_sim_routes.generation=EXCLUDED.generation AND EXCLUDED.bank_session IS NOT NULL "
                "THEN native_sim_routes.apdu_trace ELSE '[]' END,"
                'observed_at=clock_timestamp(),closed_at=NULL RETURNING apdu_trace',
                (route.binding_id, route.generation, lease.job_id, lease.attempt_id, route.line.connection_id,
                 route.bank.connection_id if route.bank else None, pair.get('slot_id'),
                 route.local.card.grant.fence if route.local else None),
            ).fetchone()
            if route.bank:
                route.bank_identity_fields = self.bank_identity_fields(pair)
                route.trace.items.extend(saved['apdu_trace'])
            return True

    @staticmethod
    def bank_identity_fields(pair):
        return tuple('bank_' + name for name in ('iccid', 'imsi') if pair[name] and pair['bank_' + name])

    @staticmethod
    def valid_pair(pair, route, *, identity_refresh=False):
        if not pair or (pair['generation'], pair['line_generation'], pair['line_session']) != (
                route.generation, route.line.generation, route.line.connection_id):
            return False
        return route.bank is None or ((pair['bank_generation'], pair['bank_session']) == (
            route.bank.generation, route.bank.connection_id,
        ) and (slot_matches(pair) or (identity_refresh and not (pair['bank_iccid'] or pair['bank_imsi']))))

    async def attach(self, session, command):
        for pair in await asyncio.to_thread(self.candidates, session):
            line = self.sessions.get((wire.MODULE, pair['line_wire']))
            bank = self.sessions.get((wire.BANK, pair['bank_wire'])) if 'bank_wire' in pair else None
            if not line or line.writer.is_closing() or ('bank_wire' in pair and (not bank or bank.writer.is_closing())):
                continue
            # A quiet TCP socket can outlive the peer. Use fresh slot traffic
            # before starting negotiation or restarting the gateway modem.
            if bank and monotonic() - bank.last_received_at >= BANK_TCP_IDLE_SECONDS:
                continue
            if line.connection_id in self.routes or (bank and bank.connection_id in self.routes):
                continue
            if bank and self.leg_of(bank) is not None:
                # The slot serves another node's route as its card device end.
                continue
            if self.owner is not None and self.owner.holds(line):
                # The line's card comes over Node Link (`node_owner`).
                continue
            ghsfvt_long = bank is not None and pair['firmware'] == jobs.GHSFVT_BENCH_FIRMWARE and pair['data_format'] == 'long'
            route = Route(pair['id'], pair['generation'], line, bank, ghsfvt_long=ghsfvt_long)
            if not self.valid_pair(pair, route):
                continue
            plan = await asyncio.to_thread(self.plan, route)
            checked_at = monotonic()
            if plan:
                job_id, restart_modem, stale = plan
                if stale:
                    for endpoint in stale:
                        endpoint.disconnect_reason = ASSIGNMENT_RECONNECT
                        endpoint.writer.close()
                    return True
                lease = await asyncio.to_thread(
                    self.queue.claim, self.worker, ATTEMPT_SECONDS, job_id=job_id, mode='sim_native',
                )
                if not lease or not await asyncio.to_thread(self.start, lease, route):
                    continue
                route.restart_after_peer = restart_modem
            elif not await asyncio.to_thread(self.resume, route):
                continue
            self.routes[line.connection_id] = route
            line.notify_unbound = False
            if bank:
                bank.idle_binding = None
                self.routes[bank.connection_id] = route
                route.authorized_until = checked_at + ROUTE_AUTHORIZATION_SECONDS
            if command == 200:
                # The GoIP plain TCP receiver can drop 201 if it follows a control.
                # Complete this probe, then deliver the restart for the new card.
                continue
            if route.restart_after_peer:
                route.restart_after_peer = False
                if not line.send(wire.ControlFrame(line.wire_id, 91, 1).encode(),
                                 wire.ControlFrame(line.wire_id, 40).encode()):
                    await self.close_route(line)
                else:
                    await asyncio.to_thread(self.control_event, line, 91, 'binding_ready_sent')
                    await asyncio.to_thread(self.control_event, line, 40, 'modem_restart_for_binding')
                return True
            if command == 50:
                # GHSFVT plain TCP does not recognize 201 as a split point.
                # A control immediately before the reply can hide it.
                continue
            controls = [wire.ControlFrame(line.wire_id, 91, 1).encode()]
            if plan:
                controls.append(wire.ControlFrame(line.wire_id, 40).encode())
            if not line.send(*controls):
                await self.close_route(line)
            else:
                await asyncio.to_thread(self.control_event, line, 91, 'binding_ready_sent')
                if plan:
                    await asyncio.to_thread(self.control_event, line, 40, 'modem_restart_for_binding')
        return False

    def expects_bank_atr(self, session):
        if (leg := self.leg_of(session)) is not None:
            return not leg.hints.bank_data
        route = self.routes.get(session.connection_id) if session else None
        return route is None or (route.bank is session and not route.bank_data)

    def physical_route(self, session):
        route = self.routes.get(session.connection_id)
        if route is not None and route.bank is not None:
            return route
        return None

    def bank_get_response_size(self, session):
        if (leg := self.leg_of(session)) is not None:
            return leg.hints.get_response_size()
        route = self.routes.get(session.connection_id) if session else None
        if route and route.bank is session and route.ghsfvt_long and route.pending_get_response:
            return (route.pending_get_response[4] or 256) + 3
        return None

    async def handle(self, session, frame, peer):
        if self.leg_of(session) is not None:
            await self.handle_leg(session, frame)
            return
        route = self.physical_route(session)
        if route and frame.command in wire.RELAY_COMMANDS:
            await self.handle_physical(route, session, frame, peer)
            return
        if route and frame.command in wire.REGISTER and self.live_physical_route(route, session):
            session.last_received_at = monotonic()
            if session is route.bank and route.bank_wait_since is not None:
                route.bank_wait_since = session.last_received_at
            return
        async with self.lock:
            if not self.current(session):
                return
            session.last_received_at = monotonic()
            if session.role == wire.BANK and frame.command == 0 and not session.bank_reset_dispatched:
                await asyncio.to_thread(self.observe_startup_atr, session, frame.payload)
                return
            route = self.routes.get(session.connection_id)
            if route:
                if session is route.bank and frame.command == 11:
                    # The listener has already marked the slot unavailable.
                    await self.close_route(session, removal=frame)
                    return
                if session is route.bank and route.bank_wait_since is not None:
                    route.bank_wait_since = monotonic()
                if session is route.bank and frame.command == 93 and not route.card_started:
                    route.bank_refreshing = True
                    route.pending_atr = None
                    await asyncio.to_thread(self.event, session, peer, frame, 'observed', 'bank_identity_refresh')
                checked_at = monotonic()
                if route.bank and frame.command == 50:
                    route.authorized_until = -checked_at
                try:
                    state = await asyncio.to_thread(self.validate, route)
                except DatabaseError:
                    if route.bank:
                        # A failed check is not a revocation. Periodic checks can
                        # renew a live path when the database becomes available.
                        return
                    raise
                if route.bank:
                    route.authorized_until = checked_at + ROUTE_AUTHORIZATION_SECONDS if state == 'ready' else -checked_at
                    route.revoked = state is None
                if state == 'identity_pending':
                    if session is route.bank and frame.command == 10:
                        route.bank_refreshing = False
                    self.hold_bank_atr(route, session, frame, peer)
                    return
                if state is None:
                    await self.close_route(session)
                    route = None
            if not route:
                handshake_started = frame.command in (50, 200)
                if handshake_started or frame.command in ROUTE_DISCOVERY:
                    if await self.attach(session, frame.command):
                        return
                    route = self.routes.get(session.connection_id)
                if not route:
                    if frame.command in (1, 3):
                        self.report_unbound(session)
                    if handshake_started:
                        await asyncio.to_thread(self.event, session, peer, frame, 'pending', {
                            50: 'card_reset_pending', 200: 'peer_type_pending',
                        }[frame.command])
                    return
            if route.pending_atr is not None:
                # Only a bank identity report can release the held response.
                if session is not route.bank or frame.command not in wire.BANK_TEXT_LENGTHS:
                    return
                reset_frame, reset_peer = route.pending_atr
                route.pending_atr = None
                if not self.forward_bank_atr(route, reset_frame, reset_peer):
                    return
            if frame.command == 10 and route.bank is session:
                if route.bank_refreshing:
                    # The bank can send A10 after reporting the same card again.
                    # On the GoIP this would start another SIM change during reset.
                    route.bank_refreshing = False
                    return
                if not route.restart_after_peer and not route.line.send(frame.relay(route.line.wire_id)):
                    await self.close_route(session)
                return
            if frame.command not in wire.RELAY_COMMANDS:
                return
            if route.local:
                await self.handle_local(route, session, frame, peer)
                return
            await self.handle_physical(route, session, frame, peer)

    async def handle_leg(self, session, frame):
        """A frame of a bank slot that serves another node's route (`node_card`)."""
        if self.sessions.get((session.role, session.wire_id)) is not session:
            return
        session.last_received_at = monotonic()
        if frame.command == 0 and not session.bank_reset_dispatched:
            # No reset crossed this slot's legs: a startup ATR stays on this node (NL-35).
            await asyncio.to_thread(self.observe_startup_atr, session, frame.payload)
            return
        self.legs.from_bank(session, frame)

    def report_unbound(self, session):
        if session.notify_unbound:
            session.notify_unbound = False
            if session.send(wire.ControlFrame(session.wire_id, 90).encode()):
                peer = session.writer.get_extra_info('peername')[:2]
                self.note_event(session, peer, 90, None, 'bank_unbound_sent')

    @staticmethod
    def hold_bank_atr(route, session, frame, peer):
        if (session is route.bank and frame.command == 0 and route.reset_sent and not route.bank_data
                and route.pending_atr is None and card_diagnostics.valid_atr(frame.payload)):
            route.pending_atr = (frame, peer)

    def live_physical_route(self, route, session):
        return (self.physical_route(session) is route and not route.line.writer.is_closing()
                and not route.bank.writer.is_closing())

    async def handle_physical(self, route, session, frame, peer):
        if not self.live_physical_route(route, session):
            return
        session.last_received_at = monotonic()
        if route.reset_task is not None and frame.command in (0, 50):
            if frame.command == 50:
                self.note_event(session, peer, 50, 0, 'card_reset_in_progress', result='pending')
            return
        if session is route.bank and frame.command == 0 and not session.bank_reset_dispatched:
            await asyncio.to_thread(self.observe_startup_atr, session, frame.payload)
            return
        until = monotonic() + ROUTE_HANDSHAKE_WAIT_SECONDS
        while self.live_physical_route(route, session):
            if session is route.line and (update := route.bank.bank_update) is not None:
                try:
                    await asyncio.wait_for(update.wait(), max(0, until - monotonic()))
                except TimeoutError:
                    self.note_event(session, peer, frame.command, len(frame.payload),
                                    'relay_database_unavailable', result='pending')
                    return
                continue
            checked_at = monotonic()
            if route.authorized_until > checked_at:
                if route.pending_atr is None:
                    await self.forward_physical(route, session, frame, peer)
                return
            expires = route.authorized_until
            try:
                state, = await asyncio.to_thread(self.check_physical_routes, [route])
            except DatabaseError:
                if monotonic() >= until:
                    LOG.warning('Remote SIM route check timed out for command %s on endpoint %s',
                                frame.command, session.wire_id)
                    self.note_event(session, peer, frame.command, len(frame.payload),
                                    'relay_database_unavailable', result='pending')
                    return
                await asyncio.sleep(0.25)
                continue
            if not self.live_physical_route(route, session):
                return
            if route.authorized_until != expires or route.bank.bank_update is not None:
                continue
            route.revoked = state is None
            route.authorized_until = checked_at + ROUTE_AUTHORIZATION_SECONDS if state == 'ready' else -checked_at
            if state != 'ready':
                if state == 'identity_pending':
                    self.hold_bank_atr(route, session, frame, peer)
                return

    async def forward_physical(self, route, session, frame, peer):
        if route.restart_after_peer and frame.command not in (200, 201):
            return
        if session is route.bank and route.bank_wait_since is not None:
            route.bank_wait_since = monotonic()
        if frame.command == 200:
            route.peer_pending = True
        elif frame.command == 201:
            if not route.peer_pending:
                return
            route.peer_pending = False
            if not route.bank_card_pending and (not route.reset_sent or route.bank_data):
                route.bank_wait_since = None
            await self.answer_peer_type(route, session, peer, frame, frame.relay(route.line.wire_id))
            return
        elif frame.command == 50:
            self.handle_reset(route, session, frame, peer)
            return
        elif not route.reset_sent or (frame.source_role == wire.MODULE and not route.bank_data):
            return
        elif session is route.bank and not route.bank_data:
            self.forward_bank_atr(route, frame, peer)
            return
        elif session is route.line and (completed := route.completed_get_response) is not None:
            payload, sequence, reply, expires = completed
            if (frame.payload, frame.sequence) == (payload, sequence) and monotonic() < expires:
                if route.line.send(reply):
                    self.note_event(session, peer, 0, len(frame.payload), 'card_get_response_cached_relay')
                else:
                    await self.close_route(session)
                return
            route.completed_get_response = None
        elif session is route.line and frame.payload == route.pending_get_response:
            await self.repeat_get_response(route, session, frame, peer)
            return
        elif session is route.line and not route.card_started and frame.payload != native_softsim.DEFAULT_T0_PPS:
            # The default T=0 PPS exchange precedes card commands.
            try:
                started = await asyncio.to_thread(self.mark_card_started, route)
            except DatabaseError:
                return
            if not started:
                # The binding changed while the first dispatch was being prepared.
                route.authorized_until = -monotonic()
                return
            route.card_started = True
            if (self.physical_route(session) is not route or route.authorized_until <= monotonic()
                    or route.bank.writer.is_closing() or session.writer.is_closing()):
                return
        other = route.other(session)
        if not other.send(frame.relay(other.wire_id)):
            await self.close_route(session)
            return
        response_kind = None
        if frame.command == 0:
            if session is route.line:
                repeated_pps = route.trace.phase == 'pps' and frame.payload == native_softsim.DEFAULT_T0_PPS
                route.trace.command(frame.payload)
                route.bank_card_pending = True
                if repeated_pps:
                    route.bank_card_repeat_end = other.bytes_written
                else:
                    route.bank_card_end = other.bytes_written
                    route.bank_card_repeat_end = None
                route.pending_get_response = None
                route.get_response_repeat_after = None
                if route.trace.phase == 'read' and frame.payload[:4] == b'\xa0\xc0\x00\x00':
                    route.pending_get_response = frame.payload
                    route.get_response_sequence = frame.sequence
                    if route.trace.show_response:
                        route.get_response_repeat_after = monotonic() + GET_RESPONSE_REPEAT_GAP_SECONDS
            else:
                route.get_response_repeat_after = None
                response_kind = route.trace.response(frame.payload)
                if route.trace.phase != 'read':
                    if (response_kind == 'status' and route.pending_get_response is not None
                            and route.trace.show_response):
                        route.completed_get_response = (route.pending_get_response, route.get_response_sequence,
                                                        frame.relay(route.line.wire_id),
                                                        monotonic() + GET_RESPONSE_CACHE_SECONDS)
                    route.pending_get_response = None
        if session is route.line and route.bank_wait_since is None:
            route.bank_wait_since = monotonic()
        if frame.command == 0 and session is route.bank:
            # The inventory A10 follows the identifiers on this same TCP stream.
            route.bank_refreshing = False
            if route.pending_get_response is None and response_kind != 'procedure':
                route.bank_card_pending = False
                route.bank_card_end = None
                route.bank_card_repeat_end = None
                if not route.peer_pending:
                    route.bank_wait_since = None
        if frame.command == 200:
            self.note_event(session, peer, 200, 0, 'peer_type_relay')
        elif session is route.line and not route.card_request and frame.payload != native_softsim.DEFAULT_T0_PPS:
            route.card_request = True
            self.note_card_event(session, peer, frame, 'card_request_relay')
        elif (response_kind in ('status', 'fragment') and route.card_request and not route.card_response):
            route.card_response = True
            route.card_report = (peer, len(frame.payload), datetime.now(timezone.utc))

    def handle_reset(self, route, session, frame, peer):
        tracked = route.ghsfvt_long and frame.sequence == session.wire_id
        repeated = tracked and route.bank_reset_since is not None
        if repeated:
            elapsed = monotonic() - route.bank_reset_since
            if (route.bank_reset_repeated or elapsed < BANK_RESET_REPEAT_GAP_SECONDS
                    or elapsed >= BANK_RESPONSE_SILENCE_SECONDS
                    or route.bank.tcp_acknowledged(route.bank_reset_end) is False):
                self.note_event(session, peer, 50, 0, 'card_reset_in_progress', result='pending')
                return
        startup = PhysicalStartup(datetime.now(timezone.utc))
        if route.card_response:
            route.reset_task = asyncio.create_task(self.reset_after_reply(route, session, frame, peer, startup, tracked,
                                                                         repeated))
        else:
            self.send_reset(route, session, frame, peer, startup, tracked, repeated)

    def send_reset(self, route, session, frame, peer, startup, tracked, repeated):
        bank = route.bank
        if not bank.send(frame.relay(bank.wire_id)):
            return
        if not repeated:
            route.bank_reset_since = monotonic() if tracked else None
        route.bank_reset_repeated = repeated
        route.reset_sent, route.bank_data = True, False
        route.card_request = route.card_response = False
        route.card_report = None
        route.bank_card_pending = False
        route.bank_card_end = None
        route.bank_card_repeat_end = None
        route.pending_get_response = None
        route.get_response_repeat_after = None
        route.completed_get_response = None
        route.startup = startup
        bank.bank_reset_dispatched = True
        route.bank_reset_end = bank.bytes_written if tracked else None
        if route.bank_wait_since is None:
            route.bank_wait_since = monotonic()
        route.trace.reset()
        reason = 'card_reset_repeat_relay' if repeated else 'card_reset_relay'
        self.note_event(session, peer, 50, 0, reason)

    async def repeat_get_response(self, route, session, frame, peer):
        repeat_after = route.get_response_repeat_after
        if repeat_after is None or monotonic() < repeat_after or frame.sequence == route.get_response_sequence:
            self.note_card_event(session, peer, frame, 'card_get_response_pending')
            return
        if route.bank.tcp_acknowledged(route.bank_card_end) is False:
            self.note_card_event(session, peer, frame, 'card_get_response_tcp_pending')
            return
        if not route.bank.send(frame.relay(route.bank.wire_id)):
            await self.close_route(session)
            return
        route.get_response_repeat_after = None
        route.bank_card_repeat_end = route.bank.bytes_written
        route.trace.add('to_card', 'repeat', len(frame.payload), card_diagnostics.hex_bytes(frame.payload))
        self.note_card_event(session, peer, frame, 'card_get_response_repeat_relay')

    def forward_bank_atr(self, route, frame, peer):
        atr = frame.payload if card_diagnostics.valid_atr(frame.payload) else None
        if route.require_bank_atr and atr is None:
            self.note_event(route.bank, peer, 0, len(frame.payload), 'bank_reset_atr_pending', result='pending')
            return True
        if not route.line.send(frame.relay(route.line.wire_id)):
            return False
        route.require_bank_atr = False
        route.bank_data = True
        route.bank_reset_since = None
        route.bank_reset_end = None
        route.trace.atr(frame.payload, decode_t0=route.ghsfvt_long)
        at = datetime.now(timezone.utc)
        route.startup = PhysicalStartup(route.startup.reset_at, at, atr)
        if not route.peer_pending:
            route.bank_wait_since = None
        self.note_event(route.bank, peer, 0, len(frame.payload), 'bank_reset_response_relay', at=at)
        return True

    def observe_startup_atr(self, session, raw):
        try:
            with self.connect(self.settings) as db, db.write_transaction():
                native_simbank.observe_startup_atr(db, session.generation, session.connection_id, raw)
        except DatabaseError:
            LOG.warning('Remote SIM startup ATR observation failed for slot %s', session.wire_id)

    async def handle_local(self, route, session, frame, peer):
        try:
            if frame.command == 200:
                await self.answer_peer_type(route, session, peer, frame, wire.ControlFrame(session.wire_id, 201).encode())
                return
            if frame.command == 50:
                data = await asyncio.to_thread(route.local.reset)
                route.bank_data = False
                checkpoint = 'reset', 'softsim_atr'
            elif frame.command == 0:
                data = await asyncio.to_thread(route.local.process, frame)
                checkpoint = None
                if route.local.identity_read and not route.bank_data:
                    route.bank_data = True
                    checkpoint = 'card', 'softsim_data'
            else:
                return
            if data and not session.send(route.local.frame(session.wire_id, data)):
                await self.close_route(session)
                return
            if frame.command == 50:
                route.trace.reset()
                route.trace.atr(data)
            else:
                route.trace.local_exchange(frame.payload, data, route.local.last_exchange)
            if data and checkpoint:
                await asyncio.to_thread(self.checkpoint, route, session, peer, frame, *checkpoint)
        except (ValueError, SoftSimError, VaultError):
            await asyncio.to_thread(self.event, session, peer, frame, 'closed', 'softsim_exchange_closed')
            await self.close_route(session)

    async def answer_peer_type(self, route, session, peer, frame, reply):
        controls = [reply]
        if route.restart_after_peer:
            controls.append(wire.ControlFrame(route.line.wire_id, 40).encode())
            route.restart_after_peer = False
        if not route.line.send(*controls):
            await self.close_route(session)
            return
        reason = 'softsim_peer_type' if route.local else 'peer_type_relay'
        if route.bank:
            self.note_event(session, peer, frame.command, len(frame.payload), reason)
            if len(controls) > 1:
                line_peer = route.line.writer.get_extra_info('peername')[:2]
                self.note_event(route.line, line_peer, 40, None, 'modem_restart_after_peer_type')
            return
        await asyncio.to_thread(self.event, session, peer, frame, 'observed', reason)
        if len(controls) > 1:
            await asyncio.to_thread(self.control_event, route.line, 40, 'modem_restart_after_peer_type')

    def validate(self, route):
        if route.remote is not None:
            return self.owner.check(route)
        with self.connect(self.settings) as db:
            return self.validate_route(db, route)

    def validate_route(self, db, route):
        pair = self.current_pair(db, route)
        # The bank listener can commit A93 before the relay receives the frame.
        refresh = not route.card_started
        if not self.valid_pair(pair, route, identity_refresh=refresh):
            return None
        identity_pending = any(not pair[field] for field in route.bank_identity_fields)
        if identity_pending and not refresh:
            return None
        if route.local:
            renewed = db.execute(
                'UPDATE softsim_sessions SET expires_at=GREATEST(expires_at,clock_timestamp()+(?*INTERVAL \'1 second\')) '
                'WHERE fence=? AND ended_at IS NULL AND expires_at>clock_timestamp() RETURNING fence',
                (native_softsim.IDLE_SECONDS, route.local.card.grant.fence),
            ).fetchone()
            if not renewed:
                return None
        if not db.execute(
            'SELECT 1 FROM native_sim_routes r JOIN job_attempts a ON a.id=r.attempt_id '
            'JOIN job_plans p ON p.job_id=r.job_id JOIN devices d ON d.id=p.device_id '
            f'JOIN device_profiles f ON f.id=p.profile_id AND {jobs.SIM_ROUTE_PROFILE} '
            'WHERE r.binding_id=? AND r.line_session=? AND r.bank_session IS NOT DISTINCT FROM ? AND r.closed_at IS NULL '
            f"AND (a.phase='succeeded' OR {ACTIVE_ASSIGNMENT})",
            (route.binding_id, route.line.connection_id, route.bank.connection_id if route.bank else None),
        ).fetchone():
            return None
        return 'identity_pending' if identity_pending else 'ready'

    def releases(self):
        with self.connect(self.settings) as db, db.write_transaction():
            records = db.execute(
                "SELECT j.id,b.id AS binding_id,r.line_session,j.status,"
                f"CASE WHEN d.enabled=1 AND (r.closed_at IS NULL OR r.slot_id IS NOT NULL) AND {jobs.SIM_ROUTE_PROFILE} "
                "THEN c.wire_id END AS notify_wire FROM jobs j "
                "JOIN bindings b ON b.id=j.target_id AND b.desired_state='release_requested' "
                "JOIN native_sim_routes r ON r.binding_id=b.id AND r.generation=b.generation-1 "
                "JOIN job_plans p ON p.job_id=r.job_id JOIN devices d ON d.id=p.device_id "
                "JOIN device_profiles f ON f.id=p.profile_id "
                "JOIN lines l ON l.id=b.line_id "
                "LEFT JOIN remote_sim_credentials c ON c.device_id=d.id AND c.ordinal=l.ordinal AND c.role=2 "
                "AND c.tcp_connection_id=r.line_session "
                "WHERE j.kind='sim.unbind' AND j.status IN ('waiting_adapter','queued') "
                "AND (j.payload::jsonb->>'generation')=b.generation::text ORDER BY j._row_order LIMIT 32",
            ).fetchall()
            pending = []
            for item in records:
                end_route(db, item['binding_id'], reason='The operator released the SIM path before confirmation')
                if item['status'] == 'waiting_adapter':
                    try:
                        jobs.queue_in_transaction(db, item['id'], 'sim_native')
                    except jobs.QueueError:
                        continue
                pending.append(item)
            return pending

    def finish_release(self, lease):
        with self.connect(self.settings) as db, db.write_transaction():
            if not jobs.start_attempt(db, lease):
                return False
            db.execute(
                "UPDATE bindings SET desired_state='released',observed_state='unknown' "
                "FROM job_plans p WHERE p.job_id=? AND bindings.id=p.binding_id "
                "AND bindings.generation=p.binding_generation",
                (lease.job_id,),
            )
            jobs.close_attempt(db, lease.attempt_id, 'succeeded', require_lease=True)
            jobs.change_status(db, lease.job_id, 'succeeded', 'The server removed the SIM route')
            return True

    def close_previous_sessions(self):
        with self.connect(self.settings) as db, db.write_transaction():
            db.execute('UPDATE remote_sim_credentials SET tcp_connection_id=NULL WHERE tcp_connection_id IS NOT NULL')
            db.execute('UPDATE simbank_native_slots SET connection_id=NULL WHERE connection_id IS NOT NULL')
            for item in db.execute('SELECT binding_id FROM native_sim_routes WHERE closed_at IS NULL').fetchall():
                end_route(db, item['binding_id'], reason='The SIM listener restarted before confirmation')

    def enrolled_endpoints(self, generations):
        with self.connect(self.settings) as db, db.raw.transaction():
            db.execute("SET LOCAL statement_timeout='2s'")
            return {row['generation']: row['connection_id'] for row in db.execute(
                'SELECT c.generation,COALESCE(c.tcp_connection_id,n.connection_id) AS connection_id FROM ('
                + remote_sim_registration.ENABLED_ENDPOINTS + 'AND c.generation=ANY(?)'
                ') c LEFT JOIN simbank_native_slots n USING (generation)', (generations,),
            )}

    def observe_pending_delivery(self, session):
        route = self.routes.get(session.connection_id)
        if not route or route.bank is not session:
            return
        if route.bank_reset_end is not None:
            session.reset_tcp_acknowledged = session.tcp_acknowledged(route.bank_reset_end)
        elif route.bank_card_end is not None:
            session.card_tcp_acknowledged = session.tcp_acknowledged(route.bank_card_end)
            if route.bank_card_repeat_end is not None:
                session.card_repeat_tcp_acknowledged = session.tcp_acknowledged(route.bank_card_repeat_end)

    def expire_tcp_socket(self, session):
        if session.writer.is_closing():
            return
        if self.leg_of(session) is not None:
            # The owner end records what the bank acknowledged with the leg's close (NL-37).
            self.legs.expiring(session)
        self.observe_pending_delivery(session)
        conn = session.writer.get_extra_info('socket')
        if conn is not None and session.tcp_acknowledged(session.bytes_written) is False:
            try:
                # Discard unacknowledged TCP data instead of retransmitting it after route expiry.
                conn.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack('ii', 1, 0))
            except OSError:
                pass
        session.writer.transport.abort()

    async def maintenance(self):
        async with asyncio.TaskGroup() as tasks:
            tasks.create_task(self.maintain_routes())
            tasks.create_task(self.refresh_authorizations())
            tasks.create_task(self.maintain_keepalives())

    async def maintain_keepalives(self):
        enrollment_available = persistence_available = True
        while True:
            await asyncio.sleep(ROUTE_CHECK_INTERVAL)
            sessions = {s.generation: s for s in self.sessions.values()}
            if sessions:
                try:
                    enrolled = await asyncio.to_thread(self.enrolled_endpoints, list(sessions))
                except DatabaseError:
                    if enrollment_available:
                        LOG.warning('Remote SIM TCP enrollment check failed; authenticated A1 replies continue')
                    enrollment_available = False
                else:
                    if not enrollment_available:
                        LOG.info('Remote SIM TCP enrollment checks resumed')
                    enrollment_available = True
                    for generation, session in sessions.items():
                        if self.sessions.get((session.role, session.wire_id)) is not session:
                            continue
                        if enrolled.get(generation) != session.connection_id:
                            session.writer.close()
            if self.keepalives:
                events = tuple(self.keepalives)
                self.keepalives.clear()
                try:
                    await asyncio.to_thread(self.save_keepalives, events)
                except DatabaseError:
                    self.keepalives.extendleft(reversed(events))
                    if persistence_available:
                        LOG.warning('Remote SIM keepalive persistence failed')
                    persistence_available = False
                else:
                    persistence_available = True

    def save_keepalives(self, events):
        with self.connect(self.settings) as db, db.raw.transaction():
            db.execute("SET LOCAL statement_timeout='2s'")
            db.execute("SET LOCAL lock_timeout='100ms'")
            for session, peer, at in events:
                updated = db.execute(
                    'UPDATE remote_sim_credentials c SET last_seen=GREATEST(last_seen,?),'
                    'last_command=CASE WHEN last_seen IS NULL OR last_seen<=? THEN 1 ELSE last_command END '
                    'WHERE c.generation=? AND (c.tcp_connection_id=? OR EXISTS (SELECT 1 FROM simbank_native_slots n '
                    'WHERE n.generation=c.generation AND n.connection_id=?)) RETURNING generation',
                    (at, at, session.generation, session.connection_id, session.connection_id),
                ).fetchone()
                if updated:
                    self.write_relay_event(db, session, peer, 1, 0, '', at, 'accepted')

    async def refresh_authorizations(self):
        while True:
            await asyncio.sleep(ROUTE_CHECK_INTERVAL)
            try:
                await self.refresh_route_authorizations()
            except DatabaseError:
                LOG.warning('Remote SIM physical route authorization check failed')

    async def refresh_route_authorizations(self):
        checks = [(route, route.authorized_until) for session in self.sessions.values()
                  if session.role == wire.MODULE and (route := self.physical_route(session))
                  and route.bank.bank_update is None]
        if not checks:
            return
        checked_at = monotonic()
        states = await asyncio.to_thread(self.check_physical_routes, [route for route, _ in checks])
        for (route, expires), state in zip(checks, states):
            if (self.physical_route(route.line) is not route or route.bank.bank_update is not None
                    or route.authorized_until != expires):
                continue
            route.authorized_until = checked_at + ROUTE_AUTHORIZATION_SECONDS if state == 'ready' else -checked_at
            route.revoked = state is None
            if state == 'ready' and route.pending_atr is not None and self.live_physical_route(route, route.bank):
                frame, peer = route.pending_atr
                route.pending_atr = None
                self.forward_bank_atr(route, frame, peer)

    def check_physical_routes(self, routes):
        local = [route for route in routes if route.remote is None]
        states = iter(self.check_local_routes(local) if local else ())
        return [self.owner.check(route) if route.remote is not None else next(states) for route in routes]

    def check_local_routes(self, routes):
        with self.connect(self.settings) as db, db.raw.transaction():
            db.execute('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY')
            db.execute("SET LOCAL statement_timeout='2s'")
            return [self.validate_route(db, route) for route in routes]

    async def maintain_routes(self):
        while True:
            await asyncio.sleep(2)
            try:
                async with self.lock:
                    sessions = {s.generation: s for s in self.sessions.values()}
                    await self.expire_routes(sessions.values())
                    routes =[self.routes[s.connection_id] for s in sessions.values()
                              if s.role == wire.MODULE and s.connection_id in self.routes]
                    await self.flush_card_diagnostics(routes)
                    for item in await asyncio.to_thread(self.releases):
                        route = self.routes.get(item['line_session'])
                        if route and route.binding_id == item['binding_id']:
                            self.forget(route)
                        lease = await asyncio.to_thread(
                            self.queue.claim, self.worker, 15, job_id=item['id'], mode='sim_native',
                        )
                        if lease and await asyncio.to_thread(self.finish_release, lease):
                            line = self.sessions.get((wire.MODULE, item['notify_wire']))
                            if line and line.connection_id == item['line_session']:
                                line.send(wire.ControlFrame(line.wire_id, 90).encode())
            except Exception:
                LOG.exception('Remote SIM route maintenance failed')

    async def expire_routes(self, sessions):
        # A leg's bank side is no registered session; its route expires all the same.
        legs = [route.bank for key, route in self.routes.items()
                if route.remote is not None and key == route.bank.connection_id]
        for session in [*sessions, *legs]:
            route = self.routes.get(session.connection_id)
            if not route or session is not route.bank or session.writer.is_closing():
                continue
            if route.revoked:
                await self.close_route(route.line)
                continue
            reset_since = route.bank_reset_since
            wait_since = reset_since if reset_since is not None else route.bank_wait_since
            if wait_since is not None and monotonic() - wait_since >= BANK_RESPONSE_SILENCE_SECONDS:
                session.response_timeout = ('bank_slot_reset_timeout' if reset_since is not None
                                            else 'bank_slot_response_timeout')
                if route.remote is not None:
                    self.owner.expire(route)
                else:
                    self.expire_tcp_socket(session)

    async def flush_card_diagnostics(self, routes):
        # A route over a leg has no route row on this node to hold its trace and reports.
        snapshots = [(route, tuple(route.trace.items) if route.trace.dirty else (), route.startup, route.card_report)
                     for route in routes if route.remote is None and (route.trace.dirty or route.card_report is not None)]
        events = tuple(self.card_events)
        self.card_events.clear()
        if not (snapshots or events):
            return
        try:
            await asyncio.to_thread(self.write_card_diagnostics, snapshots, events)
        except DatabaseError:
            self.card_events.extendleft(reversed(events))
            raise
        for route, items, _, report in snapshots:
            if items and route.trace.items[-1] is items[-1]:
                route.trace.dirty = False
            if route.card_report is report:
                route.card_report = None

    def write_card_diagnostics(self, snapshots, events):
        with self.connect(self.settings) as db, db.write_transaction():
            for session, peer, command, size, reason, at, result in events:
                self.write_relay_event(db, session, peer, command, size, reason, at, result)
            for route, items, startup, report in snapshots:
                if items:
                    route.trace.persist(db, route, items=items)
                if startup is not None:
                    self.write_physical_startup(db, route, startup)
                if report is not None:
                    self.write_physical_card_report(db, route, report)

    async def reset_after_reply(self, route, session, frame, peer, startup, tracked, repeated):
        # Fence previous gateway evidence before resetting a card that replied.
        until = monotonic() + ROUTE_HANDSHAKE_WAIT_SECONDS
        try:
            while self.live_physical_route(route, session) and not route.revoked:
                checked_at = monotonic()
                expires = route.authorized_until
                if route.bank.bank_update is None:
                    try:
                        saved = await asyncio.to_thread(self.try_save_reset, route, startup)
                    except DatabaseError:
                        saved = None
                    if saved is False:
                        return
                    if (saved and self.live_physical_route(route, session) and not route.revoked
                            and route.bank.bank_update is None and route.authorized_until == expires):
                        route.authorized_until = checked_at + ROUTE_AUTHORIZATION_SECONDS
                        self.send_reset(route, session, frame, peer, startup, tracked, repeated)
                        return
                if monotonic() >= until:
                    LOG.warning('Remote SIM reset fence timed out on endpoint %s', session.wire_id)
                    self.note_event(session, peer, 50, 0, 'relay_database_unavailable', result='pending')
                    return
                await asyncio.sleep(0.25)
        finally:
            route.reset_task = None

    def try_save_reset(self, route, startup):
        if route.remote is not None:
            return True
        with self.connect(self.settings) as db, db.raw.transaction():
            db.execute("SET LOCAL statement_timeout='2s'")
            db.execute("SET LOCAL lock_timeout='100ms'")
            if not self.valid_pair(self.current_pair(db, route), route):
                return False
            if self.write_physical_startup(db, route, startup):
                return True
            return db.execute(
                'SELECT 1 FROM native_sim_routes WHERE binding_id=? AND generation=? AND line_session=? '
                'AND bank_session=? AND closed_at IS NULL AND reset_at=?',
                (route.binding_id, route.generation, route.line.connection_id, route.bank.connection_id, startup.reset_at),
            ).fetchone() is not None

    def write_physical_startup(self, db, route, startup):
        updated = db.execute(
            'UPDATE native_sim_routes SET reset_at=?,atr_at=?,observed_at=clock_timestamp(),'
            'card_at=CASE WHEN reset_at IS DISTINCT FROM ? THEN NULL ELSE card_at END '
            'WHERE binding_id=? AND generation=? AND line_session=? AND bank_session=? AND closed_at IS NULL '
            'AND (reset_at IS NULL OR reset_at<=?) AND (reset_at IS DISTINCT FROM ? OR atr_at IS DISTINCT FROM ?) '
            'RETURNING slot_id',
            (startup.reset_at, startup.atr_at, startup.reset_at, route.binding_id, route.generation,
             route.line.connection_id, route.bank.connection_id, startup.reset_at, startup.reset_at, startup.atr_at),
        ).fetchone()
        if updated and startup.atr is not None:
            pair = self.current_pair(db, route)
            if self.valid_pair(pair, route):
                card_diagnostics.observe_bank_atr(db, updated['slot_id'], route.bank.connection_id, startup.atr,
                                                  sim_id=pair['sim_id'])
        return updated is not None

    def write_physical_card_report(self, db, route, report):
        peer, size, at = report
        current = db.execute(
            'UPDATE native_sim_routes SET card_at=?,observed_at=clock_timestamp() '
            'WHERE binding_id=? AND generation=? AND line_session=? AND bank_session=? '
            'AND closed_at IS NULL AND card_at IS NULL AND reset_at<=? RETURNING attempt_id',
            (at, route.binding_id, route.generation, route.line.connection_id, route.bank.connection_id, at),
        ).fetchone()
        if current:
            self.extend_report_lease(db, current['attempt_id'])
            self.write_relay_event(db, route.bank, peer, 0, size, 'card_response_relay', at, 'observed')
            # A fresh gateway report can arrive before this checkpoint is saved.
            recent = db.execute(
                'SELECT o.line_id,o.iccid,o.imsi FROM bindings b JOIN gateway_sim_observations o ON o.line_id=b.line_id '
                'JOIN gateway_credentials c ON c.generation=o.generation WHERE b.id=? AND o.observed_at>=?',
                (route.binding_id, at),
            ).fetchone()
            if recent:
                observe_gateway(db, recent['line_id'], recent['iccid'], recent['imsi'])

    @staticmethod
    def extend_report_lease(db, attempt_id):
        db.execute("UPDATE job_attempts SET lease_until=GREATEST(lease_until,LEAST("
                   "clock_timestamp()+?*interval '1 second',dispatch_started_at+?*interval '1 second')) "
                   "WHERE id=? AND phase='dispatching' AND lease_until>clock_timestamp()",
                   (CARD_REPORT_SECONDS, MAX_ASSIGNMENT_SECONDS, attempt_id))

    def checkpoint(self, route, session, peer, frame, stage, reason):
        with self.connect(self.settings) as db, db.write_transaction():
            update = {'reset': 'reset_at=clock_timestamp(),atr_at=NULL,card_at=NULL',
                      'card': 'card_at=clock_timestamp()'}[stage]
            current = db.execute(f'UPDATE native_sim_routes SET {update},observed_at=clock_timestamp() '
                                 'WHERE binding_id=? AND generation=? AND line_session=? AND closed_at IS NULL '
                                 'RETURNING attempt_id', (route.binding_id, route.generation, route.line.connection_id)).fetchone()
            if current and stage == 'card':
                self.extend_report_lease(db, current['attempt_id'])
                if route.local:
                    db.execute("UPDATE softsim_sessions SET expires_at=GREATEST(expires_at,clock_timestamp()+?*interval '1 second') "
                               'WHERE fence=? AND ended_at IS NULL AND expires_at>clock_timestamp()',
                               (CARD_REPORT_SECONDS, route.local.card.grant.fence))
            self.write_event(db, session, peer, frame, 'observed', reason)

    def mark_card_started(self, route):
        # Record dispatch before writing. An uncertain exchange needs a fresh
        # bank socket and a new reset, with no replay of the old command.
        if route.remote is not None:
            return True
        with self.connect(self.settings) as db, db.write_transaction():
            return db.execute(
                'UPDATE native_sim_routes r SET card_started_at=clock_timestamp() FROM bindings b '
                "WHERE b.id=r.binding_id AND b.generation=r.generation AND b.desired_state='bound' "
                'AND r.binding_id=? AND r.generation=? AND r.line_session=? AND r.bank_session=? '
                'AND r.closed_at IS NULL RETURNING r.binding_id',
                (route.binding_id, route.generation, route.line.connection_id, route.bank.connection_id),
            ).fetchone() is not None

    def event(self, session, peer, frame, result, reason):
        if session.mode == PEER_MODE:
            return
        with self.connect(self.settings) as db, db.write_transaction():
            self.write_event(db, session, peer, frame, result, reason)

    def note_card_event(self, session, peer, frame, reason):
        self.note_event(session, peer, frame.command, len(frame.payload), reason)

    def note_event(self, session, peer, command, size, reason, *, at=None, result='observed'):
        self.card_events.append((session, peer, command, size, reason, at or datetime.now(timezone.utc), result))

    @staticmethod
    def write_relay_event(db, session, peer, command, size, reason, at, result):
        if session.mode == PEER_MODE:
            return
        device_connections.write(db, 'sim', session.mode, result, peer, session.device_id, session.ordinal,
                                 reason=reason, wire_id=session.wire_id, role=session.role, command=command,
                                 payload_bytes=size, at=at)

    def control_event(self, session, command, reason):
        if session.mode == PEER_MODE:
            return
        peer = session.writer.get_extra_info('peername')[:2]
        with self.connect(self.settings) as db, db.write_transaction():
            device_connections.write(db, 'sim', session.mode, 'observed', peer, session.device_id, session.ordinal,
                                     reason=reason, wire_id=session.wire_id, role=session.role, command=command)

    @staticmethod
    def write_event(db, session, peer, frame, result, reason):
        device_connections.write(db, 'sim', session.mode, result, peer, session.device_id, session.ordinal,
                                 reason=reason, wire_id=session.wire_id, role=session.role, command=frame.command,
                                 payload_bytes=len(frame.payload))
