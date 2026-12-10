"""Device listener conformance vectors from ``goipcontrol.remote_sim_listener`` (NODE-29).

Imported by ``tools/agent_vectors.py``, which writes ``agent/vectors/listener.json``.

- ``transport``: the MD5 frame signature, RC4 and the ``udp_rc4`` and ``tcp_rc4`` framing.
- ``plain``: the plain TCP packet reader. Firmware in plain TCP mode sends no lengths, so the
  reader splits frames by authenticated headers, ATR and Long Command layouts and receive
  gaps. The unchanged ``PlainTcpPackets`` runs on an event loop with a virtual clock and a
  scripted socket; each vector holds the arrival times of the bytes and every read result
  with its time.
- ``admission``: ``register`` and the frame checks of an established session against a
  scripted credential table. Database writes become recorded observations.
- ``sessions``: ``SimConnections.handle`` on the virtual clock with a recording route owner.
- ``datagrams``: the ``udp`` and ``udp_rc4`` registration path, ``SimDatagrams``: bursts of
  datagrams reach ``datagram_received`` before its queue is served, then ``run`` serves it.
"""

import asyncio
from contextlib import contextmanager
import random
import selectors
import struct
from unittest.mock import patch

from goipcontrol import device_connections, device_identity, native_simbank
from goipcontrol import remote_sim_listener as listener
from goipcontrol import remote_sim_registration as records
from goipcore import sim_transport as wire
from goipcore.remote import RC4
from goipcore.sim import DEVICE_MAGIC, signature


SOURCE = '192.0.2.20'
OTHER_SOURCE = '192.0.2.99'
PLAIN_SEED = 20261208
PLAIN_FUZZ_COUNT = 1000
ADMISSION_SEED = 20261209
ADMISSION_FUZZ_COUNT = 300
TRANSPORT_SEED = 20261210


def error_name(exc):
    return type(exc).__name__


# Virtual clock --------------------------------------------------------------------------

class VirtualSelector(selectors.DefaultSelector):
    """Moves the clock to the next timer instead of waiting when no file is ready."""

    clock = None

    def select(self, timeout=None):
        ready = super().select(0)
        if ready or timeout == 0:
            return ready
        if timeout is None:
            raise RuntimeError('The virtual clock has no pending timer')
        self.clock.now += timeout
        return []


class VirtualLoop(asyncio.SelectorEventLoop):
    def __init__(self):
        self.now = 0.0
        selector = VirtualSelector()
        selector.clock = self
        super().__init__(selector)

    def time(self):
        return self.now


def run_virtual(coroutine_function):
    with asyncio.Runner(loop_factory=VirtualLoop) as runner:
        return runner.run(coroutine_function())


def at(loop):
    return round(loop.time(), 6)


# Scripted credentials -------------------------------------------------------------------

ENDPOINTS = (
    # generation, device, ordinal, role, wire_id, transport, source_ip, password, cipher
    ('gen-line-1', 'gw-1', 1, wire.MODULE, 101, 'tcp', SOURCE, b'linepw', b''),
    ('gen-line-2', 'gw-1', 2, wire.MODULE, 102, 'tcp', SOURCE, b'linepw', b''),
    ('gen-bank-1', 'bank-1', 2, wire.BANK, 202, 'tcp', SOURCE, b'bankpw', b''),
    ('gen-bank-any', 'bank-2', 3, wire.BANK, 303, 'tcp', None, b'anypw', b''),
    # Line 1 is listed last: startup candidates take the lowest ordinal, not the first row.
    # Line 3 has another key, which a device normally does not have.
    ('gen-rc4-line-3', 'gw-2', 3, wire.MODULE, 403, 'tcp_rc4', SOURCE, b'rc4line', b'rc4-key-other'),
    ('gen-rc4-line-2', 'gw-2', 2, wire.MODULE, 402, 'tcp_rc4', SOURCE, b'rc4line', b'rc4-key-gw2'),
    ('gen-rc4-line', 'gw-2', 1, wire.MODULE, 401, 'tcp_rc4', SOURCE, b'rc4line', b'rc4-key-gw2'),
    ('gen-rc4-shared', 'gw-6', 1, wire.MODULE, 901, 'tcp_rc4', SOURCE, b'sharedpw', b'rc4-key-gw2'),
    ('gen-rc4-bank', 'bank-3', 1, wire.BANK, 501, 'tcp_rc4', SOURCE, b'rc4bank', b'rc4-key-bank3'),
    ('gen-udp-line', 'gw-3', 1, wire.MODULE, 601, 'udp', None, b'udppw', b''),
    ('gen-udprc4-line', 'gw-4', 1, wire.MODULE, 701, 'udp_rc4', SOURCE, b'udprc4', b'udp-rc4-key'),
    ('gen-broken', 'gw-5', 1, wire.MODULE, 801, 'tcp', None, b'brokenpw', b''),
)
FIELDS = ('generation', 'device_id', 'ordinal', 'role', 'wire_id', 'transport', 'source_ip', 'password', 'cipher')
UNDECRYPTABLE = {'gen-broken'}


def endpoint_vectors():
    return [{**{key: (value.decode() if isinstance(value, bytes) else value) for key, value in zip(FIELDS, entry)},
             'readable': entry[0] not in UNDECRYPTABLE} for entry in ENDPOINTS]


class FakeRows:
    def __init__(self, rows):
        self.rows = rows

    def fetchone(self):
        return self.rows[0] if self.rows else None

    def fetchall(self):
        return list(self.rows)


class FakeDb:
    """Answers the credential queries of ``remote_sim_listener`` from scripted state."""

    def __init__(self, state):
        self.state = state
        self.entries = [dict(zip(FIELDS, entry)) for entry in ENDPOINTS]
        for entry in self.entries:
            entry['tcp_connection_id'] = state['connections'].get(entry['generation'])

    def __enter__(self):
        return self

    def __exit__(self, *_):
        return False

    @contextmanager
    def write_transaction(self):
        yield

    def matching(self, source, transport):
        return [entry for entry in self.entries
                if entry['source_ip'] in (source, None) and entry['transport'] == transport]

    def execute(self, sql, params=()):
        state = self.state
        if sql == records.ENABLED_ENDPOINTS + 'AND c.role=? AND c.wire_id=?':
            return FakeRows([entry for entry in self.entries if (entry['role'], entry['wire_id']) == params])
        if sql == records.ENABLED_ENDPOINTS + 'AND c.generation=?':
            return FakeRows([entry for entry in self.entries
                             if entry['generation'] == params[0] and entry['generation'] not in state['disabled']])
        if sql == listener.MATCHING_SOURCE + ' AND c.generation=?':
            return FakeRows([entry for entry in self.matching(*params[:2]) if entry['generation'] == params[2]])
        if sql == listener.MATCHING_SOURCE + ' AND c.role=? AND c.wire_id=?':
            return FakeRows([entry for entry in self.matching(*params[:2])
                             if (entry['role'], entry['wire_id']) == params[2:]])
        if sql == listener.MATCHING_SOURCE + ' AND c.device_id=? AND c.role=? AND c.wire_id=?':
            return FakeRows([entry for entry in self.matching(*params[:2])
                             if (entry['device_id'], entry['role'], entry['wire_id']) == params[2:]])
        if sql.startswith('SELECT DISTINCT ON (device_id) * FROM ('):
            first = {}
            for entry in sorted(self.matching(*params), key=lambda item: (item['device_id'], item['ordinal'])):
                first.setdefault(entry['device_id'], entry)
            return FakeRows(list(first.values()))
        if sql.startswith('SELECT 1 FROM remote_sim_credentials WHERE generation=? AND last_seen>'):
            return FakeRows([{'1': 1}] if params[0] in state['recent'] else [])
        if sql.startswith('UPDATE remote_sim_credentials SET last_seen='):
            command, connection, generation = params
            state['observed'].append(['seen', generation, command, connection])
            state['connections'][generation] = connection
            state['recent'].add(generation)
            return FakeRows([{'last_seen': 'registered'}])
        if sql.startswith('SELECT 1 FROM devices d LEFT JOIN device_setup'):
            return FakeRows([{'1': 1}] if params[0] in state['smbt32'] else [])
        raise AssertionError('Unexpected listener query: ' + sql[:80])


def decrypt(_key, entry):
    if entry['generation'] in UNDECRYPTABLE:
        raise listener.InvalidTag
    return entry['password'], entry['cipher']


@contextmanager
def scripted(state):
    def write(_db, kind, transport, status, peer, device_id, ordinal, **details):
        state['observed'].append(['connection', status, device_id, ordinal, details.get('reason'),
                                  details.get('command')])

    def record(_db, entry, frame, _peer, _connection_id, _established, _identities=None):
        state['observed'].append(['bank', entry['generation'], frame.command])
        return entry['generation'] not in state['stale_bank']

    def save_imei(_db, device_id, ordinal, _kind, _generation, value):
        state['observed'].append(['imei', device_id, ordinal, value])

    with patch.object(records, 'decrypt', decrypt), patch.object(device_connections, 'write', write), \
            patch.object(native_simbank, 'record', record), patch.object(device_identity, 'save_imei', save_imei):
        yield lambda _settings: FakeDb(state)


def new_state(**values):
    state = {'connections': {}, 'disabled': set(), 'recent': set(), 'smbt32': set(), 'stale_bank': set(),
             'observed': []}
    state.update({key: set(value) if isinstance(value, list) else value for key, value in values.items()})
    return state


def state_vector(state):
    return {'connections': state['connections'], 'disabled': sorted(state['disabled']),
            'recent': sorted(state['recent']), 'smbt32': sorted(state['smbt32']),
            'stale_bank': sorted(state['stale_bank'])}


# Frames ---------------------------------------------------------------------------------

def raw_frame(wire_id, command, role, sequence, password, body=b'', *, magic=DEVICE_MAGIC):
    return struct.pack('<IIHHi', magic, wire_id, command, role, sequence) + signature(password, sequence, wire_id) + body


def tcp_rc4(raw, key):
    return RC4(key).update(raw[:4] + struct.pack('<I', len(raw) + 4) + raw[4:])


# Transport ------------------------------------------------------------------------------

def outcome(function, *args, **kwargs):
    try:
        value = function(*args, **kwargs)
    except ValueError as exc:
        return {'error': error_name(exc)}
    return {'hex': value.hex()} if isinstance(value, bytes) else {'value': value}


def transport_vectors():
    rng = random.Random(TRANSPORT_SEED)
    signatures = []
    for key, sequence, wire_id in (
        (b'linepw', 5, 101), (b'linepw', -1, 101), (b'linepw', -2**31, 0xFFFFFFFF), (b'x', 2**31 - 1, 1),
        (b'', 1, 1), (b'a\0b', 1, 1), (b'k' * 40, -2**31, 0xFFFFFFFF), (b'k' * 41, -2**31, 0xFFFFFFFF),
        (b'k' * 44, 0, 1), (b'k' * 45, 10, 1), (b'k' * 62, 0, 1), (b'k' * 63, 0, 0),
    ):
        signatures.append({'key': key.hex(), 'sequence': sequence, 'wire_id': wire_id,
                           **outcome(signature, key, sequence, wire_id)})
    for _ in range(40):
        key = bytes(rng.randrange(1, 256) for _ in range(rng.randrange(1, 50)))
        sequence, wire_id = rng.randrange(-2**31, 2**31), rng.randrange(0, 2**32)
        signatures.append({'key': key.hex(), 'sequence': sequence, 'wire_id': wire_id,
                           **outcome(signature, key, sequence, wire_id)})
    rc4 = []
    for _ in range(20):
        key = rng.randbytes(rng.randrange(1, 140))
        data = rng.randbytes(rng.randrange(0, 600))
        rc4.append({'key': key.hex(), 'data': data.hex(), 'hex': RC4(key).update(data).hex()})

    frame = raw_frame(401, 1, wire.MODULE, 9, b'rc4line')
    control = wire.ControlFrame(401, 92).encode()
    encode = []
    for raw, transport, key, max_frame in (
        (frame, 'udp', b'', wire.MAX_FRAME), (frame, 'udp_rc4', b'k1', wire.MAX_FRAME),
        (frame, 'tcp_rc4', b'k2', wire.MAX_FRAME), (control, 'tcp_rc4', b'k2', wire.MAX_FRAME),
        (control[:11], 'tcp_rc4', b'k2', wire.MAX_FRAME), (b'\0' * 12, 'udp', b'', wire.MAX_FRAME),
        (frame, 'tcp', b'', wire.MAX_FRAME), (frame, 'udp_rc4', b'', wire.MAX_FRAME),
        (frame + b'x' * 4060, 'tcp_rc4', b'k2', wire.MAX_FRAME), (frame + b'x' * 4059, 'tcp_rc4', b'k2', wire.MAX_FRAME),
        (frame + b'x' * 4064, 'udp', b'', wire.MAX_FRAME), (frame + b'x' * 4065, 'udp', b'', wire.MAX_FRAME),
        (frame, 'tcp_rc4', b'k2', 35), (frame, 'tcp_rc4', b'k2', 36),
    ):
        encode.append({'raw': raw.hex(), 'transport': transport, 'key': key.hex(), 'max_frame': max_frame,
                       **outcome(wire.encode_transport, raw, transport, key, max_frame=max_frame)})
    udp = []
    for data, transport, key in ((frame, 'udp', b''), (frame, 'udp_rc4', b'k1'), (frame[:11], 'udp', b''),
                                 (frame, 'tcp_rc4', b'k1'), (b'z' * 4097, 'udp', b''), (frame, 'udp_rc4', b'')):
        udp.append({'data': data.hex(), 'transport': transport, 'key': key.hex(),
                    **outcome(wire.udp_frame, data, transport, key)})

    sizes = []
    prefix_sources = [tcp_rc4(frame, b'k3')[:8], tcp_rc4(control, b'k3')[:8], tcp_rc4(frame + b'p' * 100, b'k3')[:8]]
    for prefix in prefix_sources:
        for key, max_frame in ((b'k3', wire.MAX_FRAME), (b'k4', wire.MAX_FRAME), (b'k3', 40), (b'k3', 16)):
            sizes.append({'prefix': prefix.hex(), 'key': key.hex(), 'max_frame': max_frame,
                          **outcome(wire.encrypted_frame_size, prefix, key, max_frame)})
    sizes.append({'prefix': prefix_sources[0][:7].hex(), 'key': '6b33', 'max_frame': wire.MAX_FRAME,
                  **outcome(wire.encrypted_frame_size, prefix_sources[0][:7], b'k3', wire.MAX_FRAME)})
    for length in (15, 16, 4096, 4097):
        prefix = RC4(b'k3').update(struct.pack('<II', DEVICE_MAGIC, length))
        sizes.append({'prefix': prefix.hex(), 'key': '6b33', 'max_frame': wire.MAX_FRAME,
                      **outcome(wire.encrypted_frame_size, prefix, b'k3', wire.MAX_FRAME)})

    streams = []
    for index in range(60):
        key = b'stream-key-%d' % (index % 3)
        max_frame = rng.choice((wire.MAX_FRAME, listener.MAX_PACKET + 4, 64))
        frames = []
        for _ in range(rng.randrange(0, 5)):
            frames.append(raw_frame(rng.randrange(1, 900), rng.choice((0, 1, 50)), wire.MODULE, rng.randrange(-9, 99),
                                    b'pw', rng.randbytes(rng.randrange(1, 90))))
        data = b''.join(tcp_rc4(item, key) for item in frames)
        if index % 5 == 1 and data:
            data = bytearray(data)
            data[rng.randrange(len(data))] ^= 1 << rng.randrange(8)
            data = bytes(data)
        if index % 7 == 2:
            data = data[:rng.randrange(len(data) + 1)]
        cuts = sorted(rng.sample(range(1, len(data)), min(len(data) - 1, rng.randrange(0, 6)))) if len(data) > 1 else []
        chunks = [data[start:end] for start, end in zip([0, *cuts], [*cuts, len(data)])]
        decoder_key = b'' if index == 59 else key
        result = {'key': decoder_key.hex(), 'max_frame': max_frame, 'chunks': [chunk.hex() for chunk in chunks]}
        try:
            decoder = wire.EncryptedFrames(decoder_key, max_frame)
        except ValueError as exc:
            streams.append({**result, 'error': error_name(exc), 'at': None, 'frames': []})
            continue
        out, failed = [], None
        for position, chunk in enumerate(chunks):
            try:
                out.extend(item.hex() for item in decoder.feed(chunk))
            except ValueError as exc:
                failed = {'error': error_name(exc), 'at': position}
                break
        if failed is None:
            try:
                decoder.eof()
                failed = {'error': None, 'at': None}
            except ValueError as exc:
                failed = {'error': error_name(exc), 'at': len(chunks)}
        streams.append({**result, **failed, 'frames': out})
    return {'signatures': signatures, 'rc4': rc4, 'encode': encode, 'udp': udp, 'sizes': sizes, 'streams': streams}


# Plain TCP reader -----------------------------------------------------------------------

IDENTITIES = {entry[4]: listener.PlainIdentity(entry[4], entry[3], entry[7]) for entry in ENDPOINTS
              if entry[5] == 'tcp' and entry[0] not in UNDECRYPTABLE}
GAPS = (0.0, 0.004, 0.012, 0.019, 0.021, 0.05, 0.099, 0.101, 0.2, 0.249, 0.251, 0.6, 2.0, 4.99, 5.01, 30.0)
IDLE = (60.0, 35.0, 25.0, 5.0, 1.0, 0.3)


def plain_run(scenario):
    state = new_state()

    async def main():
        loop = asyncio.get_running_loop()
        reader = asyncio.StreamReader()
        for when, data in scenario['chunks']:
            loop.call_at(when, reader.feed_data, bytes.fromhex(data))
        if scenario['eof'] is not None:
            loop.call_at(scenario['eof'], reader.feed_eof)
        packets = listener.PlainTcpPackets(reader)
        with scripted(state) as connect:
            async def startup(header):
                return listener.plain_startup_identity(None, None, SOURCE, header, connect)

            results = []
            for context in scenario['reads']:
                session = IDENTITIES.get(context['session'])
                deadline = asyncio.timeout(context['idle'])
                try:
                    async with deadline:
                        packet = await packets.read(
                            session, startup, established=context['established'],
                            expecting_bank_atr=lambda: context['bank_atr'],
                            get_response_size=lambda: context['read_size'])
                    entry = {'packet': packet.hex()}
                except asyncio.IncompleteReadError as exc:
                    entry = {'error': 'incomplete', 'partial': exc.partial.hex(), 'expected': exc.expected}
                except TimeoutError:
                    entry = {'error': 'timeout', 'idle': deadline.expired()}
                except ValueError:
                    entry = {'error': 'invalid'}
                entry.update(at=at(loop), command=packets.command,
                             bad=packets.bad_header.hex() if packets.bad_header is not None else None)
                if packets.bad_header is not None and 'error' not in entry:
                    try:
                        entry['recovered'] = await packets.recover_header(session, deadline.when())
                    except TimeoutError:
                        entry['recovered'] = 'timeout'
                    entry['recovered_at'] = at(loop)
                results.append(entry)
                if 'error' in entry or entry.get('recovered', True) is not True:
                    break
            return results, packets.pending.hex()

    results, pending = run_virtual(main)
    return {**scenario, 'expect': results, 'pending': pending}


def atr(rng, *, protocols=False, valid=True):
    historical = rng.randbytes(rng.randrange(0, 15 if protocols else 16))
    if not protocols:
        return bytes([0x3B, len(historical)]) + historical
    raw = bytes([0x3B, 0x80 | len(historical), 0x01]) + historical
    check = 0
    for byte in raw[1:]:
        check ^= byte
    return raw + bytes([check ^ (0 if valid else 0x5A)])


def digits(rng, count, alphabet='0123456789'):
    return ''.join(rng.choice(alphabet) for _ in range(count)).encode()


def body(rng, role, command):
    if command == 0:
        if role == wire.BANK:
            choice = rng.randrange(6)
            if choice == 0:
                return atr(rng)
            if choice == 1:
                return atr(rng, protocols=True, valid=rng.random() < 0.8)
            if choice == 2:
                size = rng.choice((3, 10, 18, 25, 259))
                return b'\xc0' + rng.randbytes(size - 3) + rng.choice((b'\x90\x00', b'\x61\x10', b'\x6a\x82', b'\x60\x00'))
            if choice == 3:
                return rng.choice((b'\x90\x00', b'\x9f\x16', b'\xa4', b'\x61\x0f'))
        return rng.randbytes(rng.randrange(1, 40))
    if command == 76:
        return digits(rng, rng.choice((15, 15, 14)))
    if command == 77:
        return digits(rng, rng.randrange(18, 23)) + b'F' * rng.randrange(0, 3)
    if command in wire.MODULE_TEXT_REPORTS:
        return bytes(rng.randrange(32, 127) for _ in range(rng.choice((0, 1, 15, 60, 300))))
    if command == 100:
        return rng.randbytes(8)
    return b''


BANK_COMMANDS = (0, 0, 0, 1, 1, 10, 11, 93, 76, 77, 77, 201)
MODULE_COMMANDS = (0, 0, 1, 1, 3, 50, 200, 101, 20, 31, 71, 72, 73, 74, 100)


def element(rng, identity):
    commands = BANK_COMMANDS if identity.role == wire.BANK else MODULE_COMMANDS
    command = rng.choice(commands)
    sequence = rng.randrange(-5, 3000)
    password = identity.password
    wire_id = identity.wire_id
    role = identity.role
    flaw = rng.random()
    if flaw < 0.04:
        password = b'wrongpw'
    elif flaw < 0.06:
        wire_id += 1
    elif flaw < 0.08:
        role = wire.MODULE if role == wire.BANK else wire.BANK
    raw = raw_frame(wire_id, command, role, sequence, password, body(rng, identity.role, command))
    if flaw > 0.97:
        raw = rng.randbytes(rng.randrange(1, 12)) + raw
    elif flaw > 0.95:
        raw = raw[:rng.randrange(1, len(raw))]
    return raw, command


def plain_fuzz(rng, index):
    identity = IDENTITIES[rng.choice((101, 202, 202, 303))]
    parts = [element(rng, identity) for _ in range(rng.randrange(1, 6))]
    data = b''.join(raw for raw, _ in parts)
    cuts = sorted(rng.sample(range(1, len(data)), min(len(data) - 1, rng.randrange(0, 8))))
    now = 0.5 + rng.random() * 1e-3
    chunks = []
    for start, end in zip([0, *cuts], [*cuts, len(data)]):
        chunks.append([round(now, 7), data[start:end].hex()])
        now += rng.choice(GAPS) + 1e-5 + rng.random() * 1e-4
    eof = round(now + rng.choice(GAPS) + 1e-5 + rng.random() * 1e-4, 7) if rng.random() < 0.6 else None
    reads = []
    sizes = [len(body_) for body_ in (raw[32:] for raw, command in parts if command == 0) if body_[:1] == b'\xc0']
    established = rng.random() < 0.7
    for _ in range(len(parts) + 2):
        reads.append({
            'session': identity.wire_id if rng.random() < 0.8 else rng.choice((None, None, 101, 202)),
            'established': established or rng.random() < 0.1,
            'bank_atr': rng.random() < 0.7,
            'read_size': rng.choice(sizes) if sizes and rng.random() < 0.6 else rng.choice((None, None, 5, 259)),
            'idle': rng.choice(IDLE),
        })
    return {'name': f'fuzz_{index:03d}', 'chunks': chunks, 'eof': eof, 'reads': reads}


def plain_case(name, timed, reads, eof=None):
    chunks = [[round(when, 7), data.hex()] for when, data in timed]
    return plain_run({'name': name, 'chunks': chunks, 'eof': eof, 'reads': reads})


def plain_reads(count, session, **values):
    context = {'session': session, 'established': True, 'bank_atr': False, 'read_size': None, 'idle': 60.0}
    return [{**context, **values} for _ in range(count)]


def plain_handwritten():
    bank, line = IDENTITIES[202], IDENTITIES[101]

    def signed(identity, command, sequence, payload=b'', password=None):
        return raw_frame(identity.wire_id, command, identity.role, sequence, password or identity.password, payload)

    keepalive = signed(bank, 1, 9)
    cases = [
        plain_case('card_data_over_the_limit', [(0.5003, signed(bank, 0, 3, b'\x11' * 1000) + keepalive)],
                   plain_reads(2, 202)),
        plain_case('card_data_at_the_limit', [(0.5003, signed(bank, 0, 3, b'\x11' * 992) + keepalive)],
                   plain_reads(2, 202)),
        plain_case('long_block_ending_in_procedure_byte', [(0.5003, signed(bank, 0, 3, b'\xc0' + b'\x22' * 7 + b'\x60\x00'))],
                   plain_reads(2, 202, read_size=10)),
        plain_case('long_block_status', [(0.5003, signed(bank, 0, 3, b'\xc0' + b'\x22' * 7 + b'\x90\x00') + keepalive[:5])],
                   plain_reads(2, 202, read_size=10)),
        plain_case('recovery_beyond_the_limit', [(0.5003, signed(line, 1, 3, password=b'wrong') + b'\x33' * 1100),
                                                 (0.5207, signed(line, 1, 4))], plain_reads(2, 101)),
        plain_case('recovery_within_the_limit', [(0.5003, signed(line, 1, 3, password=b'wrong') + b'\x33' * 900),
                                                 (0.5207, signed(line, 1, 4))], plain_reads(2, 101)),
        plain_case('module_log_over_the_limit', [(0.5003, signed(line, 71, 3) + b'a' * 1100)], plain_reads(2, 101)),
        plain_case('iccid_then_split_header', [(0.5003, signed(bank, 77, 3, b'8970101234567890123F') + keepalive[:10]),
                                               (0.6001, keepalive[10:])], plain_reads(3, 202)),
        plain_case('startup_iccid_without_session', [(0.5003, signed(bank, 77, 3, b'89701012345678901234'))],
                   plain_reads(2, None, established=False)),
        plain_case('atr_then_partial_magic', [(0.5003, signed(bank, 0, 3, bytes.fromhex('3b02aabb')) + keepalive[:3]),
                                              (0.7001, keepalive[3:])], plain_reads(3, 202, bank_atr=True)),
    ]
    return cases


def plain_vectors():
    rng = random.Random(PLAIN_SEED)
    return plain_handwritten() + [plain_run(plain_fuzz(rng, index)) for index in range(PLAIN_FUZZ_COUNT)]


# Admission ------------------------------------------------------------------------------

def admitted_vector(result):
    if isinstance(result, listener.Rejected):
        return {'rejected': result.reason, 'wire_id': result.wire_id, 'role': result.role, 'command': result.command}
    return {'generation': result.generation, 'reply': result.reply.hex() if result.reply is not None else None,
            'frame': result.frame.encode().hex(), 'device_id': result.device_id, 'ordinal': result.ordinal,
            'registered': result.registered_at is not None, 'smbt32': result.smbt32}


def register_case(name, state, packet, source, transport, generation=None, connection_id=None, established=False):
    before = state_vector(state)
    with scripted(state) as connect:
        result = listener.register(None, None, packet, source, transport, generation, port=40001,
                                   connection_id=connection_id, established=established, startup_identities={},
                                   connect=connect)
    return {'name': name, 'state': before, 'packet': packet.hex(), 'source': source,
            'transport': transport, 'generation': generation, 'connection_id': connection_id,
            'established': established, 'expect': admitted_vector(result), 'observed': state['observed']}


BY_WIRE = {entry[4]: entry for entry in ENDPOINTS}


def encode_for(transport, raw, cipher):
    if transport == 'tcp_rc4':
        return tcp_rc4(raw, cipher)
    if transport == 'udp_rc4':
        return RC4(cipher).update(raw)
    return raw


def admission_fuzz(rng, index):
    entry = BY_WIRE[rng.choice(tuple(BY_WIRE))]
    generation_name, device, ordinal, role, wire_id, transport, source_ip, password, cipher = entry
    commands = BANK_COMMANDS if role == wire.BANK else MODULE_COMMANDS
    command = rng.choice((*commands, 1, 1, 3, 101, 72, 30)) if role == wire.MODULE else rng.choice((*commands, 1, 1))
    if role == wire.BANK and command in (3, 101, 72, 30):
        command = 1
    flaw = rng.random()
    frame_password, frame_wire, frame_role = password, wire_id, role
    if flaw < 0.06:
        frame_password = b'wrongpw'
    elif flaw < 0.10:
        frame_wire = rng.choice(tuple(BY_WIRE))
    elif flaw < 0.13:
        frame_role = wire.MODULE if role == wire.BANK else wire.BANK
    payload = body(rng, role, command)
    raw = raw_frame(frame_wire, command, frame_role, rng.randrange(-3, 5000), frame_password, payload)
    if flaw > 0.97:
        raw = raw[:rng.randrange(8, len(raw))]
    elif flaw > 0.95:
        raw = raw + rng.randbytes(rng.randrange(1, 8))
    send_transport = transport if rng.random() < 0.88 else rng.choice(('tcp', 'tcp_rc4', 'udp', 'udp_rc4'))
    key = cipher if rng.random() < 0.9 else b'wrong-key'
    if not key and send_transport.endswith('_rc4'):
        key = b'rc4-key-gw2'
    packet = encode_for(send_transport, raw, key)
    if rng.random() < 0.03:
        packet = packet[:rng.randrange(0, 40)]
    source = source_ip or SOURCE
    if rng.random() < 0.08:
        source = OTHER_SOURCE
    established = rng.random() < 0.5
    tcp = send_transport.startswith('tcp')
    connection_id = rng.choice(('conn-1', 'conn-2')) if tcp else None
    generation = None
    if established or rng.random() < 0.2:
        generation = generation_name if rng.random() < 0.9 else rng.choice([item[0] for item in ENDPOINTS])
    generations = [item[0] for item in ENDPOINTS]
    state = new_state(
        connections={name: rng.choice(('conn-1', 'conn-2', None)) for name in generations if rng.random() < 0.5},
        disabled=[name for name in generations if rng.random() < 0.05],
        recent=[name for name in generations if rng.random() < 0.6],
        smbt32=[item[1] for item in ENDPOINTS if rng.random() < 0.4],
        stale_bank=[name for name in generations if rng.random() < 0.1],
    )
    return register_case(f'fuzz_{index:03d}', state, packet, source, send_transport, generation, connection_id,
                         established)


def admission_handwritten():
    cases = []
    line = raw_frame(101, 1, wire.MODULE, 7, b'linepw')
    cases.append(register_case('plain_line_registers', new_state(), line, SOURCE, 'tcp', connection_id='conn-1'))
    cases.append(register_case('plain_line_keepalive_established', new_state(connections={'gen-line-1': 'conn-1'}),
                               line, SOURCE, 'tcp', 'gen-line-1', 'conn-1', True))
    cases.append(register_case('plain_line_stale_connection', new_state(connections={'gen-line-1': 'conn-2'}),
                               line, SOURCE, 'tcp', 'gen-line-1', 'conn-1', True))
    cases.append(register_case('source_mismatch', new_state(), line, OTHER_SOURCE, 'tcp', connection_id='conn-1'))
    cases.append(register_case('transport_mismatch', new_state(), line, SOURCE, 'udp'))
    cases.append(register_case('unknown_endpoint', new_state(), raw_frame(999, 1, wire.MODULE, 7, b'x'), SOURCE, 'tcp'))
    cases.append(register_case('credential_unavailable', new_state(), raw_frame(801, 1, wire.MODULE, 7, b'brokenpw'),
                               SOURCE, 'tcp'))
    cases.append(register_case('signature_mismatch', new_state(), raw_frame(101, 1, wire.MODULE, 7, b'nope'),
                               SOURCE, 'tcp'))
    cases.append(register_case('unsupported_probe', new_state(),
                               raw_frame(101, 100, wire.MODULE, 7, b'linepw', b'\0' * 8), SOURCE, 'tcp'))
    cases.append(register_case('relay_before_registration', new_state(),
                               raw_frame(101, 50, wire.MODULE, 7, b'linepw'), SOURCE, 'tcp', connection_id='conn-1'))
    cases.append(register_case('imei_report_early', new_state(),
                               raw_frame(101, 72, wire.MODULE, 7, b'linepw', b'356938035643809'), SOURCE, 'tcp',
                               connection_id='conn-1'))
    cases.append(register_case('bank_startup_atr', new_state(),
                               raw_frame(202, 0, wire.BANK, 3, b'bankpw', bytes.fromhex('3b00')), SOURCE, 'tcp',
                               connection_id='conn-1'))
    cases.append(register_case('smbt32_bank_registers', new_state(smbt32=['bank-1']),
                               raw_frame(202, 1, wire.BANK, 3, b'bankpw'), SOURCE, 'tcp', connection_id='conn-1'))
    cases.append(register_case('bank_record_stale', new_state(stale_bank=['gen-bank-1']),
                               raw_frame(202, 1, wire.BANK, 3, b'bankpw'), SOURCE, 'tcp', connection_id='conn-1'))
    rc4_line = raw_frame(402, 1, wire.MODULE, 7, b'rc4line')
    cases.append(register_case('rc4_second_line_startup', new_state(), tcp_rc4(rc4_line, b'rc4-key-gw2'), SOURCE,
                               'tcp_rc4', connection_id='conn-1'))
    cases.append(register_case('rc4_wrong_key', new_state(), tcp_rc4(rc4_line, b'other'), SOURCE, 'tcp_rc4',
                               connection_id='conn-1'))
    cases.append(register_case('udp_registration', new_state(), raw_frame(601, 1, wire.MODULE, 7, b'udppw'),
                               OTHER_SOURCE, 'udp'))
    cases.append(register_case('udp_rc4_report_needs_recent', new_state(),
                               RC4(b'udp-rc4-key').update(raw_frame(701, 31, wire.MODULE, 7, b'udprc4')), SOURCE,
                               'udp_rc4'))
    cases.append(register_case('udp_rc4_report_recent', new_state(recent=['gen-udprc4-line']),
                               RC4(b'udp-rc4-key').update(raw_frame(701, 31, wire.MODULE, 7, b'udprc4')), SOURCE,
                               'udp_rc4'))
    cases.append(register_case('too_short', new_state(), line[:31], SOURCE, 'tcp'))
    cases.append(register_case('rc4_line_key_differs', new_state(),
                               tcp_rc4(raw_frame(403, 1, wire.MODULE, 7, b'rc4line'), b'rc4-key-gw2'), SOURCE,
                               'tcp_rc4', connection_id='conn-1'))
    cases.append(register_case('rc4_first_failure_kept', new_state(),
                               tcp_rc4(raw_frame(402, 1, wire.MODULE, 7, b'wrong'), b'rc4-key-gw2'), SOURCE,
                               'tcp_rc4', connection_id='conn-1'))
    cases.append(register_case('udp_card_data_unsupported', new_state(),
                               struct.pack('<IIHHi', DEVICE_MAGIC, 601, 0, wire.MODULE, 1) + b'\0' * 16, SOURCE, 'udp'))
    cases.append(register_case('tcp_unknown_command_invalid', new_state(),
                               struct.pack('<IIHHi', DEVICE_MAGIC, 101, 999, wire.MODULE, 1) + b'\0' * 16, SOURCE, 'tcp'))
    return cases


def established_vectors(rng):
    cases = []
    for index in range(120):
        entry = BY_WIRE[rng.choice((101, 202, 401, 501, 601, 701))]
        _, _, _, role, wire_id, transport, _, password, cipher = entry
        command = rng.choice(BANK_COMMANDS if role == wire.BANK else MODULE_COMMANDS)
        flaw = rng.random()
        raw = raw_frame(wire_id if flaw > 0.1 else wire_id + 1, command, role, rng.randrange(-3, 900),
                        password if 0.1 < flaw < 0.9 or flaw > 0.2 else b'bad', body(rng, role, command))
        if flaw > 0.95:
            raw = raw[:rng.randrange(1, len(raw))]
        key = cipher if rng.random() < 0.9 else b'wrong-key'
        mode = transport if rng.random() < 0.9 else rng.choice(('tcp', 'tcp_rc4', 'udp', 'udp_rc4'))
        if mode.endswith('_rc4') and not key:
            key = b'k'
        packet = encode_for(mode, raw, key)
        admitted = listener.Admitted(None, entry[0], cipher, wire_id, role, password, None, entry[1], entry[2])
        result = listener.established_frame(packet, mode, admitted)
        cases.append({'packet': packet.hex(), 'mode': mode, 'wire_id': wire_id, 'role': role,
                      'password': password.decode(), 'cipher': cipher.decode(),
                      'expect': ({'frame': result.encode().hex()} if isinstance(result, wire.SignedFrame)
                                 else admitted_vector(result))})
    return cases


def startup_size_vectors(rng):
    cases = []
    for index in range(40):
        entry = BY_WIRE[rng.choice((401, 402, 501, 101))]
        cipher = entry[8] or b'k'
        raw = raw_frame(entry[4], rng.choice((1, 0, 77)), entry[3], 1, entry[7], rng.randbytes(rng.randrange(0, 30)))
        packet = tcp_rc4(raw, cipher if rng.random() < 0.85 else b'other')
        source = SOURCE if rng.random() < 0.9 else OTHER_SOURCE
        state = new_state()
        with scripted(state) as connect:
            size = listener.startup_packet_size(None, None, source, packet[:8], connect)
        cases.append({'prefix': packet[:8].hex(), 'source': source, 'expect': size})
    for length in (20, 35, 36, 4096, 4097):
        prefix = RC4(b'rc4-key-bank3').update(struct.pack('<II', DEVICE_MAGIC, length))
        with scripted(new_state()) as connect:
            size = listener.startup_packet_size(None, None, SOURCE, prefix, connect)
        cases.append({'prefix': prefix.hex(), 'source': SOURCE, 'expect': size})
    return cases


def admission_vectors():
    rng = random.Random(ADMISSION_SEED)
    return {'register': admission_handwritten() + [admission_fuzz(rng, index) for index in range(ADMISSION_FUZZ_COUNT)],
            'established': established_vectors(rng), 'startup_sizes': startup_size_vectors(rng)}


def generate():
    return {'format': 1, 'endpoints': endpoint_vectors(), 'transport': transport_vectors(), 'plain': plain_vectors(),
            'admission': admission_vectors(), 'sessions': session_vectors(), 'datagrams': datagram_vectors()}


# Connection loop ------------------------------------------------------------------------
#
# ``SimConnections.handle`` runs unchanged on the virtual clock. The route owner behind it
# is a stub that records every call; it answers ``keepalive`` as ``NativeRelay`` does
# (refused while the bank must register again, else echoed) and reports a physical route
# when the scenario has one. Database writes are recorded through the scripted credential
# table. One ordered log holds socket writes, relay calls and database writes.

PEER = (SOURCE, 40001)
SESSION_SEED = 20261211
SESSION_FUZZ_COUNT = 400


class Allowed:
    def __contains__(self, address):
        return str(address).startswith('192.0.2.')


class StubRoute:
    def __init__(self, log, loop):
        self.log, self.loop = log, loop

    def __setattr__(self, name, value):
        if name == 'authorized_until':
            self.log.append(['authorization_reset', at(self.loop)])
        super().__setattr__(name, value)


class StubRelay:
    def __init__(self, scenario, log, loop):
        self.scenario, self.log, self.loop = scenario, log, loop
        self.registered = None
        self.route = StubRoute(log, loop)

    def expects_bank_atr(self, session):
        return self.scenario['bank_atr']

    def bank_get_response_size(self, session):
        return self.scenario['read_size']

    def physical_route(self, session):
        return self.route if self.scenario['route'] and session is self.registered else None

    def leg_of(self, session):
        # No card leg: the scenarios run the listener of a node without Node Link.
        return None

    def keepalive(self, session, frame, peer):
        self.log.append(['keepalive', at(self.loop), frame.encode().hex()])
        if session.bank_requires_registration:
            return False
        session.send(frame.encode())
        return True

    def expire_tcp_socket(self, session):
        self.log.append(['expire', at(self.loop)])

    def note_event(self, session, peer, command, size, reason, *, at=None, result='observed'):
        self.log.append(['note', command, reason, result])

    async def register(self, session):
        self.registered = session
        # A binding waiting for an idle bank slot; card traffic from the slot clears it.
        session.idle_binding = ('binding', 1)
        self.log.append(['register', session.generation, session.wire_id, session.role, session.smbt32,
                         session.registered_at is not None])

    def control_event(self, session, command, reason):
        self.log.append(['control', command, reason])

    async def handle(self, session, frame, peer):
        self.log.append(['handle', at(self.loop), frame.encode().hex(), session.bank_requires_registration,
                         session.idle_binding is None])
        session.idle_binding = ('binding', 1)

    async def disconnect(self, session, peer, reason):
        self.log.append(['disconnect', at(self.loop), reason])


class StubWriter:
    def __init__(self, log, loop):
        self.log, self.loop = log, loop
        self.closing = False
        self.transport = self

    def get_extra_info(self, name):
        return PEER if name == 'peername' else None

    def get_write_buffer_size(self):
        return 0

    def write(self, data):
        self.log.append(['write', at(self.loop), data.hex()])

    async def drain(self):
        return None

    def is_closing(self):
        return self.closing

    def close(self):
        if not self.closing:
            self.log.append(['close', at(self.loop)])
        self.closing = True


async def run_now(function, *args, **kwargs):
    return function(*args, **kwargs)


def session_run(scenario):
    state = new_state(**scenario['state'])
    log = state['observed']
    errors = []

    async def main():
        loop = asyncio.get_running_loop()
        reader = asyncio.StreamReader()
        for when, data in scenario['chunks']:
            loop.call_at(when, reader.feed_data, bytes.fromhex(data))
        if scenario['eof'] is not None:
            loop.call_at(scenario['eof'], reader.feed_eof)
        if scenario.get('disable') is not None:
            when, generation = scenario['disable']
            loop.call_at(when, state['disabled'].add, generation)
        with scripted(state) as connect:
            connections = object.__new__(listener.SimConnections)
            connections.settings = connections.key = None
            connections.allowed = Allowed()
            connections.clients = 0
            connections.writers = set()
            connections.connect = connect
            connections.relay = StubRelay(scenario, log, loop)

            def rejected(_settings, _service, _transport, _peer, *, reason='', wire_id=None, role=None, command=None):
                log.append(['rejected', reason, wire_id, role, command])

            def observe_atr(_db, generation, identities):
                log.append(['startup_identities', generation, sorted(identities)])

            with patch.object(device_connections, 'rejected', rejected), \
                    patch.object(native_simbank, 'observe_atr_before_registration', observe_atr), \
                    patch.object(listener, 'keep_socket_alive', lambda writer: None), \
                    patch.object(listener, 'uid', lambda: 'conn-1'), \
                    patch.object(listener.asyncio, 'to_thread', run_now), \
                    patch.object(listener.LOG, 'error', lambda message, *args: errors.append(message)):
                await connections.handle(reader, StubWriter(log, loop), scenario['mode'])
        log.append(['end', at(loop)])

    run_virtual(main)
    if errors:
        raise AssertionError(f'{scenario["name"]}: {errors}')
    return {**scenario, 'expect': log}


SESSION_DEVICES = {'tcp': (101, 202), 'tcp_rc4': (401, 501)}


def session_frame(rng, entry, command, sequence):
    _, _, _, role, wire_id, transport, _, password, cipher = entry
    flaw = rng.random()
    frame_password, frame_wire = password, wire_id
    if flaw < 0.04:
        frame_password = b'wrongpw'
    elif flaw < 0.06:
        frame_wire = rng.choice((101, 202, 401, 501, 999))
    raw = raw_frame(frame_wire, command, role, sequence, frame_password, body(rng, role, command))
    if flaw > 0.985:
        raw = raw[:rng.randrange(1, len(raw))]
    data = tcp_rc4(raw, cipher) if transport == 'tcp_rc4' else raw
    if flaw > 0.97 and transport == 'tcp_rc4':
        data = bytearray(data)
        data[rng.randrange(len(data))] ^= 0x40
        data = bytes(data)
    return data


SESSION_GAPS = (0.0, 0.004, 0.019, 0.021, 0.099, 0.101, 0.3, 1.0, 4.9, 5.1, 19.0, 24.0, 26.0, 34.0, 36.0, 61.0)


def session_fuzz(rng, index):
    mode = rng.choice(('tcp', 'tcp', 'tcp_rc4'))
    wire_id = rng.choice(SESSION_DEVICES[mode])
    entry = BY_WIRE[wire_id]
    role = entry[3]
    sequence = rng.randrange(1, 5000)
    commands = []
    if rng.random() < 0.4:
        early = (0, 76, 77, 77, 0) if role == wire.BANK else (72, 31, 71, 50)
        commands += [rng.choice(early) for _ in range(rng.randrange(1, 4))]
    if rng.random() < 0.92:
        commands.append(1 if role == wire.BANK else rng.choice((1, 1, 3, 101)))
    pool = BANK_COMMANDS + (1, 1, 11, 93, 0) if role == wire.BANK else MODULE_COMMANDS + (1, 1, 50, 0, 72)
    commands += [rng.choice(pool) for _ in range(rng.randrange(0, 7))]
    now = 0.5 + rng.random() * 1e-3
    chunks = []
    for command in commands:
        sequence += 1
        data = session_frame(rng, entry, command, sequence)
        cuts = sorted(rng.sample(range(1, len(data)), min(len(data) - 1, rng.choice((0, 0, 0, 1, 2)))))
        for start, end in zip([0, *cuts], [*cuts, len(data)]):
            chunks.append([round(now, 7), data[start:end].hex()])
            now += rng.choice((0.0, 0.0, 0.001, 0.03)) + 1e-5 + rng.random() * 1e-4
        now += rng.choice(SESSION_GAPS) + 1e-5 + rng.random() * 1e-4
    if rng.random() < 0.04:
        chunks.insert(0, [round(0.5 - 1e-4, 7), rng.randbytes(rng.randrange(1, 9)).hex()])
    eof = round(now + rng.choice(SESSION_GAPS) + 1e-5, 7) if rng.random() < 0.5 else None
    generations = [item[0] for item in ENDPOINTS]
    state = {'smbt32': [item[1] for item in ENDPOINTS if rng.random() < 0.5],
             'stale_bank': [entry[0]] if rng.random() < 0.05 else [],
             'disabled': [entry[0]] if rng.random() < 0.03 else [],
             'connections': {}, 'recent': [name for name in generations if rng.random() < 0.3]}
    sizes = [len(bytes.fromhex(chunk[1])) for chunk in chunks]
    return {'name': f'fuzz_{index:03d}', 'mode': mode, 'state': state, 'chunks': chunks, 'eof': eof,
            'bank_atr': rng.random() < 0.6, 'read_size': rng.choice((None, None, 10, 259)) if sizes else None,
            'route': rng.random() < 0.5}


def session_case(name, mode, steps, *, eof=None, route=False, bank_atr=True, read_size=None, disable=None, **state):
    now = 0.5003
    chunks = []
    for gap, data in steps:
        now += gap
        chunks.append([round(now, 7), data.hex()])
    values = {'smbt32': [], 'stale_bank': [], 'disabled': [], 'connections': {}, 'recent': []}
    values.update(state)
    return session_run({'name': name, 'mode': mode, 'state': values, 'chunks': chunks,
                        'eof': None if eof is None else round(now + eof, 7), 'bank_atr': bank_atr,
                        'read_size': read_size, 'route': route,
                        'disable': None if disable is None else [round(0.5003 + disable[0], 7), disable[1]]})


def session_handwritten():
    def plain(wire_id, command, sequence, payload=b'', password=None):
        entry = BY_WIRE[wire_id]
        return raw_frame(wire_id, command, entry[3], sequence, password or entry[7], payload)

    def rc4(wire_id, command, sequence, payload=b''):
        return tcp_rc4(plain(wire_id, command, sequence, payload), BY_WIRE[wire_id][8])

    bad_imsi = b'XXXXXXXXXXXXXXX'
    atr_raw = bytes.fromhex('3b02aabb')
    cases = [
        session_case('three_invalid_reports_close', 'tcp', [(0, plain(202, 1, 1))] +
                     [(0.5, plain(202, 76, 2 + index, bad_imsi)) for index in range(3)], eof=1.0),
        session_case('keepalive_resets_rejections', 'tcp', [(0, plain(202, 1, 1)), (0.5, plain(202, 76, 2, bad_imsi)),
                                                            (0.5, plain(202, 76, 3, bad_imsi)), (0.5, plain(202, 1, 4)),
                                                            (0.5, plain(202, 76, 5, bad_imsi)), (0.5, plain(202, 76, 6, bad_imsi))],
                     eof=1.0),
        session_case('frame_resets_rejections', 'tcp', [(0, plain(202, 1, 1)), (0.5, plain(202, 76, 2, bad_imsi)),
                                                        (0.5, plain(202, 76, 3, bad_imsi)), (0.5, plain(202, 76, 4, b'250990123456789')),
                                                        (0.5, plain(202, 76, 5, bad_imsi)), (0.5, plain(202, 76, 6, bad_imsi))],
                     eof=1.0),
        session_case('eof_inside_a_header', 'tcp', [(0, plain(101, 1, 1)), (0.5, plain(101, 1, 2)[:10])], eof=0.5),
        session_case('eof_between_frames', 'tcp', [(0, plain(101, 1, 1))], eof=0.5),
        session_case('stalled_header', 'tcp', [(0, plain(101, 1, 1)), (0.5, plain(101, 1, 2)[:10])]),
        session_case('rc4_stalled_frame', 'tcp_rc4', [(0, rc4(401, 1, 1)), (0.5, rc4(401, 1, 2)[:4])]),
        session_case('rc4_eof_after_one_byte', 'tcp_rc4', [(0, rc4(401, 1, 1)), (0.5, rc4(401, 1, 2)[:1])], eof=0.5),
        session_case('bank_identities_before_registration', 'tcp',
                     [(0, plain(202, 0, 1, atr_raw)), (0.2, plain(202, 76, 2, b'250990123456789')),
                      (0.2, plain(202, 77, 3, b'8970101234567890123F')), (0.2, plain(202, 1, 4))], eof=1.0),
        session_case('bank_identity_changes_before_registration', 'tcp',
                     [(0, plain(202, 0, 1, atr_raw)), (0.2, plain(202, 77, 2, b'8970101234567890123F')),
                      (0.2, plain(202, 77, 3, b'8970101234567890999F')), (0.2, plain(202, 76, 4, b'250990123456789')),
                      (0.2, plain(202, 11, 5)), (0.2, plain(202, 0, 6, atr_raw)), (0.2, plain(202, 76, 7, b'250990123456789')),
                      (0.2, plain(202, 77, 8, b'8970101234567890123F'))], eof=1.0),
        session_case('bank_reports_after_registration', 'tcp',
                     [(0, plain(202, 1, 1)), (0.2, plain(202, 0, 2, atr_raw)), (0.2, plain(202, 76, 3, b'250990123456789')),
                      (0.2, plain(202, 77, 4, b'8970101234567890123F')), (0.2, plain(202, 1, 5))], eof=1.0),
        session_case('bank_startup_window_expires', 'tcp', [(0, plain(202, 77, 1, b'8970101234567890123F'))]),
        session_case('smbt32_slot_enable', 'tcp_rc4', [(0, rc4(501, 1, 1)), (0.3, rc4(501, 11, 2)), (0.3, rc4(501, 1, 3)),
                                                       (0.3, rc4(501, 1, 4))], eof=1.0, smbt32=['bank-3'], route=True),
        session_case('rc4_invalid_frames_continue', 'tcp_rc4',
                     [(0, rc4(401, 1, 1)), (0.3, tcp_rc4(plain(401, 1, 2, password=b'wrong'), BY_WIRE[401][8])),
                      (0.3, rc4(401, 1, 3))], eof=1.0),
        session_case('bank_enable_report_clears_identities', 'tcp',
                     [(0, plain(202, 0, 1, atr_raw)), (0.2, plain(202, 76, 2, b'250990123456789')), (0.2, plain(202, 93, 3)),
                      (0.2, plain(202, 77, 4, b'8970101234567890123F'))], eof=1.0),
        session_case('bank_registers_again_after_a11', 'tcp',
                     [(0, plain(202, 1, 1)), (0.2, plain(202, 11, 2)), (0.2, plain(202, 1, 3)), (0.2, plain(202, 1, 4))], eof=1.0),
        session_case('line_disabled_while_connected', 'tcp',
                     [(0, plain(101, 1, 1)), (0.3, plain(101, 0, 2, b'\xa0\xa4\x00\x00\x02')), (0.3, plain(101, 72, 3, b'356938035643809')),
                      (0.3, plain(101, 0, 4, b'\xa0\xa4\x00\x00\x02'))], eof=1.0, disable=(0.5, 'gen-line-1')),
        session_case('bank_older_iccid_ignored', 'tcp',
                     [(0, plain(202, 0, 1, atr_raw)), (0.2, plain(202, 77, 5, b'8970101234567890123F')),
                      (0.2, plain(202, 77, 4, b'8970101234567890999F')), (0.2, plain(202, 76, 6, b'250990123456789'))], eof=1.0),
        session_case('bank_zero_imsi_ignored', 'tcp',
                     [(0, plain(202, 0, 1, atr_raw)), (0.2, plain(202, 76, 2, b'000000000000000')),
                      (0.2, plain(202, 77, 3, b'8970101234567890123F'))], eof=1.0),
        session_case('line_relay_with_route', 'tcp', [(0, plain(101, 1, 1)), (0.3, plain(101, 50, 2)),
                                                      (0.3, plain(101, 0, 3, b'\xa0\xa4\x00\x00\x02'))], eof=1.0, route=True),
    ]
    return cases


def session_vectors():
    rng = random.Random(SESSION_SEED)
    return session_handwritten() + [session_run(session_fuzz(rng, index)) for index in range(SESSION_FUZZ_COUNT)]


# UDP registration path ------------------------------------------------------------------
#
# ``SimDatagrams`` runs unchanged. Each burst of datagrams reaches ``datagram_received``
# before ``run`` gets the loop, so the bounded queue decides which are served; ``run`` then
# serves the queue. Replies, rejections and database writes go to one ordered log.

DATAGRAM_SEED = 20261212
DATAGRAM_FUZZ_COUNT = 200
BLOCKED_SOURCE = '198.51.100.7'
UDP_WIRES = (601, 701)


class Datagrams:
    def __init__(self, log):
        self.log = log

    def sendto(self, data, peer):
        self.log.append(['sendto', peer[0], peer[1], bytes(data).hex()])


def datagram_run(scenario):
    state = new_state(**scenario['state'])
    log = state['observed']
    errors = []

    async def main():
        with scripted(state) as connect:
            def rejected(_settings, _service, _transport, _peer, *, reason='', wire_id=None, role=None, command=None):
                log.append(['rejected', reason, wire_id, role, command])

            with patch.object(device_connections, 'rejected', rejected), \
                    patch.object(listener.asyncio, 'to_thread', run_now), \
                    patch.object(listener.LOG, 'error', lambda message, *args: errors.append(message)):
                datagrams = listener.SimDatagrams(None, None, Allowed(), scenario['mode'], connect=connect)
                datagrams.connection_made(Datagrams(log))
                served = asyncio.create_task(datagrams.run())
                for burst in scenario['bursts']:
                    for data, source, port in burst:
                        datagrams.datagram_received(bytes.fromhex(data), (source, port))
                    for _ in range(3):
                        await asyncio.sleep(0)
                    if not datagrams.queue.empty():
                        raise AssertionError('the queue was not served')
                    log.append(['burst_served'])
                served.cancel()

    asyncio.run(main())
    if errors:
        raise AssertionError(f'{scenario["name"]}: {errors}')
    return {**scenario, 'expect': log}


def udp_packet(wire_id, command, sequence, payload=b'', *, password=None, transport=None, key=None):
    entry = BY_WIRE[wire_id]
    raw = raw_frame(wire_id, command, entry[3], sequence, password or entry[7], payload)
    transport = transport or entry[5]
    return encode_for(transport, raw, entry[8] if key is None else key)


def datagram_case(name, mode, bursts, **state):
    values = {'smbt32': [], 'stale_bank': [], 'disabled': [], 'connections': {}, 'recent': []}
    values.update(state)
    return datagram_run({'name': name, 'mode': mode, 'state': values,
                         'bursts': [[[data.hex(), source, port] for data, source, port in burst] for burst in bursts]})


def datagram_handwritten():
    line = udp_packet(601, 1, 7)
    rc4_line = udp_packet(701, 1, 7)
    report = udp_packet(701, 31, 8)
    peer = (SOURCE, 40001)
    return [
        datagram_case('udp_line_registers', 'udp', [[(line, OTHER_SOURCE, 40001)]]),
        datagram_case('udp_rc4_line_registers', 'udp_rc4', [[(rc4_line, *peer)]]),
        datagram_case('udp_rc4_report_after_registration', 'udp_rc4', [[(report, *peer)], [(rc4_line, *peer)],
                                                                       [(report, *peer)]]),
        datagram_case('blocked_source_is_dropped', 'udp', [[(line, BLOCKED_SOURCE, 40001)]]),
        datagram_case('short_datagram_is_dropped', 'udp', [[(line[:31], SOURCE, 40001)], [(line[:32], SOURCE, 40001)]]),
        datagram_case('long_datagram_is_dropped', 'udp', [[(line + b'x' * (wire.MAX_FRAME - 4 - len(line) + 1), SOURCE, 40001)],
                                                          [(line + b'x' * (wire.MAX_FRAME - 4 - len(line)), SOURCE, 40001)]]),
        datagram_case('wrong_password_is_rejected', 'udp', [[(udp_packet(601, 1, 7, password=b'nope'), SOURCE, 40001)]]),
        datagram_case('card_data_is_unsupported', 'udp', [[(udp_packet(601, 0, 7, b'\xa0\xa4'), SOURCE, 40001)]]),
        datagram_case('tcp_endpoint_over_udp', 'udp', [[(udp_packet(101, 1, 7, transport='udp'), SOURCE, 40001)]]),
        datagram_case('wrong_key', 'udp_rc4', [[(udp_packet(701, 1, 7, key=b'other'), *peer)]]),
        datagram_case('disabled_endpoint', 'udp', [[(line, SOURCE, 40001)]], disabled=['gen-udp-line']),
        datagram_case('queue_keeps_sixty_four', 'udp',
                      [[(udp_packet(601, 1, 100 + index), SOURCE, 41000 + index) for index in range(70)],
                       [(line, SOURCE, 40001)]]),
        datagram_case('replies_go_to_each_peer', 'udp', [[(line, SOURCE, 40001), (line, OTHER_SOURCE, 40002),
                                                          (line, BLOCKED_SOURCE, 40003)]]),
    ]


def datagram_fuzz(rng, index):
    mode = rng.choice(('udp', 'udp_rc4'))
    bursts = []
    for _ in range(rng.randrange(1, 5)):
        size = rng.choice((1, 1, 2, 3, 5, 63, 64, 65, 70)) if rng.random() < 0.15 else rng.randrange(1, 6)
        burst = []
        for _ in range(size):
            wire_id = rng.choice(UDP_WIRES) if rng.random() < 0.85 else rng.choice(tuple(BY_WIRE))
            entry = BY_WIRE[wire_id]
            command = rng.choice((1, 1, 1, 3, 101, 31, 72, 30, 20, 0, 50))
            flaw = rng.random()
            password = b'wrongpw' if flaw < 0.06 else None
            key = b'wrong-key' if 0.06 <= flaw < 0.1 else None
            transport = mode if rng.random() < 0.9 else rng.choice(('udp', 'udp_rc4', 'tcp'))
            if key is None and transport.endswith('_rc4') and not entry[8]:
                key = b'udp-rc4-key'
            data = udp_packet(wire_id, command, rng.randrange(-3, 5000), body(rng, entry[3], command),
                              password=password, transport=transport, key=key)
            if flaw > 0.96:
                data = data[:rng.randrange(0, len(data))]
            elif flaw > 0.94:
                data = data + rng.randbytes(rng.randrange(1, 8))
            source = rng.choice((SOURCE, SOURCE, OTHER_SOURCE, BLOCKED_SOURCE)) if rng.random() < 0.2 else SOURCE
            burst.append([data.hex(), source, rng.choice((40001, 40002, 50000))])
        bursts.append(burst)
    generations = [item[0] for item in ENDPOINTS]
    state = {'smbt32': [], 'stale_bank': [], 'connections': {},
             'disabled': [name for name in generations if rng.random() < 0.05],
             'recent': [name for name in generations if rng.random() < 0.4]}
    return datagram_run({'name': f'fuzz_{index:03d}', 'mode': mode, 'state': state, 'bursts': bursts})


def datagram_vectors():
    rng = random.Random(DATAGRAM_SEED)
    return datagram_handwritten() + [datagram_fuzz(rng, index) for index in range(DATAGRAM_FUZZ_COUNT)]
