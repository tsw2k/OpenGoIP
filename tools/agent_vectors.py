"""Conformance vectors for the site agent (architecture items NODE-28 and NODE-29).

Relay traces (``agent/vectors/relay``) are differential traces for the route owner.

The reference is the physical path of ``goipcontrol.native_sim_relay.NativeRelay``
itself. The harness drives one route through timed line and bank frames, maintenance
ticks, TCP acknowledgement changes and database answers, and records what the relay
does: frames written to each side, relay events, card trace entries, and how the route
ended. The database is replaced by scripted answers and the clock by a fake one; the
relay logic runs unchanged.

Wire vectors (``agent/vectors/wire.json``) are decoding results of the reference
``SignedFrame``, ``ControlFrame`` and ``ATR`` parsers for valid and invalid input.

Node Link, device listener and full-stack route vectors (``node_link.json``,
``listener.json``, ``stack.json``) come from ``tools/node_link_vectors.py``,
``tools/listener_vectors.py`` and ``tools/stack_vectors.py``.

WireGuard vectors (``wireguard.json``) are the key, endpoint and switch verdicts and the
peers files of ``goipcore/node_wireguard.py``, from ``tools/wireguard_vectors.py``; the
``opengoip-wg`` crate in ``agent/wireguard`` must match them.

    python tools/agent_vectors.py --write   regenerate agent/vectors
    python tools/agent_vectors.py --check   fail if the stored vectors differ

Every other implementation (the Rust site agent and its ``opengoip-wg`` crate) must reproduce the stored vectors
exactly; ``cargo test --workspace`` in ``agent`` replays them.
"""

import argparse
import asyncio
from dataclasses import dataclass
import json
from pathlib import Path
import random
import sys
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
for path in (ROOT, ROOT / 'tools'):
    if str(path) not in sys.path:
        sys.path.insert(0, str(path))

from goipcontrol import card_diagnostics, native_sim_relay as relay  # noqa: E402
from goipcore import sim_transport as wire  # noqa: E402
from goipcore.card_transport import ATR  # noqa: E402
import grant_vectors  # noqa: E402
import listener_vectors  # noqa: E402
import node_link_vectors  # noqa: E402
import wireguard_vectors  # noqa: E402


FORMAT = 1
KEY = b'relay-trace-fixture-key'
LINE_WIRE = 101
BANK_WIRE = 202
START = 1000.0
VECTORS = ROOT / 'agent' / 'vectors'
PEERS = {'line': ('192.0.2.10', 40000), 'bank': ('192.0.2.20', 40001)}
ROLES = {'line': wire.MODULE, 'bank': wire.BANK}
WIRES = {'line': LINE_WIRE, 'bank': BANK_WIRE}
ORACLE_KEYS = ('check', 'card_started', 'reset_saved', 'notify')
ROUTE_KEYS = ('ghsfvt_long', 'require_bank_atr', 'restart_after_peer', 'authorized')
FUZZ_SEED = 20261206
FUZZ_COUNT = 160


class Clock:
    def __init__(self):
        self.now = START

    def __call__(self):
        return self.now


class TraceWriter:
    def __init__(self, side, order):
        self.side = side
        self.order = order
        self.closing = False
        self.aborted = False

    @property
    def transport(self):
        return self

    def get_write_buffer_size(self):
        return 0

    def write(self, data):
        self.order.append([self.side, bytes(data).hex()])

    def is_closing(self):
        return self.closing

    def close(self):
        self.closing = True

    def abort(self):
        self.closing = self.aborted = True

    def get_extra_info(self, name, default=None):
        return PEERS[self.side] if name == 'peername' else default


@dataclass
class TraceSession(relay.Session):
    acknowledged: object = 'all'

    def tcp_acknowledged(self, end_offset):
        if self.acknowledged is None:
            return None
        if self.acknowledged == 'all':
            return True
        return self.acknowledged >= end_offset


class RecordingTrace(card_diagnostics.Trace):
    def __init__(self, log):
        super().__init__()
        self.log = log

    def add(self, direction, kind, size, code=None, *, wire_data=None):
        super().add(direction, kind, size, code, wire_data=wire_data)
        self.log.append([direction, kind, size, code, None if wire_data is None else wire_data.hex()])


class TraceRelay(relay.NativeRelay):
    def __init__(self, oracle):
        super().__init__(None)
        self.oracle = oracle
        self.events = []
        self.closes = []

    def side(self, session):
        return 'line' if session.role == wire.MODULE else 'bank'

    def note_event(self, session, peer, command, size, reason, *, at=None, result='observed'):
        self.events.append([self.side(session), command, reason, result])

    def event(self, session, peer, frame, result, reason):
        self.events.append([self.side(session), frame.command, reason, result])

    def control_event(self, session, command, reason):
        self.events.append([self.side(session), command, reason, 'sent'])

    def observe_startup_atr(self, session, raw):
        self.events.append([self.side(session), 0, 'startup_atr_observed', 'observed'])

    async def attach(self, session, command):
        # Planning a new route belongs to the authority, not to the route owner.
        self.events.append([self.side(session), command, 'route_attach_requested', 'pending'])
        return True

    def validate(self, route):
        return self.oracle['check']

    def check_physical_routes(self, routes):
        return [self.oracle['check'] for _ in routes]

    def mark_card_started(self, route):
        return self.oracle['card_started']

    def try_save_reset(self, route, startup):
        return self.oracle['reset_saved']

    def close_db_route(self, route, *, notify_bank_loss=False):
        self.closes.append({'notify_bank_loss': notify_bank_loss,
                            'idle_binding': route.bank.idle_binding is not None})
        return self.oracle['notify']


def frame(side, command, sequence, payload=b''):
    return wire.SignedFrame.build(WIRES[side], command, ROLES[side], sequence, KEY, payload).encode().hex()


def session(side, order):
    return TraceSession(f'{side}-connection', f'{side}-generation', WIRES[side], ROLES[side], f'{side}-device', 0,
                        'tcp', b'', TraceWriter(side, order))


async def replay(scenario):
    clock = Clock()
    oracle = {'check': 'ready', 'card_started': True, 'reset_saved': True, 'notify': True}
    oracle.update(scenario.get('oracle', {}))
    config = {'ghsfvt_long': True, 'require_bank_atr': False, 'restart_after_peer': False, 'authorized': True}
    config.update(scenario.get('route', {}))
    trace_log = []
    with patch.object(relay, 'monotonic', clock):
        owner = TraceRelay(oracle)
        order = []
        sides = {'line': session('line', order), 'bank': session('bank', order)}
        route = relay.Route('binding-1', 1, sides['line'], sides['bank'], ghsfvt_long=config['ghsfvt_long'],
                            require_bank_atr=config['require_bank_atr'],
                            restart_after_peer=config['restart_after_peer'],
                            authorized_until=START + relay.ROUTE_AUTHORIZATION_SECONDS if config['authorized'] else 0)
        route.trace = RecordingTrace(trace_log)
        for item in sides.values():
            owner.sessions[(item.role, item.wire_id)] = item
            owner.routes[item.connection_id] = route
        results = []
        for step in scenario['steps']:
            if owner.routes.get(sides['line'].connection_id) is not route or any(
                    item.writer.closing for item in sides.values()):
                break
            clock.now = START + step['at']
            events, traces, closes = len(owner.events), len(trace_log), len(owner.closes)
            order.clear()
            if 'from' in step:
                item = sides[step['from']]
                received = wire.SignedFrame.decode(bytes.fromhex(step['frame']))
                if received.command == 1:
                    owner.keepalive(item, received, PEERS[step['from']])
                else:
                    await owner.handle(item, received, PEERS[step['from']])
                if (task := route.reset_task) is not None:
                    await asyncio.wait_for(task, 5)
            elif step.get('tick'):
                await owner.expire_routes(list(sides.values()))
                await owner.refresh_route_authorizations()
            elif 'ack' in step:
                sides['bank'].acknowledged = step['ack']
            elif 'oracle' in step:
                oracle.update(step['oracle'])
            else:
                raise ValueError(f'Unknown step {step!r}')
            out = {}
            if order:
                out['sent'] = list(order)
            if len(owner.events) > events:
                out['events'] = owner.events[events:]
            if len(trace_log) > traces:
                out['trace'] = trace_log[traces:]
            if len(owner.closes) > closes:
                out['closed'] = owner.closes[closes]
            for name, item in sides.items():
                if item.writer.aborted:
                    out['aborted'] = {'side': name, 'reason': item.response_timeout,
                                      'reset_acknowledged': item.reset_tcp_acknowledged,
                                      'card_acknowledged': item.card_tcp_acknowledged,
                                      'card_repeat_acknowledged': item.card_repeat_tcp_acknowledged}
            results.append(out)
    return results


def run(scenario):
    return asyncio.run(replay(scenario))


def vector(name, steps, **extra):
    return trim({'name': name, **extra, 'steps': steps})


ATR_T0 = '3b9f96801fc78031a073be21136743200718000001a5'
ATR_SHORT = '3b00'


def handwritten():
    l, b = 'line', 'bank'
    seq = iter(range(1000, 100000))

    def line(command, payload='', at=0.0, sequence=None):
        return {'at': at, 'from': l, 'frame': frame(l, command, next(seq) if sequence is None else sequence,
                                                    bytes.fromhex(payload))}

    def bank(command, payload='', at=0.0):
        return {'at': at, 'from': b, 'frame': frame(b, command, next(seq), bytes.fromhex(payload))}

    def tick(at):
        return {'at': at, 'tick': True}

    startup = [line(200, at=0.1), bank(201, at=0.2), line(50, at=0.3, sequence=LINE_WIRE), bank(0, ATR_T0, at=0.5)]
    pps = [line(0, 'ff00ff', at=0.6), bank(0, '00ff', at=0.7)]
    select_mf = [line(0, 'a0a40000027f20', at=0.8), bank(0, '9f16', at=0.9),
                 line(0, 'a0c0000016', at=1.0),
                 bank(0, 'c0000000007f20020000000000098000090000000000009000', at=1.1)]
    scenarios = [
        vector('startup_select_get_response', startup + pps + select_mf),
        vector('short_mode_procedure_bytes', [
            line(50, at=0.1, sequence=LINE_WIRE), bank(0, ATR_SHORT, at=0.2),
            line(0, 'a0a4000002', at=0.3), bank(0, 'a4', at=0.4), line(0, '2fe2', at=0.5), bank(0, '9f0f', at=0.6),
            line(0, 'a0b000000a', at=0.7), bank(0, 'b0981000000000000000109000', at=0.8),
        ], route={'ghsfvt_long': False}),
        vector('get_response_repeat', startup + pps + [
            line(0, 'a0a40000027f20', at=0.8), bank(0, '9f16', at=0.9),
            line(0, 'a0c0000016', at=1.0, sequence=7000),
            line(0, 'a0c0000016', at=1.5, sequence=7001),
            {'at': 1.6, 'ack': 0},
            line(0, 'a0c0000016', at=3.1, sequence=7002),
            {'at': 3.2, 'ack': 'all'},
            line(0, 'a0c0000016', at=3.3, sequence=7003),
            line(0, 'a0c0000016', at=3.4, sequence=7004),
            bank(0, 'c0000000007f20020000000000098000090000000000009000', at=3.5),
            line(0, 'a0c0000016', at=3.6, sequence=7000),
            line(0, 'a0c0000016', at=3.7, sequence=7004),
            bank(0, 'c0000000007f20020000000000098000090000000000009000', at=3.8),
            line(0, 'a0c0000016', at=6.0, sequence=7000),
        ]),
        vector('tracked_reset_repeat_and_timeout', [
            line(200, at=0.1), bank(201, at=0.2), line(50, at=0.3, sequence=LINE_WIRE),
            line(50, at=2.0, sequence=LINE_WIRE),
            {'at': 5.0, 'ack': 0},
            line(50, at=5.4, sequence=LINE_WIRE),
            {'at': 5.5, 'ack': 'all'},
            line(50, at=5.6, sequence=LINE_WIRE),
            line(50, at=11.0, sequence=LINE_WIRE),
            tick(20.0), tick(35.2), tick(35.4),
        ]),
        vector('response_silence_timeout', startup + pps + [
            line(0, 'a0a40000027f20', at=1.0), tick(2.0), bank(1, at=20.0), tick(36.0), tick(56.0),
        ]),
        vector('reset_after_reply_fenced', startup + pps + select_mf + [
            line(50, at=2.0, sequence=5), bank(0, ATR_T0, at=2.1),
        ]),
        vector('reset_after_reply_refused', startup + pps + select_mf + [
            {'at': 1.9, 'oracle': {'reset_saved': False}}, line(50, at=2.0, sequence=5), bank(0, ATR_T0, at=2.1),
        ]),
        vector('required_bank_atr', [
            line(50, at=0.1, sequence=LINE_WIRE), bank(0, '3b9f', at=0.2), bank(0, ATR_T0, at=0.3),
        ], route={'require_bank_atr': True}),
        vector('restart_after_peer', [
            line(200, at=0.1), line(0, 'a0a40000027f20', at=0.15), bank(201, at=0.2), bank(201, at=0.25),
        ], route={'restart_after_peer': True}),
        vector('identity_refresh_holds_atr', [
            line(50, at=0.1, sequence=LINE_WIRE),
            {'at': 0.15, 'oracle': {'check': 'identity_pending'}},
            bank(93, at=0.2), bank(0, ATR_T0, at=0.3), bank(10, at=0.35),
            bank(76, '250020000000001'.encode().hex(), at=0.4),
            {'at': 0.45, 'oracle': {'check': 'ready'}},
            tick(12.0), bank(10, at=12.5), bank(77, '8970120000000000001'.encode().hex(), at=12.6),
        ], route={'authorized': False}),
        vector('authorization_expiry_and_revocation', startup + pps + [
            line(0, 'a0a40000027f20', at=11.0), bank(0, '9f16', at=11.1),
            {'at': 11.2, 'oracle': {'check': 'identity_pending'}}, tick(22.0),
            line(0, 'a0c0000016', at=22.5),
            {'at': 23.0, 'oracle': {'check': None}}, tick(24.0), tick(26.0),
        ]),
        vector('bank_card_removed', startup + [bank(11, at=1.0)]),
        vector('bank_loss_without_notify', startup + [{'at': 0.9, 'oracle': {'notify': False}}, bank(11, at=1.0)]),
        vector('validation_revokes_route', startup + [{'at': 0.9, 'oracle': {'check': None}}, bank(10, at=1.0)]),
        vector('keepalives_and_card_started_refused', [
            line(1, at=0.05), bank(1, at=0.06), line(50, at=0.1, sequence=LINE_WIRE), bank(0, ATR_T0, at=0.2),
            {'at': 0.25, 'oracle': {'card_started': False}}, line(0, 'a0a40000027f20', at=0.3),
            {'at': 0.35, 'oracle': {'card_started': True}}, line(0, 'a0a40000027f20', at=0.4),
            line(0, 'a0a40000027f20', at=10.5), bank(0, '9f16', at=10.6),
        ]),
        vector('startup_atr_before_reset', [bank(0, ATR_T0, at=0.1), line(50, at=0.2, sequence=3), bank(0, ATR_T0, at=0.3)]),
        vector('pps_repeat_then_silence', startup + [
            line(0, 'ff00ff', at=0.6), line(0, 'ff00ff', at=0.7), {'at': 0.8, 'ack': 100}, tick(36.0),
        ]),
        vector('select_6x_status_shows_get_response', startup + pps + [
            line(0, 'a0a40000027f20', at=0.8), bank(0, '6116', at=0.9),
            line(0, 'a0c0000016', at=1.0, sequence=8000), line(0, 'a0c0000016', at=3.1, sequence=8001),
        ]),
        vector('read_binary_256_bytes', startup + pps + [
            line(0, 'a0b0000000', at=0.8), bank(0, 'b0' + '5a' * 256 + '9000', at=0.9),
            line(0, 'a0b0000000', at=1.0), bank(0, 'b0' + '5a' * 255 + '9000', at=1.1),
        ]),
        vector('pps_before_first_command_needs_no_start', [
            line(50, at=0.1, sequence=LINE_WIRE), bank(0, ATR_T0, at=0.2),
            {'at': 0.25, 'oracle': {'card_started': False}}, line(0, 'ff00ff', at=0.3), bank(0, '00ff', at=0.4),
            line(0, 'a0a40000027f20', at=0.5),
        ]),
        vector('update_binary_and_write_data', startup + pps + [
            line(0, 'a0d6000003', at=1.0), bank(0, 'd6', at=1.1), line(0, '010203', at=1.2), bank(0, '9000', at=1.3),
            line(0, 'a0d6000003010203', at=1.4), bank(0, '60', at=1.5), bank(0, '9000', at=1.6),
            line(0, 'a0b2010410', at=1.7), bank(0, 'b2' + '00' * 16 + '9000', at=1.8),
        ]),
    ]
    return scenarios


LINE_PAYLOADS = ('ff00ff', 'a0a40000027f20', 'a0a40000026f07', 'a0a4000002', '2fe2', 'a0c0000016', 'a0c000000f',
                 'a0b000000a', 'a0b2010410', 'a0d6000003', '010203', 'a0d6000003010203', 'a0f2000016', '00a40000023f00')
BANK_PAYLOADS = ('00ff', '9f16', '9f0f', '9000', 'a4', 'd6', '60', '6f00', '6a82', '9f0f9000',
                 'c0000000007f20020000000000098000090000000000009000', 'b0981000000000000000109000',
                 'b2' + '00' * 16 + '9000', ATR_T0, ATR_SHORT, '3b9f', 'ff')
GAPS = (0.0, 0.05, 0.3, 1.0, 2.1, 5.2, 10.5, 36.0)


def mutant(rng, bases, index):
    return trim(mutate(rng, bases, index))


def mutate(rng, bases, index):
    """A random variant of a base scenario: steps removed, repeated and added, new timing."""
    base = rng.choice(bases)
    steps = [dict(step) for step in base['steps']]
    sequence = 50000 + index * 1000
    for _ in range(rng.randint(1, 6)):
        position = rng.randint(0, len(steps))
        roll = rng.random()
        if roll < 0.15 and steps:
            del steps[min(position, len(steps) - 1)]
            continue
        if roll < 0.3 and steps:
            steps.insert(position, dict(rng.choice(steps)))
            continue
        sequence += 1
        if roll < 0.5:
            command = rng.choice((0, 0, 0, 50, 200, 1))
            payload = bytes.fromhex(rng.choice(LINE_PAYLOADS)) if command == 0 else b''
            seq = rng.choice((LINE_WIRE, sequence)) if command == 50 else sequence
            new = {'from': 'line', 'frame': frame('line', command, seq, payload)}
        elif roll < 0.75:
            command = rng.choice((0, 0, 0, 201, 10, 11, 93, 1, 76, 77))
            payload = {0: lambda: bytes.fromhex(rng.choice(BANK_PAYLOADS)), 76: lambda: b'250020000000001',
                       77: lambda: b'8970120000000000001'}.get(command, lambda: b'')()
            new = {'from': 'bank', 'frame': frame('bank', command, sequence, payload)}
        elif roll < 0.85:
            new = {'tick': True}
        elif roll < 0.92:
            new = {'ack': rng.choice((0, 32, 64, 'all', None))}
        else:
            key = rng.choice(ORACLE_KEYS)
            value = rng.choice(('ready', 'identity_pending', None)) if key == 'check' else rng.random() < 0.7
            new = {'oracle': {key: value}}
        steps.insert(position, new)
    at = 0.0
    for step in steps:
        at = round(at + rng.choice(GAPS), 3)
        step['at'] = at
    route = dict(base.get('route', {}))
    for key in ROUTE_KEYS:
        if rng.random() < 0.15:
            route[key] = not route.get(key, key in ('ghsfvt_long', 'authorized'))
    return {'name': f'fuzz_{index:03d}', 'route': route, 'steps': steps}


def trim(scenario):
    """Cut the steps after the route ends; the owner accepts no input after that."""
    expect = run(scenario)
    for position, out in enumerate(expect):
        if 'closed' in out or 'aborted' in out:
            scenario['steps'] = scenario['steps'][:position + 1]
            expect = expect[:position + 1]
            break
    scenario['expect'] = expect
    return scenario


def fuzzed(bases):
    rng = random.Random(FUZZ_SEED)
    return [mutant(rng, bases, index) for index in range(FUZZ_COUNT)]


def signed_vector(raw):
    try:
        parsed = wire.SignedFrame.decode(raw)
    except ValueError:
        return {'hex': raw.hex(), 'valid': False}
    return {'hex': raw.hex(), 'valid': True, 'wire_id': parsed.wire_id, 'command': parsed.command,
            'role': parsed.source_role, 'sequence': parsed.sequence, 'payload': parsed.payload.hex(),
            'relay_to_7': parsed.relay(7).hex()}


def header(wire_id, command, role, sequence=5, magic=None):
    import struct
    return struct.pack('<IIHHi', magic or wire.DEVICE_MAGIC, wire_id, command, role, sequence) + bytes(range(16))


def wire_vectors():
    rng = random.Random(FUZZ_SEED + 1)
    bodies = {0: [b'\xa0', b'\xa0\xa4\x00\x00\x02\x7f\x20', b''], 100: [bytes(8), bytes(7)],
              76: [b'250020000000001', b'25002000000000', b'25002000000000G'],
              77: [b'8' * 17, b'8' * 18, b'8' * 24, b'8' * 25, b'89701F', b'8970120000000000001x'],
              71: [b'log text', b'', b'nul\0', b'x' * 1024, b'x' * 1025]}
    signed = []
    for command in (0, 1, 2, 3, 10, 11, 20, 21, 30, 31, 40, 50, 71, 72, 73, 74, 76, 77, 90, 93, 100, 101, 200, 201, 255):
        for role in (0, 1, 2, 3):
            for body in bodies.get(command, [b'', b'x']):
                signed.append(signed_vector(header(LINE_WIRE, command, role) + body))
    signed += [signed_vector(header(0, 0, 1) + b'x'), signed_vector(header(1, 0, 1, magic=0x56781234) + b'x'),
               signed_vector(header(0xFFFFFFFF, 0, 2, -2**31) + b'x'), signed_vector(header(1, 0, 2)[:31]),
               signed_vector(header(1, 0, 2) + b'x' * (wire.MAX_FRAME - 32)),
               signed_vector(header(1, 0, 2) + b'x' * (wire.MAX_FRAME - 31))]
    controls = []
    for recipient in (0, 1, 0xFFFFFFFF):
        for command in (0, 10, 11, 40, 90, 91, 92, 93, 201):
            for aux in (0, 1, 2):
                try:
                    encoded = wire.ControlFrame(recipient, command, aux).encode().hex()
                except ValueError:
                    encoded = None
                controls.append({'recipient': recipient, 'command': command, 'aux': aux, 'hex': encoded})
    atrs = [bytes.fromhex(ATR_T0), bytes.fromhex(ATR_SHORT), b'', b'\x3b', b'\x3f\x00', bytes.fromhex('3b9f')]
    for _ in range(600):
        size = rng.randint(2, 36)
        raw = bytearray([0x3B] + [rng.choice((rng.randrange(256), rng.randrange(16) << 4 | rng.randrange(16) & 3))
                                  for _ in range(size - 1)])
        if rng.random() < 0.5:
            raw = raw[:max(2, ATR.layout(bytes(raw))[0] if layout_ok(bytes(raw)) else len(raw))]
        if rng.random() < 0.5 and len(raw) > 2:
            check = 0
            for byte in raw[1:-1]:
                check ^= byte
            raw[-1] = check
        atrs.append(bytes(raw))
    atr = []
    for raw in atrs:
        try:
            parsed = ATR.parse(raw)
        except ValueError:
            atr.append({'hex': raw.hex(), 'valid': False})
        else:
            atr.append({'hex': raw.hex(), 'valid': True, 'protocols': sorted(parsed.protocols)})
    return {'format': FORMAT, 'signed': signed, 'controls': controls, 'atr': atr}


def layout_ok(raw):
    try:
        return ATR.layout(raw) is not None
    except ValueError:
        return False


def generate():
    import stack_vectors  # imports this module

    bases = handwritten()
    return {'relay/handwritten.json': {'format': FORMAT, 'scenarios': bases},
            'relay/fuzz.json': {'format': FORMAT, 'seed': FUZZ_SEED, 'scenarios': fuzzed(bases)},
            'wire.json': wire_vectors(),
            'node_link.json': node_link_vectors.generate(),
            'grants.json': grant_vectors.generate(),
            'listener.json': listener_vectors.generate(),
            'stack.json': stack_vectors.generate(bases),
            'wireguard.json': wireguard_vectors.generate()}


COMPACT = {'node_link.json', 'listener.json', 'stack.json'}


def render(document, name=None):
    if name in COMPACT:
        return json.dumps(document, sort_keys=True, separators=(',', ':')) + '\n'
    return json.dumps(document, indent=1, sort_keys=True) + '\n'


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument('--write', action='store_true')
    action.add_argument('--check', action='store_true')
    args = parser.parse_args(argv)
    documents = generate()
    if args.write:
        for name, document in documents.items():
            (VECTORS / name).parent.mkdir(parents=True, exist_ok=True)
            (VECTORS / name).write_text(render(document, name), encoding='utf-8')
        print(f'Wrote {", ".join(documents)} to {VECTORS}')
        return 0
    stale = [name for name, document in documents.items()
             if not (VECTORS / name).is_file() or (VECTORS / name).read_text(encoding='utf-8') != render(document, name)]
    if stale:
        print('Agent vectors differ from the Python reference: ' + ', '.join(stale), file=sys.stderr)
        return 1
    print('Agent vectors match the Python reference')
    return 0


if __name__ == '__main__':
    sys.exit(main())
