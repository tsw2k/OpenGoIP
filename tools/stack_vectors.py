"""Full-stack route vectors: a line and a bank slot through the listener and the route owner.

Imported by ``tools/agent_vectors.py``, which writes ``agent/vectors/stack.json`` (NODE-28,
NODE-29).

Each scenario runs two unchanged ``SimConnections.handle`` loops, one for a GoIP line and
one for a SIM bank slot, on an event loop with a virtual clock. They share one unchanged
``NativeRelay``. The relay's database answers come from a script, as in the relay traces
(``agent/vectors/relay``): route checks, the first card command, the reset fence and the
route close. The route itself is opened at a scripted time from both registered sessions,
because planning a route belongs to the authority. TCP acknowledgement of each socket is
scripted too.

One ordered log holds socket writes and closes, relay events, card trace entries, route
closes and database writes of the listener and the relay. The scenarios start from the
relay traces: their frames are signed with the device keys of the listener vectors, sent
at their trace times on the two sockets, and their ticks, acknowledgement changes and
database answers become timers.
"""

import asyncio
import random
from unittest.mock import patch

import agent_vectors as traces
import listener_vectors as lv
from goipcontrol import card_diagnostics, device_connections, native_simbank
from goipcontrol import native_sim_relay as relay
from goipcontrol import remote_sim_listener as listener
from goipcore import sim_transport as wire


SEED = 20261212
FUZZ_COUNT = 240
DEVICES = {'tcp': {'line': 101, 'bank': 202}, 'tcp_rc4': {'line': 401, 'bank': 501}}
ROLES = {'line': wire.MODULE, 'bank': wire.BANK}
SIDES = ('line', 'bank')
REGISTERED = {'line': 0.5003, 'bank': 0.5011}
OPEN_AT = 0.8
START = 1.0
# Plain TCP firmware sends no lengths; the reader ends a frame at a receive gap.
PLAIN_GAP = 0.13
STEP_GAP = 1.3e-5
KEEPALIVE_SECONDS = 20.0
TICK_OFFSET = 2.0007
EOF_GAP = {'line': 0.0, 'bank': 0.0003}


class StackDb(lv.FakeDb):
    """Adds the session close updates of ``NativeRelay`` to the listener's scripted table."""

    def execute(self, sql, params=()):
        state = self.state
        if sql.startswith('UPDATE remote_sim_credentials SET tcp_connection_id=NULL WHERE generation=?'):
            generation, connection = params
            if state['connections'].get(generation) != connection:
                return lv.FakeRows([])
            state['connections'][generation] = None
            return lv.FakeRows([{'generation': generation}])
        if sql.startswith('UPDATE simbank_native_slots SET connection_id=NULL WHERE generation=?'):
            generation, connection = params
            if state['slots'].get(generation) != connection:
                return lv.FakeRows([])
            state['slots'][generation] = None
            return lv.FakeRows([{'peer_ip': lv.SOURCE, 'peer_port': lv.PEER[1]}])
        return super().execute(sql, params)


class RecordingTrace(card_diagnostics.Trace):
    def __init__(self, log):
        super().__init__()
        self.log = log

    def add(self, direction, kind, size, code=None, *, wire_data=None):
        super().add(direction, kind, size, code, wire_data=wire_data)
        self.log.append(['trace', direction, kind, size, code, None if wire_data is None else wire_data.hex()])


def side(session):
    """The scenario's name for the session's connection."""
    return session.connection_id.removesuffix('-conn')


class StackRelay(relay.NativeRelay):
    """``NativeRelay`` with scripted database answers; the route logic runs unchanged."""

    def __init__(self, oracle, log, connect):
        super().__init__(None, connect=connect)
        self.oracle = oracle
        self.log = log

    def note_event(self, session, peer, command, size, reason, *, at=None, result='observed'):
        self.log.append(['event', side(session), command, reason, result, session.role, session.wire_id])

    def event(self, session, peer, frame, result, reason):
        self.log.append(['event', side(session), frame.command, reason, result, session.role, session.wire_id])

    def control_event(self, session, command, reason):
        self.log.append(['event', side(session), command, reason, 'sent', session.role, session.wire_id])

    def observe_startup_atr(self, session, raw):
        self.log.append(['event', side(session), 0, 'startup_atr_observed', 'observed', session.role, session.wire_id])

    async def attach(self, session, command):
        # Planning a route belongs to the authority; the scenario opens it at a scripted time.
        self.log.append(['event', side(session), command, 'route_attach_requested', 'pending',
                         session.role, session.wire_id])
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
        self.log.append(['closed', notify_bank_loss, route.bank.idle_binding is not None])
        # The line hears about the loss only while its binding stays bound.
        return notify_bank_loss and self.oracle['notify']

    def open_route(self, wires, config, now):
        line = self.sessions.get((wire.MODULE, wires['line']))
        bank = self.sessions.get((wire.BANK, wires['bank']))
        if (not line or not bank or line.writer.is_closing() or bank.writer.is_closing()
                or line.connection_id in self.routes or bank.connection_id in self.routes):
            self.log.append(['open', False])
            return
        route = relay.Route('binding-1', 1, line, bank, ghsfvt_long=config['ghsfvt_long'],
                            require_bank_atr=config['require_bank_atr'],
                            restart_after_peer=config['restart_after_peer'],
                            authorized_until=now + relay.ROUTE_AUTHORIZATION_SECONDS if config['authorized'] else 0)
        route.trace = RecordingTrace(self.log)
        self.routes[line.connection_id] = self.routes[bank.connection_id] = route
        line.notify_unbound = False
        bank.idle_binding = None
        self.log.append(['open', True])


class StackWriter:
    def __init__(self, name, log, loop, reader, ended):
        self.name, self.log, self.loop, self.reader, self.ended = name, log, loop, reader, ended
        self.closing = False
        self.transport = self

    def get_extra_info(self, name, default=None):
        return lv.PEER if name == 'peername' else default

    def get_write_buffer_size(self):
        return 0

    def write(self, data):
        self.log.append(['write', lv.at(self.loop), self.name, bytes(data).hex()])

    async def drain(self):
        return None

    def is_closing(self):
        return self.closing

    def close(self, kind='close'):
        if not self.closing:
            self.log.append([kind, lv.at(self.loop), self.name])
        self.closing = True
        # The transport stops reading; bytes already received stay readable.
        self.ended.add(self.name)
        self.reader.feed_eof()

    def abort(self):
        # `expire_tcp_socket`: a reset when data is unacknowledged, logged apart from close.
        self.close('abort')


def acknowledged(rule, end):
    if rule is None:
        return None
    if rule == 'all':
        return True
    return rule >= end


def check_order(scenario):
    times = [item[0] for item in scenario['timers']]
    for item in scenario['connections']:
        times += [chunk[0] for chunk in item['chunks']] + [item['eof']] * (item['eof'] is not None)
        times += [item['start']] * (item['start'] != 0)
    if len(set(times)) != len(times):
        raise ValueError(f'{scenario["name"]}: two inputs at one time have no defined order')


def run(scenario):
    check_order(scenario)
    state = lv.new_state(slots={})
    log = state['observed']
    errors = []
    oracle = {'check': 'ready', 'card_started': True, 'reset_saved': True, 'notify': True}
    oracle.update(scenario['oracle'])
    connections_ = scenario['connections']
    acks = {item['name']: 'all' for item in connections_}
    wires = DEVICES[scenario['mode']]

    async def main():
        loop = asyncio.get_running_loop()
        readers = {item['name']: asyncio.StreamReader() for item in connections_}
        ended = set()

        def arrive(name, data):
            if name not in ended:
                readers[name].feed_data(data)

        def finish(name):
            ended.add(name)
            readers[name].feed_eof()

        for item in connections_:
            for when, data in item['chunks']:
                loop.call_at(when, arrive, item['name'], bytes.fromhex(data))
            if item['eof'] is not None:
                loop.call_at(item['eof'], finish, item['name'])

        def tick():
            async def run_tick():
                await owner.expire_routes(list(owner.sessions.values()))
                await owner.refresh_route_authorizations()
            loop.create_task(run_tick())

        def timer(kind, value):
            if kind == 'open':
                owner.open_route(wires, value, loop.time())
            elif kind == 'tick':
                tick()
            elif kind == 'ack':
                acks.update(value)
            elif kind == 'oracle':
                oracle.update(value)
            else:
                raise ValueError(kind)

        for when, kind, value in scenario['timers']:
            loop.call_at(when, timer, kind, value)

        connect = lambda _settings: StackDb(state)  # noqa: E731
        with lv.scripted(state):
            owner = StackRelay(oracle, log, connect)
            connections = object.__new__(listener.SimConnections)
            connections.settings = connections.key = None
            connections.allowed = lv.Allowed()
            connections.clients = 0
            connections.writers = set()
            connections.connect = connect
            connections.relay = owner
            names = iter([item['name'] + '-conn' for item in sorted(connections_, key=lambda item: item['start'])])

            def rejected(_settings, _service, _transport, _peer, *, reason='', wire_id=None, role=None, command=None):
                log.append(['rejected', reason, wire_id, role, command])

            def observe_atr(_db, generation, identities):
                log.append(['startup_identities', generation, sorted(identities)])

            def record(_db, entry, frame, _peer, connection_id, _established, _identities=None):
                # A bank A1 points the slot row at its connection (``native_simbank.record``).
                log.append(['bank', entry['generation'], frame.command])
                if frame.command == 1:
                    state['slots'][entry['generation']] = connection_id
                return True

            async def serve(name, start):
                if start:
                    await asyncio.sleep(start - loop.time())
                writer = StackWriter(name, log, loop, readers[name], ended)
                await connections.handle(readers[name], writer, scenario['mode'])
                log.append(['end', lv.at(loop), name])

            with patch.object(device_connections, 'rejected', rejected), \
                    patch.object(native_simbank, 'observe_atr_before_registration', observe_atr), \
                    patch.object(native_simbank, 'record', record), \
                    patch.object(listener, 'keep_socket_alive', lambda writer: None), \
                    patch.object(listener, 'uid', lambda: next(names)), \
                    patch.object(listener.asyncio, 'to_thread', lv.run_now), \
                    patch.object(relay, 'monotonic', loop.time), \
                    patch.object(relay.Session, 'tcp_acknowledged',
                                 lambda session, end: acknowledged(acks[side(session)], end)), \
                    patch.object(listener.LOG, 'error', lambda message, *args: errors.append(message)):
                await asyncio.gather(*(serve(item['name'], item['start']) for item in connections_))

    lv.run_virtual(main)
    if errors:
        raise AssertionError(f'{scenario["name"]}: {errors}')
    return {**scenario, 'expect': log}


# Scenarios ------------------------------------------------------------------------------

def signed(mode, name, command, sequence, payload=b''):
    entry = lv.BY_WIRE[DEVICES[mode][name]]
    raw = lv.raw_frame(entry[4], command, entry[3], sequence, entry[7], payload)
    return lv.tcp_rc4(raw, entry[8]) if mode == 'tcp_rc4' else raw


def route_config(route):
    config = {'ghsfvt_long': True, 'require_bank_atr': False, 'restart_after_peer': False, 'authorized': True}
    config.update(route)
    return config


def from_trace(name, base, mode, *, eof=None, ack_offset=0, keepalive=(), ticks=False):
    """A stack scenario from relay trace steps: frames on the sockets, other steps as timers.

    ``keepalive`` names the sides that also send A1 every 20 seconds, as the firmware does;
    ``ticks`` adds the relay's maintenance every 2 seconds.
    """
    chunks = {name_: [[REGISTERED[name_], signed(mode, name_, 1, 1).hex()]] for name_ in SIDES}
    timers = [[OPEN_AT, 'open', route_config(base.get('route', {}))]]
    last = {name_: REGISTERED[name_] for name_ in SIDES}
    now = START
    for index, step in enumerate(base['steps']):
        now = max(now + STEP_GAP, round(START + step['at'] + STEP_GAP * (index + 1), 7))
        if 'from' in step:
            frame = wire.SignedFrame.decode(bytes.fromhex(step['frame']))
            if mode == 'tcp':
                now = max(now, last[step['from']] + PLAIN_GAP)
            sequence = frame.sequence
            if sequence == traces.WIRES[step['from']]:
                # A tracked GHSFVT reset carries the line's wire id as its sequence.
                sequence = DEVICES[mode][step['from']]
            data = signed(mode, step['from'], frame.command, sequence, frame.payload)
            now = round(now, 7)
            chunks[step['from']].append([now, data.hex()])
            last[step['from']] = now
        elif step.get('tick'):
            timers.append([round(now, 7), 'tick', None])
        elif 'ack' in step:
            value = step['ack'] if not isinstance(step['ack'], int) else step['ack'] + ack_offset
            timers.append([round(now, 7), 'ack', {'bank': value}])
        elif 'oracle' in step:
            timers.append([round(now, 7), 'oracle', step['oracle']])
    eofs = {name_: None if (eof or {}).get(name_) is None else round(now + eof[name_] + EOF_GAP[name_], 7)
            for name_ in SIDES}
    for name_ in keepalive:
        until = eofs[name_] if eofs[name_] is not None else now + 30.0
        at, count = REGISTERED[name_] + KEEPALIVE_SECONDS, 0
        while at < until:
            if all(abs(at - chunk[0]) >= PLAIN_GAP for chunk in chunks[name_]):
                chunks[name_].append([round(at, 7), signed(mode, name_, 1, 900000 + count).hex()])
            at, count = at + KEEPALIVE_SECONDS, count + 1
        chunks[name_].sort()
    if ticks:
        at = TICK_OFFSET
        while at < now + 100.0:
            timers.append([round(at, 7), 'tick', None])
            at += relay.ROUTE_CHECK_INTERVAL
    timers.sort(key=lambda item: item[0])
    connections_ = [{'name': name_, 'device': name_, 'start': 0.0, 'chunks': chunks[name_], 'eof': eofs[name_]}
                    for name_ in SIDES]
    return {'name': name, 'mode': mode, 'oracle': base.get('oracle', {}), 'timers': timers,
            'connections': connections_}


def connect_later(scenario, name, device, start, frames=(), eof=None):
    """Add connection `name` of `device` that registers at `start` and then sends `frames`
    (time, command, sequence, payload)."""
    mode = scenario['mode']
    chunks = [[round(start + 0.0003, 7), signed(mode, device, 1, 1).hex()]]
    chunks += [[round(at, 7), signed(mode, device, command, sequence, payload).hex()]
               for at, command, sequence, payload in frames]
    scenario['connections'].append({'name': name, 'device': device, 'start': round(start, 7), 'chunks': chunks,
                                     'eof': eof})
    return scenario


def send(scenario, name, frames):
    """Add frames (time, command, sequence, payload) to an existing connection."""
    item = next(item for item in scenario['connections'] if item['name'] == name)
    item['chunks'] = sorted(item['chunks'] + [[round(at, 7), signed(scenario['mode'], item['device'], command,
                                                                       sequence, payload).hex()]
                                              for at, command, sequence, payload in frames])
    return scenario


def at_times(scenario, *timers):
    scenario['timers'] = sorted(scenario['timers'] + [list(timer) for timer in timers], key=lambda item: item[0])
    return scenario


def handwritten(bases):
    cases = []
    for base in bases:
        for mode in ('tcp', 'tcp_rc4'):
            cases.append(run(from_trace(f'{base["name"]}_{mode}', base, mode, eof={'line': 0.5, 'bank': 0.7},
                                        ack_offset=40)))
    by_name = {base['name']: base for base in bases}
    exchange = by_name['startup_select_get_response']
    cases += [
        # The last APDU ended before the line disconnected: the bank slot can serve the binding again.
        run(from_trace('line_leaves_after_exchange', exchange, 'tcp', eof={'line': 0.4})),
        # A bank disconnect closes the route and tells the line its binding lost the bank.
        run(from_trace('bank_leaves_during_exchange', exchange, 'tcp_rc4', eof={'bank': 0.4})),
        # Both sockets idle out: the bank after 35 seconds, the line after 60.
        run(from_trace('idle_sockets_expire', exchange, 'tcp')),
        # With keepalives the bank socket stays up; route maintenance ends the silent exchange.
        run(from_trace('bank_silence_aborts_with_unacknowledged_card', by_name['response_silence_timeout'],
                       'tcp_rc4', eof={'line': 70.0}, keepalive=SIDES, ticks=True, ack_offset=40)),
        run(from_trace('reset_silence_aborts', by_name['tracked_reset_repeat_and_timeout'], 'tcp',
                       keepalive=SIDES, ticks=True)),
    ]
    late = from_trace('route_opens_after_bank_registers', exchange, 'tcp', eof={'line': 0.5, 'bank': 0.6})
    late['timers'] = [[0.5007, 'open', route_config({})], *late['timers']]
    cases.append(run(late))
    atr = bytes.fromhex(traces.ATR_T0)
    for mode in ('tcp', 'tcp_rc4'):
        wires = DEVICES[mode]
        # A new line connection replaces the old one and ends its route; the authority opens another.
        line = from_trace(f'line_reconnects_{mode}', exchange, mode)
        connect_later(line, 'line2', 'line', 3.0, [(3.7, 50, wires['line'], b''), (4.9, 0, 3001, b'\xff\x00\xff')],
                      eof=6.0)
        send(line, 'bank', [(3.9, 0, 3002, atr), (5.1, 0, 3003, b'\x00\xff')])
        at_times(line, [3.5, 'open', route_config({})])
        cases.append(run(line))
        # A new bank slot connection replaces the old one; the line keeps its socket.
        bank = from_trace(f'bank_reconnects_{mode}', exchange, mode, eof={'line': 5.0})
        connect_later(bank, 'bank2', 'bank', 3.0, [(3.9, 0, 3002, atr)], eof=6.1)
        send(bank, 'line', [(3.7, 50, wires['line'], b'')])
        # In plain TCP this ICCID report is still waiting for its receive gap when the slot reconnects.
        send(bank, 'bank', [(2.9905, 77, 3005, b'8970101234567890123F')])
        at_times(bank, [3.5, 'open', route_config({})])
        cases.append(run(bank))
    # A revoked route ends; the next route on the same bank socket follows its earlier reset.
    reopened = from_trace('route_reopens_after_revocation', exchange, 'tcp', eof={'line': 3.0, 'bank': 3.1})
    send(reopened, 'bank', [(3.1, 0, 3001, atr), (3.5, 0, 3002, atr)])
    send(reopened, 'line', [(3.3, 50, DEVICES['tcp']['line'], b'')])
    at_times(reopened, [2.2, 'open', route_config({})], [2.3, 'oracle', {'check': None}], [2.5, 'tick', None],
             [2.7, 'oracle', {'check': 'ready'}], [2.9, 'open', route_config({})])
    cases.append(run(reopened))
    # A route opened without a fresh check asks the authority before the first card frame.
    unchecked = from_trace('unauthorized_route_checks_first_frame', by_name['restart_after_peer'], 'tcp',
                           eof={'line': 1.0, 'bank': 1.1})
    unchecked['timers'][0][2]['authorized'] = False
    unchecked['oracle'] = {'check': 'identity_pending'}
    at_times(unchecked, [1.35, 'oracle', {'check': 'ready'}])
    send(unchecked, 'line', [(1.5, 200, 4001, b'')])
    cases.append(run(unchecked))
    for mode in ('tcp', 'tcp_rc4'):
        # A bank report that fails the frame checks leaves the route and its authorization alone.
        report = from_trace(f'bank_report_rejected_during_route_{mode}', exchange, mode, eof={'line': 1.0, 'bank': 1.1})
        at_times(report, [2.3, 'oracle', {'check': 'identity_pending'}])
        send(report, 'bank', [(2.4, 76, 3001, b'XXXXXXXXXXXXXXX')])
        send(report, 'line', [(2.6, 0, 3002, bytes.fromhex('a0b000000a'))])
        cases.append(run(report))
    startup = by_name['startup_select_get_response']['steps'][:6]
    def steps(*frames):
        return [*startup, *({'at': 0.8 + 0.1 * index, 'from': side_, 'frame': traces.frame(side_, 0, 2000 + index,
                                                                                            bytes.fromhex(payload))}
                            for index, (side_, payload) in enumerate(frames))]
    # P3 of 00 asks for 256 bytes: the bank's block is 259 bytes long.
    long_block = {'name': 'get_response_256', 'steps': steps(('line', 'a0a40000027f20'), ('bank', '9f00'),
                                                             ('line', 'a0c0000000'),
                                                             ('bank', 'c0' + '5a' * 256 + '9000'))}
    cases.append(run(from_trace('get_response_256_bytes', long_block, 'tcp', eof={'line': 1.0, 'bank': 1.1})))
    # Without GHSFVT Long Command the reader splits the reply by its receive gap, not by P3.
    short = {'name': 'short', 'route': {'ghsfvt_long': False},
             'steps': steps(('line', 'a0a40000027f20'), ('bank', '9f16'), ('line', 'a0c0000016'), ('bank', '6a82'),
                            ('line', 'a0b000000a'))}
    cases.append(run(from_trace('short_get_response_status', short, 'tcp', eof={'line': 1.0, 'bank': 1.1})))
    return cases


def fuzzed(bases):
    rng = random.Random(SEED)
    cases = []
    for index in range(FUZZ_COUNT):
        base = traces.mutate(rng, bases, index)
        mode = rng.choice(('tcp', 'tcp', 'tcp_rc4'))
        eof = {name: rng.choice((None, 0.05, 0.5, 3.0, 40.0)) for name in SIDES}
        keepalive = [name for name in SIDES if rng.random() < 0.5]
        scenario = from_trace(f'fuzz_{index:03d}', base, mode, eof=eof, ack_offset=rng.choice((0, 40, 80)),
                              keepalive=keepalive, ticks=rng.random() < 0.5)
        if rng.random() < 0.1:
            scenario['timers'][0][0] = rng.choice((0.5007, 0.4, 1.0 + rng.random()))
        if rng.random() < 0.2:
            device = rng.choice(SIDES)
            last = max(chunk[0] for item in scenario['connections'] for chunk in item['chunks'])
            start = round(rng.uniform(1.2, last + 3.0) + 0.00017, 5)
            sequence = DEVICES[mode]['line'] if device == 'line' else 5000
            frames = [(start + 0.4013, 50 if device == 'line' else 0, sequence,
                       b'' if device == 'line' else bytes.fromhex(traces.ATR_T0))] * (rng.random() < 0.6)
            connect_later(scenario, device + '2', device, start, frames,
                          eof=rng.choice((None, round(start + rng.choice((1.0, 6.0, 40.0)) + 0.00031, 7))))
            at_times(scenario, [round(start + 0.2011, 7), 'open', route_config(base.get('route', {}))])
        cases.append(run(scenario))
    return cases


def generate(bases):
    return {'format': 1, 'endpoints': lv.endpoint_vectors(), 'seed': SEED,
            'scenarios': handwritten(bases) + fuzzed(bases)}
