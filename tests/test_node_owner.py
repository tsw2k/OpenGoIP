"""The owner end of a Python node (`goipcontrol/node_owner.py`, NL-21 to NL-23, NL-30, NL-34
to NL-37).

`RemoteStackTests` plays the stored full-stack scenarios (`agent/vectors/stack.json`) with
the line at one Python node and the bank slot at another, as the site agent's
`remote_card_legs_match_the_local_reference` does: the lines connect to a gateway node whose
relay owns each route, the bank slots to a SIM node whose card device end (`node_card`)
serves its leg, and envelopes cross at once and in order. Both nodes write one log, which
must be the log of the local relay. The owner end's leg names map to the bank slot's
connection, and the leg close that a bank silence causes joins the bank slot's close record.
Acknowledgement crosses as `DELIVERED`, so it can only grow: a scenario whose scripted
acknowledgement shrinks or becomes unknown has no Node Link equivalent, and is skipped when
its log differs.

The other cases check the owner end's own rules with a scripted authority and a card device
end played with the reference route table: bindings, opening and its backoff, path admission,
grant renewal, the leg as bank side of the relay route, its closes, and route `PING`.
`tests_postgres/test_node_owner.py` runs the same code as a process against a SIM site agent.
"""

import asyncio
from collections import deque
from dataclasses import replace
import json
from pathlib import Path
import sys
import unittest
from unittest import mock
from uuid import UUID

from goipcore import node_grant, sim_transport as wire
from goipcore.node_link import (CloseReason, DeliveryMode, Direction, Envelope, ErrorCode, NodeLinkError,
                                RouteDescriptor, RouteTable, SourceKind, Type, read_open, read_reason)
from goipcontrol import native_sim_relay as relay, node_card, node_owner, node_transit
from goipcontrol.node_transit import Binding, Opened, Refused, Unreachable

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
try:
    import listener_vectors as lv  # noqa: E402
    import stack_vectors as sv  # noqa: E402
    from goipcontrol import remote_sim_listener as listener  # noqa: E402
finally:
    sys.path.remove(str(ROOT / 'tools'))

GATEWAY, SIM, TRANSIT, OTHER = (UUID(int=value) for value in (1, 2, 3, 4))
LINE, SOURCE = UUID(int=11), UUID(int=12)
GRANT = bytes(node_grant.SIZE)
TIMED = ('write', 'close', 'abort', 'end')


def descriptor(line_wire, bank_wire, transit=None):
    return RouteDescriptor(GATEWAY, LINE, line_wire, SIM, SOURCE, bank_wire, SourceKind.BANK, transit)


def same(actual, expected):
    if len(actual) != len(expected):
        return False
    timed = expected[0] in TIMED
    return all(abs(a - e) < 2e-6 if timed and index == 1 else a == e
               for index, (a, e) in enumerate(zip(actual, expected)))


class Fabric:
    """Zero-latency channels between the nodes: an envelope reaches its node at once, after
    the envelopes before it, and never while that node handles another."""

    def __init__(self):
        self.nodes = {}
        self.queue = deque()
        self.pumping = False
        self.down = set()

    def links(self, me):
        fabric = self

        class Links:
            client = None

            def submit(self, peer, envelope):
                if peer in fabric.down:
                    return False
                fabric.queue.append((peer, me, envelope))
                fabric.pump()
                return True

            def connected(self, peer):
                return peer not in fabric.down

            def rtt(self, peer):
                return None

            def buffered(self, peer):
                return 0

            def peername(self, peer):
                return ('10.77.0.' + str(peer.int % 250 + 1), 7400)

        return Links()

    def pump(self):
        if self.pumping:
            return
        self.pumping = True
        try:
            while self.queue:
                to, sender, envelope = self.queue.popleft()
                self.nodes[to](sender, envelope)
        finally:
            self.pumping = False


class Replay:
    """One stack scenario across two nodes."""

    def __init__(self, scenario):
        self.scenario = scenario
        self.state = lv.new_state(slots={})
        self.log = self.state['observed']
        self.oracle = {'check': 'ready', 'card_started': True, 'reset_saved': True, 'notify': True}
        self.oracle.update(scenario['oracle'])
        self.acks = {item['name']: 'all' for item in scenario['connections']}
        self.written = {item['name']: 0 for item in scenario['connections']}
        self.inexpressible = False
        self.banks = {}
        self.slot_routes = {}
        self.aborted = {}
        self.observed = {}
        self.expired = set()
        self.extra = []
        self.next_route = 0

    def side(self, session):
        if session.mode == relay.PEER_MODE:
            return self.banks[session.endpoint.route_id]
        return session.connection_id.removesuffix('-conn')

    def run(self):
        sv.check_order(self.scenario)
        errors = []
        replay = self
        connections_ = self.scenario['connections']
        mode = self.scenario['mode']
        wires = sv.DEVICES[mode]

        class GatewayRelay(sv.StackRelay):
            pass

        async def settle():
            # The gateway node handles what the SIM node just sent before the SIM node goes on.
            for _ in range(8):
                await asyncio.sleep(0)

        class SimRelay(sv.StackRelay):
            async def register(self, session):
                key = session.role, session.wire_id
                previous = self.sessions.get(key)
                if previous is None or self.leg_of(previous) is None:
                    return await super().register(session)
                # `NativeRelay.register`, with the gateway node's turn while the lock holds the
                # replaced slot's own close back.
                async with self.lock:
                    self.legs.slot_closed(previous, lost=False)
                    # The replaced socket's reader sees its end only after this registration,
                    # as when nothing in between yields.
                    previous.writer.close(eof=False)
                    await settle()
                    await self.close_route(previous)
                    self.sessions[key] = session
                    previous.writer.reader.feed_eof()

            async def handle_leg(self, session, frame):
                await super().handle_leg(session, frame)
                await settle()

            def expire_tcp_socket(self, session):
                replay.expired.add(session.connection_id)
                super().expire_tcp_socket(session)

            async def disconnect(self, session, peer, reason):
                if self.sessions.get((session.role, session.wire_id)) is session and self.leg_of(session) is not None:
                    self.legs.slot_closed(session, lost=True)
                    await settle()
                await super().disconnect(session, peer, reason)

            def note_event(self, session, peer, command, size, reason, *, at=None, result='observed'):
                if reason != 'card_leg_opened':
                    super().note_event(session, peer, command, size, reason, at=at, result=result)

            def close_bank_slot(self, session, peer, reason):
                # The owner end's leg close joins the bank slot's close record.
                route_id = replay.slot_routes.get(session.connection_id)
                closed = replay.aborted.pop(route_id, None)
                observed = replay.observed.pop(route_id, None)
                if closed is None and observed is not None:
                    if session.connection_id in replay.expired:
                        # The local relay observes an expiring socket's delivery too.
                        closed = (session.response_timeout, observed)
                    else:
                        # The bank slot went away by itself; the local relay's socket lost this.
                        replay.extra.append(observed)
                if closed is not None:
                    session.response_timeout, observed = closed
                    for attribute, name in node_owner.DELIVERY_NAMES:
                        if f'{name}_acked' in observed:
                            setattr(session, attribute, True)
                        elif f'{name}_unacked' in observed:
                            setattr(session, attribute, False)
                return super().close_bank_slot(session, peer, reason)

        class Writer(sv.StackWriter):
            def write(self, data):
                replay.written[self.name] += len(data)
                super().write(data)

            def close(self, kind='close', *, eof=True):
                if eof:
                    return super().close(kind)
                if not self.closing:
                    self.log.append([kind, lv.at(self.loop), self.name])
                self.closing = True
                self.ended.add(self.name)

        def logged(event, **fields):
            if event == 'leg_closed':
                if fields['reason'] == '-':
                    replay.observed[fields['route']] = fields['observed'].split(',')
                else:
                    replay.aborted[fields['route']] = (fields['reason'], fields['observed'].split(','))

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
                    await gateway.expire_routes(list(gateway.sessions.values()))
                    await gateway.refresh_route_authorizations()
                loop.create_task(run_tick())

            def open_route(config):
                self.next_route += 1
                route_id = self.next_route
                binding = Binding(route_id, 'binding-1', descriptor(wires['line'], wires['bank']),
                                  ghsfvt_long=config['ghsfvt_long'], require_bank_atr=config['require_bank_atr'])
                owner.attempts = {route_id: node_owner.Attempt(binding)}
                profile[0] = (config['ghsfvt_long'], config['require_bank_atr'])
                owner.open(binding, Opened(route_id, 1, 0, None, GRANT),
                           restart_after_peer=config['restart_after_peer'], authorized=config['authorized'])
                leg = owner.owned.get(route_id)
                opened = leg is not None and leg.route is not None
                if opened:
                    leg.route.trace = sv.RecordingTrace(self.log)
                self.log.append(['open', opened])

            def acknowledge(value):
                for name, rule in value.items():
                    before = self.acks[name]
                    before = (self.written[name] if before == 'all' else None if before is None
                              else min(before, self.written[name]))
                    shrinks = rule is None or (rule != 'all' and (before is None or rule < before))
                    self.acks[name] = rule
                    self.inexpressible |= shrinks
                legs.report()

            def timer(kind, value):
                if kind == 'open':
                    open_route(value)
                elif kind == 'tick':
                    tick()
                elif kind == 'ack':
                    acknowledge(value)
                elif kind == 'oracle':
                    self.oracle.update(value)
                else:
                    raise ValueError(kind)

            for when, kind, value in self.scenario['timers']:
                loop.call_at(when, timer, kind, value)

            connect = lambda _settings: sv.StackDb(self.state)  # noqa: E731
            with lv.scripted(self.state):
                gateway = GatewayRelay(self.oracle, self.log, connect)
                sim = SimRelay(self.oracle, self.log, connect)
                fabric = Fabric()
                owner = node_owner.OwnerEnd(GATEWAY, 7, gateway, fabric.links(GATEWAY))
                profile = [None]

                def verify(route_id, generation, descriptor_, grant):
                    ghsfvt_long, require_bank_atr = profile[0]
                    return mock.Mock(ghsfvt_long=ghsfvt_long, require_bank_atr=require_bank_atr)

                legs = node_card.CardLegs(SIM, 8, sim, submit=fabric.links(SIM).submit, verify=verify)
                sim.legs = legs

                def to_sim(sender, envelope):
                    if envelope.type == Type.OPEN:
                        legs.open(sender, envelope)
                        leg = legs.legs.get(envelope.route_id)
                        if leg is not None:
                            self.banks[envelope.route_id] = self.side(leg.session)
                            self.slot_routes[leg.session.connection_id] = envelope.route_id
                    elif envelope.route_id in legs.legs:
                        legs.receive(sender, envelope)

                def to_gateway(sender, envelope):
                    if envelope.route_id in owner.owned:
                        owner.receive(sender, envelope)

                fabric.nodes = {SIM: to_sim, GATEWAY: to_gateway}
                gateway_connections = object.__new__(listener.SimConnections)
                sim_connections = object.__new__(listener.SimConnections)
                for connections, node_relay in ((gateway_connections, gateway), (sim_connections, sim)):
                    connections.settings = connections.key = None
                    connections.allowed = lv.Allowed()
                    connections.clients = 0
                    connections.writers = set()
                    connections.connect = connect
                    connections.relay = node_relay
                names = iter([item['name'] + '-conn' for item in sorted(connections_, key=lambda item: item['start'])])

                def rejected(_settings, _service, _transport, _peer, *, reason='', wire_id=None, role=None,
                             command=None):
                    self.log.append(['rejected', reason, wire_id, role, command])

                def observe_atr(_db, generation, identities):
                    self.log.append(['startup_identities', generation, sorted(identities)])

                def record(_db, entry, frame, _peer, connection_id, _established, _identities=None):
                    self.log.append(['bank', entry['generation'], frame.command])
                    if frame.command == 1:
                        self.state['slots'][entry['generation']] = connection_id
                    return True

                async def serve(name, start):
                    if start:
                        await asyncio.sleep(start - loop.time())
                    writer = Writer(name, self.log, loop, readers[name], ended)
                    connections = sim_connections if name.startswith('bank') else gateway_connections
                    await connections.handle(readers[name], writer, mode)
                    self.log.append(['end', lv.at(loop), name])

                with mock.patch.object(sv.device_connections, 'rejected', rejected), \
                        mock.patch.object(sv.native_simbank, 'observe_atr_before_registration', observe_atr), \
                        mock.patch.object(sv.native_simbank, 'record', record), \
                        mock.patch.object(listener, 'keep_socket_alive', lambda writer: None), \
                        mock.patch.object(listener, 'uid', lambda: next(names)), \
                        mock.patch.object(listener.asyncio, 'to_thread', lv.run_now), \
                        mock.patch.object(relay, 'monotonic', loop.time), \
                        mock.patch.object(sv, 'side', self.side), \
                        mock.patch.object(relay.Session, 'tcp_acknowledged',
                                          lambda session, end: sv.acknowledged(self.acks[self.side(session)], end)), \
                        mock.patch.object(node_owner, 'log', logged), \
                        mock.patch.object(node_card, 'log', lambda event, **fields: None), \
                        mock.patch.object(listener.LOG, 'error', lambda message, *args: errors.append(message)):
                    await asyncio.gather(*(serve(item['name'], item['start']) for item in connections_))

        lv.run_virtual(main)
        if errors:
            raise AssertionError(f'{self.scenario["name"]}: {errors}')
        return self.log


class RemoteStackTests(unittest.TestCase):
    def test_remote_card_legs_match_the_local_reference(self):
        document = json.loads((ROOT / 'agent' / 'vectors' / 'stack.json').read_text(encoding='utf-8'))
        scenarios = document['scenarios']
        failures, skipped, extra = [], 0, 0
        for scenario in scenarios:
            replay = Replay(scenario)
            actual = replay.run()
            extra += len(replay.extra)
            expected = scenario['expect']
            first = next((index for index in range(max(len(actual), len(expected)))
                          if index >= len(actual) or index >= len(expected)
                          or not same(actual[index], expected[index])), None)
            if first is None:
                continue
            if replay.inexpressible:
                skipped += 1
                continue
            failures.append(f'{scenario["name"]} entry {first}:\n  before   '
                            f'{expected[first - 1] if first else None}\n  expected '
                            f'{expected[first] if first < len(expected) else None}\n  actual   '
                            f'{actual[first] if first < len(actual) else None}')
        self.assertFalse(failures, f'{len(failures)} of {len(scenarios)} scenarios differ ({skipped} skipped):\n'
                         + '\n'.join(failures[:12]))
        self.assertGreaterEqual(len(scenarios), 250)
        self.assertLess(skipped * 5, len(scenarios))


# The owner end's own rules, with a scripted card device end and authority. ------------

LINE_WIRE, BANK_WIRE = 401, 501
NOW = 1_800_000_000


def bank_frame(command, payload=b'', sequence=1):
    # The card device end readdresses bank frames to the gateway's wire id.
    return wire.SignedFrame.build(LINE_WIRE, command, wire.BANK, sequence, b'bankpw', payload)


def line_frame(command, payload=b'', sequence=1):
    return wire.SignedFrame.build(LINE_WIRE, command, wire.MODULE, sequence, b'linepw', payload)


class Writer:
    def __init__(self):
        self.data = bytearray()
        self.closing = False
        self.transport = self

    def write(self, data):
        self.data.extend(data)

    def is_closing(self):
        return self.closing

    def close(self):
        self.closing = True

    def abort(self):
        self.closing = True

    def get_write_buffer_size(self):
        return 0

    def get_extra_info(self, name, default=None):
        return ('192.0.2.1', 4000) if name == 'peername' else default


class Relay(relay.NativeRelay):
    """The relay without its database."""

    def __init__(self):
        super().__init__(None)
        self.events = []
        self.handled = []

    def note_event(self, session, peer, command, size, reason, *, at=None, result='observed'):
        self.events.append((session.connection_id, command, reason))

    def event(self, session, peer, frame, result, reason):
        self.events.append((session.connection_id, frame.command, reason))

    def control_event(self, session, command, reason):
        self.events.append((session.connection_id, command, reason))

    async def handle(self, session, frame, peer):
        self.handled.append((session.connection_id, frame.command, frame.payload))
        await super().handle(session, frame, peer)


class Links:
    def __init__(self):
        self.sent = []
        self.connected_nodes = {SIM, TRANSIT, OTHER}
        self.rtts = {}
        self.client = None

    def submit(self, peer, envelope):
        if peer not in self.connected_nodes:
            return False
        self.sent.append((peer, envelope))
        return True

    def connected(self, peer):
        return peer in self.connected_nodes

    def rtt(self, peer):
        return self.rtts.get(peer)

    def buffered(self, peer):
        return 0

    def peername(self, peer):
        return ('10.77.0.9', 7400)

    def take(self, kind=None):
        sent, self.sent = self.sent, []
        return [item for item in sent if kind is None or item[1].type == kind]


class Client:
    def __init__(self):
        self.opens = []
        self.renewals = []
        self.generation = 0
        self.transit = None
        self.failure = None
        self.renew_failure = None
        self.not_after = NOW + 600

    async def open(self, route_id, epoch):
        self.opens.append((route_id, epoch))
        if self.failure is not None:
            raise self.failure
        self.generation += 1
        return Opened(route_id, self.generation, self.not_after, self.transit, bytes([self.generation]) * node_grant.SIZE)

    async def renew(self, route_id, generation, epoch):
        self.renewals.append((route_id, generation, epoch))
        if self.renew_failure is not None:
            raise self.renew_failure
        return Opened(route_id, generation, self.not_after + 600, None, b'R' * node_grant.SIZE)


def binding(route_id=9, *, candidates=(), transit=None, name='gw-line', limit=None, line=LINE_WIRE, **flags):
    return Binding(route_id, name, descriptor(line, BANK_WIRE, transit), tuple(candidates), rtt_limit_ms=limit,
                   **flags)


class OwnerCase(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.monotonic = 1000.0
        self.wall = NOW
        patcher = mock.patch.object(relay, 'monotonic', lambda: self.monotonic)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.logged = []
        patcher = mock.patch.object(node_owner, 'log', lambda event, **fields: self.logged.append((event, fields)))
        patcher.start()
        self.addCleanup(patcher.stop)
        self.relay = Relay()
        self.links = Links()
        self.client = self.links.client = Client()
        self.owner = node_owner.OwnerEnd(GATEWAY, 7, self.relay, self.links, wall=lambda: self.wall)
        self.line = self.register_line()

    def register_line(self, connection='line-1'):
        line = relay.Session(connection, 'gen-line', LINE_WIRE, wire.MODULE, 'gw', 1, 'tcp', b'', Writer())
        self.relay.sessions[(wire.MODULE, LINE_WIRE)] = line
        return line

    def events(self, name):
        return [fields for event, fields in self.logged if event == name]

    def records(self, kind=None):
        """The leg records queued so far: (kind, route, generation, fields)."""
        return [(item[1], item[3], item[4], item[6]) for item in self.owner.records.pending
                if kind is None or item[1] == kind]

    def closes(self):
        return [(route, generation, fields['by'], fields['reason'], fields['bank_lost'])
                for _, route, generation, fields in self.records('closed')]

    async def opened(self, item=None, *, delivery=DeliveryMode.REPORTED):
        """Open a leg for `item` and accept it as the card device end does."""
        item = item or binding()
        self.owner.follow_bindings([item])
        await self.owner.pass_bindings()
        (peer, envelope), = self.links.take(Type.OPEN)
        card, replies = RouteTable(8).accept(envelope, delivery)
        self.owner.receive(peer, replies[-1])
        return self.owner.owned[item.route_id], card

    async def settle(self):
        for _ in range(5):
            await asyncio.sleep(0)


class BindingTests(OwnerCase):
    def test_bindings_follow_the_authority(self):
        first = binding(9)
        self.owner.follow_bindings([first, binding(10, name='gw-line'), binding(11, name='other', line=402)])
        self.assertEqual(sorted(self.owner.attempts), [9, 11])
        self.assertEqual(self.events('binding_conflict'), [{'binding': 'gw-line', 'route': 10}])
        self.assertTrue(self.owner.holds(self.line))
        attempt = self.owner.attempts[9]
        # Another transit node is a new generation's choice, not a new binding.
        moved = replace(first, candidates=(TRANSIT, OTHER), descriptor=replace(first.descriptor, transit_node=OTHER))
        self.owner.follow_bindings([replace(first, candidates=(TRANSIT, OTHER)), binding(11, name='other', line=402)])
        self.owner.follow_bindings([moved, binding(11, name='other', line=402)])
        self.assertIsNot(self.owner.attempts[9], attempt)
        attempt = self.owner.attempts[9]
        self.owner.follow_bindings([replace(moved, descriptor=replace(moved.descriptor, transit_node=TRANSIT)),
                                    binding(11, name='other', line=402)])
        self.assertIs(self.owner.attempts[9], attempt)
        for changed in (replace(moved, ghsfvt_long=True), replace(moved, require_bank_atr=True),
                        replace(moved, rtt_limit_ms=500), replace(moved, name='renamed'),
                        replace(moved, descriptor=replace(moved.descriptor, sim_wire_id=502))):
            self.owner.follow_bindings([moved])
            attempt = self.owner.attempts[9]
            self.owner.follow_bindings([changed])
            self.assertIsNot(self.owner.attempts.get(9), attempt, changed)
        self.owner.follow_bindings([])
        self.assertEqual(self.owner.attempts, {})
        self.assertFalse(self.owner.holds(self.line))
        self.assertIn({'binding': 'renamed', 'route': 9}, self.events('binding_released'))

    def test_the_client_checks_the_listed_bindings_and_grants(self):
        item = {'route_id': 9, 'name': 'gw-line', 'gateway_line': str(LINE), 'gateway_wire_id': LINE_WIRE,
                'sim_node': str(SIM), 'sim_source': str(SOURCE), 'sim_wire_id': BANK_WIRE, 'source_kind': 1,
                'transit_node': str(TRANSIT), 'transit_candidates': [str(OTHER), str(TRANSIT)],
                'ghsfvt_long': True, 'require_bank_atr': False, 'rtt_limit_ms': 400}
        listed = node_transit.listed_binding(item, GATEWAY)
        self.assertEqual(listed, Binding(9, 'gw-line', descriptor(LINE_WIRE, BANK_WIRE, TRANSIT), (OTHER, TRANSIT),
                                         True, False, 400))
        for key, value in (('transit_candidates', [str(OTHER)]), ('transit_candidates', [str(TRANSIT)] * 2),
                           ('transit_candidates', [str(TRANSIT), str(SIM)]),
                           ('transit_candidates', [str(TRANSIT)] + [str(UUID(int=50 + n)) for n in range(8)]),
                           ('transit_node', None), ('rtt_limit_ms', 0), ('rtt_limit_ms', 2001), ('route_id', 0),
                           ('ghsfvt_long', 1), ('name', 5), ('sim_node', str(GATEWAY)), ('sim_wire_id', -1)):
            with self.assertRaises(node_transit.Invalid, msg=(key, value)):
                node_transit.listed_binding({**item, key: value}, GATEWAY)
        direct = {**item, 'transit_node': None, 'transit_candidates': []}
        self.assertEqual(node_transit.listed_binding(direct, GATEWAY).candidates, ())
        with self.assertRaises(node_transit.Invalid):
            node_transit.listed_binding({**direct, 'transit_candidates': [str(TRANSIT)]}, GATEWAY)
        reply = {'route_id': 9, 'generation': 4, 'issued_at': NOW, 'not_after': NOW + 600, 'transit_node': None,
                 'grant': 'ab' * node_grant.SIZE}
        self.assertEqual(node_transit.granted(reply, 9, 4), Opened(9, 4, NOW + 600, None, b'\xab' * node_grant.SIZE))
        for changed, generation in (({'route_id': 8}, None), ({'generation': 0}, None), ({'generation': 5}, 4),
                                    ({'grant': 'ab'}, None), ({'grant': 'zz'}, None)):
            with self.assertRaises(node_transit.Invalid):
                node_transit.granted({**reply, **changed}, 9, generation)


class OpenTests(OwnerCase):
    async def test_an_open_goes_to_the_sim_node_with_the_authoritys_generation_and_grant(self):
        self.owner.follow_bindings([binding()])
        await self.owner.pass_bindings()
        (peer, envelope), = self.links.take()
        self.assertEqual((peer, envelope.type, envelope.route_id, envelope.generation, envelope.epoch),
                         (SIM, Type.OPEN, 9, 1, 7))
        self.assertEqual(read_open(envelope), (descriptor(LINE_WIRE, BANK_WIRE), bytes([1]) * node_grant.SIZE))
        self.assertEqual(self.client.opens, [(9, 7)])
        self.assertEqual(self.events('route_opened'), [{'binding': 'gw-line', 'route': 9, 'generation': 1,
                                                        'transit': '-'}])
        self.assertEqual(self.owner.attempts[9].lease, (1, NOW + 300))
        # The line is taken until the leg ends, also while the OPEN waits for its answer.
        for _ in range(3):
            self.monotonic += 3
            await self.owner.pass_bindings()
        self.assertEqual(self.links.take(), [])
        self.assertEqual(len(self.client.opens), 1)

    async def test_an_open_through_a_transit_node_goes_to_the_one_its_grant_names(self):
        self.client.transit = OTHER
        self.owner.follow_bindings([binding(candidates=(TRANSIT, OTHER), transit=TRANSIT)])
        await self.owner.pass_bindings()
        (peer, envelope), = self.links.take()
        self.assertEqual(peer, OTHER)
        self.assertEqual(read_open(envelope)[0].transit_node, OTHER)
        self.assertEqual(self.events('route_opened')[0]['transit'], OTHER)

    async def test_a_transit_node_that_is_no_candidate_is_refused(self):
        for candidates, transit in (((TRANSIT,), OTHER), ((TRANSIT,), None), ((), TRANSIT)):
            with self.subTest(candidates=candidates, transit=transit):
                self.client.transit = transit
                self.owner.attempts.clear()
                self.owner.follow_bindings([binding(candidates=candidates, transit=candidates[0] if candidates else None)])
                await self.owner.pass_bindings()
                self.assertEqual(self.links.take(), [])
                self.assertEqual(self.events('route_open_refused')[-1]['error'], 'invalid reply: transit_node')
                self.assertTrue(self.owner.attempts[9].pending)

    async def test_no_open_without_a_channel_or_a_free_line(self):
        self.owner.follow_bindings([binding()])
        self.links.connected_nodes = {OTHER}
        await self.owner.pass_bindings()
        del self.relay.sessions[(wire.MODULE, LINE_WIRE)]
        self.links.connected_nodes = {SIM}
        await self.owner.pass_bindings()
        self.line = self.register_line()
        self.line.writer.closing = True
        await self.owner.pass_bindings()
        self.line = self.register_line()
        self.relay.routes[self.line.connection_id] = object()
        await self.owner.pass_bindings()
        self.assertEqual((self.client.opens, self.links.take()), ([], []))
        self.assertEqual(self.events('route_refused'), [])
        del self.relay.routes[self.line.connection_id]
        await self.owner.pass_bindings()
        self.assertEqual(len(self.links.take(Type.OPEN)), 1)

    async def test_path_admission_refuses_a_slow_channel_and_a_recently_degraded_path(self):
        self.owner.follow_bindings([binding(candidates=(TRANSIT, OTHER), transit=TRANSIT, limit=500)])
        self.client.transit = TRANSIT
        self.links.rtts = {TRANSIT: 0.5, OTHER: 0.6}
        await self.owner.pass_bindings()
        await self.owner.pass_bindings()
        self.assertEqual(self.events('route_refused'), [{'binding': 'gw-line', 'route': 9, 'reason': 'channel_rtt'}])
        # An unmeasured or faster channel to one candidate is enough.
        self.links.rtts = {TRANSIT: 0.5}
        await self.owner.pass_bindings()
        self.assertEqual(self.events('route_admitted'), [{'binding': 'gw-line', 'route': 9}])
        self.assertEqual(len(self.links.take(Type.OPEN)), 1)
        self.owner.owned.clear()
        self.owner.held[9] = self.monotonic + 10
        self.owner.attempts[9].pending, self.owner.attempts[9].next = False, 0
        await self.owner.pass_bindings()
        self.assertEqual(self.events('route_refused')[-1]['reason'], 'degraded')
        self.assertEqual(self.links.take(), [])
        self.monotonic += 10
        await self.owner.pass_bindings()
        self.assertEqual(self.events('route_admitted')[-1], {'binding': 'gw-line', 'route': 9})
        self.assertEqual(len(self.links.take(Type.OPEN)), 1)

    async def test_an_open_that_brings_no_leg_backs_off(self):
        self.owner.follow_bindings([binding()])
        self.client.failure = Unreachable('down')
        delays = []
        for _ in range(8):
            await self.owner.pass_bindings()
            await self.owner.pass_bindings()
            attempt = self.owner.attempts[9]
            delays.append(attempt.delay)
            self.monotonic = attempt.next - 0.01
            await self.owner.pass_bindings()
            self.monotonic = attempt.next
        self.assertEqual(len(self.client.opens), 8)
        self.assertEqual(delays, [2.0, 4.0, 8.0, 16.0, 32.0, 60.0, 60.0, 60.0])
        self.assertEqual(self.events('route_open_refused')[0]['error'].args, ('down',))
        # A leg that came up resets the delay.
        self.client.failure = None
        leg, card = await self.opened()
        self.assertIsNotNone(leg.route)
        await self.owner.pass_bindings()
        self.assertEqual(self.owner.attempts[9].delay, 1.0)

    async def test_an_open_without_an_answer_is_given_up(self):
        self.owner.follow_bindings([binding()])
        await self.owner.pass_bindings()
        self.links.take()
        self.monotonic += node_owner.OPEN_ANSWER_SECONDS - 0.1
        self.owner.probe()
        self.assertIn(9, self.owner.owned)
        self.monotonic += 0.1
        self.owner.probe()
        (peer, envelope), = self.links.take()
        self.assertEqual((envelope.type, read_reason(envelope)[0]), (Type.CLOSE, CloseReason.NORMAL))
        self.assertEqual(self.owner.owned, {})
        self.assertEqual(self.events('leg_unanswered'), [{'route': 9, 'generation': 1}])

    async def test_a_refused_open_frees_the_line(self):
        self.owner.follow_bindings([binding()])
        await self.owner.pass_bindings()
        (peer, envelope), = self.links.take()
        self.owner.receive(SIM, RouteTable(8).refusal(envelope, ErrorCode.UNKNOWN_ROUTE))
        self.assertEqual(self.owner.owned, {})
        self.assertEqual(self.relay.routes, {})
        self.assertEqual(self.links.take(), [])
        # From another node, nothing happens.
        await self.owner.pass_bindings()
        self.monotonic = self.owner.attempts[9].next
        await self.owner.pass_bindings()
        (peer, envelope), = self.links.take()
        self.owner.receive(OTHER, RouteTable(8).refusal(envelope, ErrorCode.UNKNOWN_ROUTE))
        self.assertIn(9, self.owner.owned)

    async def test_open_ack_makes_the_leg_the_bank_side_of_the_lines_route(self):
        leg, card = await self.opened(binding(ghsfvt_long=True, require_bank_atr=True))
        route = self.relay.routes[self.line.connection_id]
        self.assertIs(self.relay.routes[leg.session.connection_id], route)
        self.assertEqual((route.line, route.bank, route.remote), (self.line, leg.session, leg))
        self.assertEqual((route.binding_id, route.generation, route.ghsfvt_long, route.require_bank_atr),
                         ('gw-line', 1, True, True))
        self.assertEqual(route.authorized_until, self.monotonic + relay.ROUTE_AUTHORIZATION_SECONDS)
        self.assertTrue(leg.session.bank_reset_dispatched)
        self.assertEqual(leg.session.mode, relay.PEER_MODE)
        self.assertIs(self.relay.physical_route(self.line), route)
        self.assertTrue(self.relay.current(leg.session))
        self.assertTrue(self.owner.live(9))
        # Frames to the bank side cross as FRAME, readdressed by the relay, counted in inner bytes.
        raw = line_frame(50).relay(BANK_WIRE)
        self.assertTrue(route.bank.send(raw))
        (peer, envelope), = self.links.take()
        self.assertEqual((peer, envelope.type, envelope.payload), (SIM, Type.FRAME, raw))
        self.assertEqual(route.bank.bytes_written, len(raw))
        self.assertFalse(route.bank.tcp_acknowledged(len(raw)))
        card.receive(envelope)
        self.owner.receive(SIM, card.delivered(len(raw)))
        self.assertTrue(route.bank.tcp_acknowledged(len(raw)))

    async def test_open_ack_after_the_line_left_closes_the_leg(self):
        self.owner.follow_bindings([binding()])
        await self.owner.pass_bindings()
        (peer, envelope), = self.links.take()
        card, replies = RouteTable(8).accept(envelope, DeliveryMode.REPORTED)
        self.register_line('line-2')
        self.owner.receive(SIM, replies[-1])
        (peer, envelope), = self.links.take()
        self.assertEqual((envelope.type, read_reason(envelope)[0]), (Type.CLOSE, CloseReason.NORMAL))
        self.assertEqual((self.owner.owned, self.relay.routes), ({}, {}))


class LegTests(OwnerCase):
    async def test_bank_frames_reach_the_relay_in_order_and_reports_check_the_route_again(self):
        leg, card = await self.opened()
        route = leg.route
        for envelope in card.send(bank_frame(10).encode(), bank_frame(76, b'250990123456789', 2).encode(),
                                  bank_frame(1, sequence=3).encode()):
            self.owner.receive(SIM, envelope)
        self.assertLess(route.authorized_until, 0)
        await self.settle()
        self.assertEqual([item[:2] for item in self.relay.handled],
                         [(leg.session.connection_id, 10), (leg.session.connection_id, 76),
                          (leg.session.connection_id, 1)])
        # A10 went to the line; the keepalive only showed the bank alive.
        self.assertEqual(bytes(self.line.writer.data), bank_frame(10).relay(LINE_WIRE))
        self.assertEqual(leg.session.last_received_at, self.monotonic)

    async def test_a_normal_close_ends_the_route_and_any_other_ends_it_as_a_lost_bank(self):
        for reason, notified in ((CloseReason.NORMAL, False), (CloseReason.CARD_LOST, True),
                                 (CloseReason.GRANT_EXPIRED, True), (ErrorCode.UNKNOWN_ROUTE, True)):
            with self.subTest(reason=reason):
                self.line.writer.data.clear()
                self.owner.attempts.clear()
                self.owner.table = RouteTable(7)
                leg, card = await self.opened()
                self.links.take()
                envelope = card.close(reason) if isinstance(reason, CloseReason) else card.reject(reason).reply
                card.closed = None
                self.owner.receive(SIM, envelope if isinstance(reason, CloseReason) else replace(
                    envelope, direction=Direction.LINE))
                await self.settle()
                self.assertEqual((self.owner.owned, self.relay.routes), ({}, {}))
                self.assertEqual(self.links.take(), [])
                self.assertEqual(self.events('route_closed')[-1]['bank_lost'], notified)
                expected = wire.ControlFrame(LINE_WIRE, 91, 0).encode() if notified else b''
                self.assertEqual(bytes(self.line.writer.data), expected)
                self.line.notify_unbound = False

    async def test_a_lost_bank_records_what_it_had_acknowledged(self):
        leg, card = await self.opened()
        route = leg.route
        reset = line_frame(50).relay(BANK_WIRE)
        route.bank_reset_end = len(reset)
        route.bank.send(reset)
        self.owner.receive(SIM, card.close(CloseReason.CARD_LOST))
        await self.settle()
        self.assertEqual(self.events('leg_closed'), [{'route': 9, 'generation': 1, 'reason': '-',
                                                      'observed': 'bank_reset_tcp_unacked'}])

    async def test_the_route_closing_ends_the_leg_normally(self):
        leg, card = await self.opened()
        self.links.take()
        await self.relay.close_route(self.line)
        (peer, envelope), = self.links.take()
        self.assertEqual((peer, envelope.type, read_reason(envelope)[0]), (SIM, Type.CLOSE, CloseReason.NORMAL))
        self.assertEqual(self.owner.owned, {})
        self.assertEqual(self.events('route_closed'), [{'binding': 'gw-line', 'route': 9, 'generation': 1,
                                                        'bank_lost': False, 'idle': False}])
        await self.settle()
        self.assertTrue(leg.task.done())

    async def test_a_silent_bank_ends_the_leg_with_card_lost(self):
        leg, card = await self.opened()
        self.links.take()
        route = leg.route
        card_command = line_frame(0, b'\xa0\xa4\x00\x00\x02').relay(BANK_WIRE)
        route.bank.send(card_command)
        route.bank_card_end = len(card_command)
        route.bank_wait_since = self.monotonic
        self.monotonic += relay.BANK_RESPONSE_SILENCE_SECONDS - 0.01
        await self.relay.expire_routes([])
        self.assertEqual(self.links.take(Type.CLOSE), [])
        self.monotonic += 0.01
        await self.relay.expire_routes([])
        (peer, envelope), = self.links.take(Type.CLOSE)
        self.assertEqual(read_reason(envelope)[0], CloseReason.CARD_LOST)
        self.assertEqual(self.events('leg_closed'), [{'route': 9, 'generation': 1,
                                                      'reason': 'bank_slot_response_timeout',
                                                      'observed': 'bank_card_tcp_unacked'}])
        await self.relay.expire_routes([])
        await self.settle()
        self.assertEqual(self.links.take(Type.CLOSE), [])
        self.assertEqual(self.relay.routes, {})
        self.assertEqual(bytes(self.line.writer.data), wire.ControlFrame(LINE_WIRE, 91, 0).encode())

    async def test_a_lost_channel_ends_its_legs_as_lost_banks(self):
        leg, card = await self.opened()
        self.owner.follow_bindings([binding(), binding(10, name='second', line=402)])
        second = relay.Session('line-2', 'gen-line-2', 402, wire.MODULE, 'gw', 2, 'tcp', b'', Writer())
        self.relay.sessions[(wire.MODULE, 402)] = second
        await self.owner.pass_bindings()
        self.links.take()
        self.assertIsNone(self.owner.owned[10].route)
        self.links.connected_nodes.discard(SIM)
        self.owner.channel_lost(SIM)
        self.assertEqual(self.owner.owned.keys(), {9})
        await self.settle()
        self.assertEqual((self.owner.owned, self.relay.routes), ({}, {}))
        self.assertEqual(self.events('route_closed')[0]['bank_lost'], True)
        self.assertEqual(bytes(self.line.writer.data), wire.ControlFrame(LINE_WIRE, 91, 0).encode())

    async def test_a_stop_waits_for_the_routes_of_the_lost_legs_to_close(self):
        leg, card = await self.opened()
        self.owner.channel_lost(SIM)
        # The relay closes the route in the leg's task; its record comes at the end of it.
        self.assertEqual(self.closes(), [])
        await self.owner.settle()
        self.assertEqual(self.closes(), [(9, 1, 'channel', 'channel_lost', True)])
        self.assertEqual((self.owner.carriers, self.relay.routes), (set(), {}))
        self.assertEqual(self.events('legs_unsettled'), [])

    async def test_a_stop_gives_up_on_a_route_that_does_not_close(self):
        leg, card = await self.opened()
        stuck = asyncio.Event()

        async def close_route(session, notify_bank_loss):
            await stuck.wait()

        self.relay.close_route = close_route
        self.owner.channel_lost(SIM)
        await self.owner.settle(0.05)
        self.assertEqual(self.events('legs_unsettled'), [{'count': 1, 'seconds': 0.05}])
        self.assertEqual(self.closes(), [])
        stuck.set()
        await self.settle()

    async def test_a_released_binding_closes_its_route(self):
        leg, card = await self.opened()
        self.links.take()
        self.assertEqual(self.relay.check_physical_routes([leg.route]), ['ready'])
        self.assertEqual(self.relay.validate(leg.route), 'ready')
        self.owner.follow_bindings([])
        self.assertEqual(self.relay.check_physical_routes([leg.route]), [None])
        await self.relay.refresh_route_authorizations()
        self.assertTrue(leg.route.revoked)
        await self.relay.expire_routes([])
        (peer, envelope), = self.links.take()
        self.assertEqual(read_reason(envelope)[0], CloseReason.NORMAL)
        self.assertEqual(self.relay.routes, {})

    async def test_the_leg_writes_no_route_row_and_its_events_name_the_channel_peer(self):
        leg, card = await self.opened()
        # No route row, card diagnostics, reset or card start: the bank has no device here.
        self.assertTrue(self.relay.mark_card_started(leg.route))
        self.assertTrue(self.relay.try_save_reset(leg.route, None))
        leg.route.trace.dirty = True
        self.relay.connect = mock.Mock(side_effect=AssertionError)
        await self.relay.flush_card_diagnostics([leg.route])
        # The peer session's relay events: transport node_link, no device, the peer's tunnel address.
        self.assertEqual(leg.session.writer.get_extra_info('peername'), ('10.77.0.9', 7400))
        self.relay.connect = mock.MagicMock()
        with mock.patch.object(relay.device_connections, 'write') as write:
            relay.NativeRelay.write_relay_event(None, leg.session, ('10.77.0.9', 7400), 0, 3, 'x', None, 'observed')
            relay.NativeRelay.event(self.relay, leg.session, ('10.77.0.9', 7400), bank_frame(1), 'observed', 'y')
            relay.NativeRelay.control_event(self.relay, leg.session, 90, 'z')
        for call, (command, size, reason) in zip(write.call_args_list, ((0, 3, 'x'), (1, 0, 'y'), (90, None, 'z'))):
            self.assertEqual(call.args[1:7], ('sim', 'node_link', 'observed', ('10.77.0.9', 7400), None, 0))
            self.assertEqual((call.kwargs['reason'], call.kwargs['wire_id'], call.kwargs['role'],
                              call.kwargs['command'], call.kwargs.get('payload_bytes')),
                             (reason, BANK_WIRE, wire.BANK, command, size))
        self.assertEqual(write.call_count, 3)

    async def test_local_planning_leaves_a_line_with_a_binding_alone(self):
        self.owner.follow_bindings([binding()])
        bank = relay.Session('bank-1', 'gen-bank', BANK_WIRE, wire.BANK, 'bank', 1, 'tcp', b'', Writer())
        self.relay.sessions[(wire.BANK, BANK_WIRE)] = bank
        pair = {'id': 'b', 'generation': 1, 'line_wire': LINE_WIRE, 'bank_wire': BANK_WIRE}
        with mock.patch.object(self.relay, 'candidates', return_value=[pair]), \
                mock.patch.object(self.relay, 'valid_pair', side_effect=AssertionError):
            self.assertFalse(await self.relay.attach(self.line, 1))


class LegRecordTests(OwnerCase):
    async def test_a_leg_is_recorded_from_its_open_to_its_end(self):
        self.client.transit = TRANSIT
        leg, card = await self.opened(binding(candidates=(TRANSIT,)))
        (kind, route, generation, opened), (live, *_, fields) = self.records()
        self.assertEqual((kind, route, generation, live), ('opened', 9, 1, 'live'))
        self.assertEqual({name: opened[name] for name in ('binding', 'peer', 'device_id', 'endpoint', 'delivery')},
                         {'binding': 'gw-line', 'peer': TRANSIT, 'device_id': 'gw', 'endpoint': 1, 'delivery': None})
        self.assertEqual(opened['descriptor'], descriptor(LINE_WIRE, BANK_WIRE, TRANSIT))
        self.assertEqual(fields, {'delivery': 'reported'})
        self.assertEqual(self.owner.records.pending[0][2], 'owner')
        await self.relay.close_route(self.line)
        await self.settle()
        (_, route, generation, closed), = self.records('closed')
        self.assertEqual(closed, {'by': 'local', 'reason': 'normal', 'bank_lost': False, 'exchange_open': False,
                                  'observed': '', 'path': None})

    async def test_each_close_of_a_live_leg_is_recorded_once_with_its_cause(self):
        cases = ((CloseReason.NORMAL, 'remote', 'normal', False), (CloseReason.CARD_LOST, 'remote', 'card_lost', True),
                 (ErrorCode.UNKNOWN_ROUTE, 'remote', 'error_unknown_route', True))
        for reason, by, name, lost in cases:
            with self.subTest(reason=reason):
                self.owner.attempts.clear()
                self.owner.table = RouteTable(7)
                self.owner.records.pending.clear()
                leg, card = await self.opened()
                envelope = card.close(reason) if isinstance(reason, CloseReason) else replace(
                    card.reject(reason).reply, direction=Direction.LINE)
                card.closed = None
                self.owner.receive(SIM, envelope)
                await self.settle()
                self.assertEqual(self.closes(), [(9, leg.generation, by, name, lost)])
                self.line.notify_unbound = False

    async def test_a_broken_rule_of_the_card_device_end_is_closed_here(self):
        leg, card = await self.opened()
        frame = card.send(bank_frame(10).encode())[0]
        self.owner.receive(SIM, replace(frame, seq=frame.seq + 1))
        await self.settle()
        self.assertEqual(self.closes(), [(9, 1, 'local', 'error_sequence_gap', True)])

    async def test_a_leg_that_never_carried_frames_is_recorded_with_why(self):
        # Refused by the card device end.
        self.owner.follow_bindings([binding()])
        await self.owner.pass_bindings()
        (peer, envelope), = self.links.take(Type.OPEN)
        refusal = RouteTable(8).refusal(envelope, ErrorCode.GRANT_INVALID)
        self.owner.receive(SIM, refusal)
        # Not answered in time.
        self.owner.attempts[9].pending, self.owner.attempts[9].next = False, 0
        await self.owner.pass_bindings()
        self.links.take()
        self.monotonic += node_owner.OPEN_ANSWER_SECONDS
        self.owner.probe()
        # Not sent: the channel took no envelope.
        self.owner.attempts[9].pending, self.owner.attempts[9].next = False, 0
        with mock.patch.object(self.links, 'submit', return_value=False):
            await self.owner.pass_bindings()
        # Lost with its channel before an answer.
        self.owner.attempts[9].pending, self.owner.attempts[9].next = False, 0
        await self.owner.pass_bindings()
        self.owner.channel_lost(SIM)
        self.assertEqual(self.closes(), [(9, 1, 'remote', 'error_grant_invalid', None),
                                         (9, 2, 'local', 'unanswered', None), (9, 3, 'local', 'unsent', None),
                                         (9, 4, 'channel', 'channel_lost', None)])
        self.assertEqual([item[2] for item in self.records('opened')], [1, 2, 3, 4])
        self.assertEqual(self.records('live'), [])

    async def test_an_open_ack_that_finds_no_line_or_breaks_the_rules_is_recorded(self):
        self.owner.follow_bindings([binding()])
        await self.owner.pass_bindings()
        (peer, envelope), = self.links.take(Type.OPEN)
        card, replies = RouteTable(8).accept(envelope, DeliveryMode.REPORTED)
        self.line.writer.closing = True
        self.owner.receive(SIM, replies[-1])
        self.line = self.register_line('line-2')
        self.owner.attempts[9].pending, self.owner.attempts[9].next = False, 0
        await self.owner.pass_bindings()
        (peer, envelope), = self.links.take(Type.OPEN)
        card, replies = RouteTable(8).accept(envelope, DeliveryMode.REPORTED)
        self.owner.receive(SIM, replace(replies[-1], payload=bytes([9])))
        self.assertEqual(self.closes(), [(9, 1, 'local', 'line_left', None), (9, 2, 'local', 'open_ack_invalid', None)])

    async def test_a_lost_channel_and_a_silent_bank_end_live_legs_as_lost_banks(self):
        leg, card = await self.opened()
        # A reset waits for its ATR: the outcome of the exchange is unknown.
        leg.route.bank_reset_since = self.monotonic
        self.owner.channel_lost(SIM)
        await self.settle()
        self.owner.attempts.clear()
        self.owner.table = RouteTable(7)
        leg, card = await self.opened()
        route = leg.route
        command = line_frame(0, b'\xa0\xa4\x00\x00\x02').relay(BANK_WIRE)
        route.bank.send(command)
        route.bank_card_end = len(command)
        route.bank_wait_since = self.monotonic
        self.monotonic += relay.BANK_RESPONSE_SILENCE_SECONDS
        await self.relay.expire_routes([])
        await self.settle()
        closes = self.records('closed')
        self.assertEqual(self.closes(), [(9, 1, 'channel', 'channel_lost', True),
                                         (9, 2, 'local', 'bank_slot_response_timeout', True)])
        self.assertEqual([(fields['exchange_open'], fields['observed']) for *_, fields in closes],
                         [(True, ''), (True, 'bank_card_tcp_unacked')])

    async def test_a_degraded_path_is_recorded_with_its_estimate(self):
        leg, card = await self.opened(binding(limit=300))
        self.links.take()
        for _ in range(3):
            self.owner.probe()
            (peer, ping), = self.links.take()
            self.monotonic += 0.2
            self.owner.receive(SIM, card.receive(ping).reply)
            self.monotonic += 0.8
        await self.settle()
        (*_, fields), = self.records('closed')
        self.assertEqual((fields['by'], fields['reason'], fields['bank_lost']), ('local', 'path_degraded', True))
        self.assertEqual(fields['path'], {'rtt_us': 200000, 'rttvar_us': 56250, 'samples': 3, 'lost': 0,
                                          'limit_us': 300000})


class GrantTests(OwnerCase):
    async def test_a_live_legs_grant_is_renewed_when_half_its_life_passed(self):
        leg, card = await self.opened()
        self.links.take()
        self.wall = NOW + 299
        await self.owner.pass_bindings()
        self.assertEqual(self.client.renewals, [])
        self.wall = NOW + 300
        await self.owner.pass_bindings()
        self.assertEqual(self.client.renewals, [(9, 1, 7)])
        (peer, envelope), = self.links.take()
        self.assertEqual((peer, envelope.type, envelope.payload), (SIM, Type.GRANT, b'R' * node_grant.SIZE))
        self.assertEqual(self.owner.attempts[9].lease, (1, NOW + 300 + (NOW + 1200 - NOW - 300) // 2))
        self.assertEqual(self.events('grant_renewal'), [{'route': 9, 'generation': 1, 'not_after': NOW + 1200}])

    async def test_a_refused_renewal_stops_and_a_failed_one_is_tried_again(self):
        leg, card = await self.opened()
        self.links.take()
        self.wall = NOW + 300
        self.client.renew_failure = Unreachable('down')
        await self.owner.pass_bindings()
        self.assertEqual(self.owner.attempts[9].lease, (1, NOW + 305))
        self.assertEqual(self.events('grant_renewal_failed')[0]['generation'], 1)
        self.wall = NOW + 305
        self.client.renew_failure = Refused(409, 'not current')
        await self.owner.pass_bindings()
        self.assertEqual(self.owner.attempts[9].lease, (1, 2 ** 63))
        self.assertEqual(len(self.events('grant_renewal_refused')), 1)
        self.client.renew_failure = Refused(500, 'broken')
        self.owner.attempts[9].lease = (1, NOW)
        await self.owner.pass_bindings()
        self.assertEqual(self.owner.attempts[9].lease, (1, NOW + 310))
        self.assertEqual(self.links.take(), [])


class PathTests(OwnerCase):
    def pong(self, card, envelope):
        return card.receive(envelope).reply

    async def test_route_pings_measure_the_path_once_a_second(self):
        leg, card = await self.opened(binding(limit=1000))
        self.links.take()
        for step in range(3):
            self.owner.probe()
            (peer, ping), = self.links.take()
            self.assertEqual(ping.type, Type.PING)
            self.monotonic += 0.1
            self.owner.probe()
            self.assertEqual(self.links.take(), [])
            self.owner.receive(SIM, self.pong(card, ping))
            self.monotonic += 0.9
        self.assertEqual(self.events('path_measured'), [{'route': 9, 'generation': 1, 'rtt_us': 100000,
                                                         'rttvar_us': 28125, 'samples': 3, 'lost': 0,
                                                         'limit_us': 1000000}])
        self.assertEqual(self.events('path_degraded'), [])

    async def test_a_slow_path_closes_the_leg_and_holds_the_next_open(self):
        leg, card = await self.opened(binding(limit=300))
        self.links.take()
        for _ in range(3):
            self.owner.probe()
            (peer, ping), = self.links.take()
            self.monotonic += 0.2
            self.owner.receive(SIM, self.pong(card, ping))
            self.monotonic += 0.8
        (peer, close), = self.links.take()
        self.assertEqual(read_reason(close)[0], CloseReason.PATH_DEGRADED)
        self.assertEqual(self.events('path_degraded')[0]['cause'], 'rtt')
        await self.settle()
        self.assertEqual(self.relay.routes, {})
        self.assertEqual(bytes(self.line.writer.data), wire.ControlFrame(LINE_WIRE, 91, 0).encode())
        self.assertEqual(self.owner.held, {9: self.monotonic - 0.8 + node_owner.PATH_HOLD_SECONDS})
        self.owner.attempts[9].pending, self.owner.attempts[9].next = False, 0
        await self.owner.pass_bindings()
        self.assertEqual(self.events('route_refused')[-1]['reason'], 'degraded')

    async def test_unanswered_pings_count_as_lost_samples(self):
        leg, card = await self.opened(binding(limit=500))
        self.links.take()
        pings = []
        # Each PING is lost at its limit, half a second later, before the next one goes.
        for _ in range(5):
            self.owner.probe()
            pings += self.links.take(Type.PING)
            self.monotonic += 0.5
        self.assertEqual((len(pings), leg.path.lost, leg.path.samples), (3, 2, 2))
        self.assertEqual(self.links.take(), [])
        self.owner.probe()
        self.assertEqual(leg.path.lost, 3)
        (peer, close), = self.links.take(Type.CLOSE)
        self.assertEqual(read_reason(close)[0], CloseReason.PATH_DEGRADED)
        self.assertEqual(self.events('path_degraded')[0]['cause'], 'unanswered')
        # A late PONG of a PING counted as lost gives no sample.
        path = node_owner.Path(0.5)
        path.ping_sent(1_000_000_000)
        path.overdue(1.5)
        self.assertFalse(path.answered(1_000_000_000, 1.6))
        self.assertEqual((path.samples, path.lost), (1, 1))

    def test_a_pong_skips_earlier_pings_as_lost(self):
        path = node_owner.Path(2.0)
        for stamp in (1_000_000_000, 2_000_000_000, 3_000_000_000):
            path.ping_sent(stamp)
        self.assertTrue(path.answered(3_000_000_000, 3.5))
        self.assertEqual((path.lost, path.samples, path.srtt), (2, 1, 0.5))
        self.assertFalse(path.answered(1_000_000_000, 4.0))
        for stamp in range(20):
            path.ping_sent(stamp)
        self.assertEqual(len(path.sent), node_owner.PATH_OUTSTANDING_LIMIT)


class NodeRoutesTests(unittest.TestCase):
    def test_a_stopping_node_settles_its_owned_legs_before_the_last_report(self):
        routes = node_card.NodeRoutes(GATEWAY, 7, Relay())
        steps = []

        async def settle():
            steps.append('settled')

        async def finish():
            steps.append('reported')

        with mock.patch.object(routes.owner, 'settle', settle), mock.patch.object(routes.records, 'finish', finish):
            asyncio.run(routes.finish())
        self.assertEqual(steps, ['settled', 'reported'])

    def test_the_node_gives_its_owned_legs_envelopes_and_lost_channels_to_the_owner_end(self):
        routes = node_card.NodeRoutes(GATEWAY, 7, Relay())
        routes.service = Links()
        with mock.patch.object(routes.owner, 'receive') as receive, \
                mock.patch.object(routes.owner, 'channel_lost') as lost:
            routes.owner.owned[9] = object()
            envelope = Envelope(Type.FRAME, 9, 1, 8, 1, Direction.LINE, 0, bank_frame(1).encode())
            routes.receive(SIM, envelope)
            routes.channel_lost(SIM)
        receive.assert_called_once_with(SIM, envelope)
        lost.assert_called_once_with(SIM)
        self.assertIs(routes.owner.relay.owner, routes.owner)


if __name__ == '__main__':
    unittest.main()
