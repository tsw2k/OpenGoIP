"""Node Link conformance vectors from the reference ``goipcore.node_link`` (NODE-29, NL-33).

Imported by ``tools/agent_vectors.py``, which writes ``agent/vectors/node_link.json``.
Route scenarios run operations on the route tables of two nodes: ``a`` opens routes
(the owner end) and ``b`` accepts them (the device end): card legs, and line legs whose
``OPEN`` goes toward the line (``toward``/``side`` ``line``, placement (b) of NL-31). After every step the vector
holds the operation's result and the full state of every endpoint and table, so another
implementation must match the reference both in what it sends and in what it keeps.
"""

import random
from uuid import UUID

from goipcore import node_link as nl
from goipcore import sim_transport as wire


KEY = b'node-link-fixture-key'
EPOCHS = {'a': 7, 'b': 9}
GATEWAY_WIRE = 101
SIM_WIRE = 202
GATEWAY = UUID(int=0x1111)
LINE = UUID(int=0x2222)
SIM = UUID(int=0x3333)
SOURCE = UUID(int=0x4444)
TRANSIT = UUID(int=0x5555)
SEED = 20261207
FUZZ_COUNT = 120
LINE_FUZZ_COUNT = 60


def error(exc):
    return {'error': [int(exc.code), exc.route]}


def reason(value):
    if value is None:
        return None
    return ['close' if isinstance(value, nl.CloseReason) else 'error', int(value)]


def signed(role, command, sequence, payload=b''):
    wire_id = GATEWAY_WIRE if role == wire.MODULE else SIM_WIRE
    return wire.SignedFrame.build(wire_id, command, role, sequence, KEY, payload).encode()


def control(command, aux=0):
    return wire.ControlFrame(SIM_WIRE, command, aux).encode()


def descriptor(**changes):
    fields = dict(gateway_node=GATEWAY, gateway_line=LINE, gateway_wire_id=GATEWAY_WIRE, sim_node=SIM,
                  sim_source=SOURCE, sim_wire_id=SIM_WIRE, source_kind=nl.SourceKind.BANK, transit_node=None)
    fields.update(changes)
    return nl.RouteDescriptor(**fields).encode()


def envelope_fields(item):
    return {'type': int(item.type), 'route_id': item.route_id, 'generation': item.generation, 'epoch': item.epoch,
            'seq': item.seq, 'direction': int(item.direction), 'hops': item.hops, 'payload': item.payload.hex()}


def header(kind, route_id=0, generation=0, epoch=0, seq=0, flags=0, hops=0, payload=b'', *, magic=nl.NODE_LINK_MAGIC,
           version=nl.VERSION, length=None):
    return nl.HEADER.pack(magic, version, kind, flags, hops, route_id, generation, epoch, seq,
                          len(payload) if length is None else length) + payload


def decode_case(raw):
    try:
        item = nl.Envelope.decode(raw)
    except nl.NodeLinkError as exc:
        return {'hex': raw.hex(), **error(exc)}
    case = {'hex': raw.hex(), 'envelope': envelope_fields(item)}
    try:
        case['forwarded'] = item.forwarded().encode().hex()
    except nl.NodeLinkError as exc:
        case['forwarded'] = error(exc)
    return case


def envelope_cases(rng):
    route = dict(route_id=5, generation=3, epoch=7)
    reason_ok = nl.reason_payload(nl.CloseReason.NORMAL, 'done')
    payloads = {
        nl.Type.HELLO: [nl.hello(GATEWAY, 1, bytes(16)).payload, bytes(38)],
        nl.Type.HELLO_ACK: [nl.hello_ack(1, bytes(16)).payload, bytes(20)],
        nl.Type.OPEN: [descriptor() + b'g', descriptor(), descriptor() + bytes(1024), descriptor() + bytes(1025)],
        nl.Type.OPEN_ACK: [b'\x01', b'', b'\x01\x00'],
        nl.Type.FRAME: [signed(wire.MODULE, 50, GATEWAY_WIRE), bytes(31), bytes(4097)],
        nl.Type.CONTROL: [control(90), bytes(11)],
        nl.Type.DELIVERED: [nl.DELIVERED.pack(1, 64), bytes(8)],
        nl.Type.GRANT: [b'grant', b'', bytes(1025)],
        nl.Type.PING: [nl.TIMESTAMP.pack(5), bytes(7)],
        nl.Type.PONG: [nl.TIMESTAMP.pack(5)],
        nl.Type.CLOSE: [reason_ok, b'\x00\x00', b'\x0b\x00', b'\x01', b'\x01\x00' + b'x' * 257,
                        b'\x01\x00\xff', b'\x01\x00' + 'é'.encode()],
        nl.Type.ERROR: [nl.reason_payload(nl.ErrorCode.SEQUENCE_GAP), b'\x0b\x00', b'\x01\x00\xed\xa0\x80'],
    }
    raws = []
    for kind, bodies in payloads.items():
        sequenced = kind in nl.SEQUENCED_TYPES
        channel = kind in nl.CHANNEL_TYPES
        for body in bodies:
            for fields in ({} if channel else route, route if channel else {}):
                for seq in ((1, 0) if sequenced else (0, 1)):
                    raws.append(header(kind, seq=seq, payload=body, **fields))
            raws.append(header(kind, seq=1 if sequenced else 0, flags=1, hops=1, payload=body,
                               **({} if channel else route)))
    raws += [header(0), header(13), b'', header(nl.Type.PING, payload=bytes(8))[:31],
             header(nl.Type.PING, payload=bytes(8), magic=wire.DEVICE_MAGIC),
             header(nl.Type.PING, payload=bytes(8), version=2),
             header(nl.Type.PING, payload=bytes(8), length=9),
             header(nl.Type.GRANT, payload=b'x', length=nl.MAX_PAYLOAD + 1),
             header(nl.Type.PING, payload=bytes(8), flags=2),
             header(nl.Type.PING, payload=bytes(8), hops=2, **route),
             header(nl.Type.PING, payload=bytes(8), route_id=5, generation=0, epoch=7),
             header(nl.Type.PING, payload=bytes(8), route_id=5, generation=3, epoch=0),
             header(nl.Type.PING, payload=bytes(8), generation=3),
             header(nl.Type.PING, payload=bytes(8), hops=1),
             header(nl.Type.FRAME, route_id=2**64 - 1, generation=2**32 - 1, epoch=2**32 - 1, seq=2**32 - 1,
                    payload=signed(wire.BANK, 0, 9, b'\x3b\x00'))]
    for _ in range(300):
        base = bytearray(rng.choice(raws))
        if base and rng.random() < 0.8:
            for _ in range(rng.randint(1, 3)):
                position = rng.randrange(len(base))
                base[position] = rng.randrange(256)
        raws.append(bytes(base))
    return [decode_case(raw) for raw in raws]


def reader_cases(rng):
    stream = b''.join(item.encode() for item in (
        nl.hello(GATEWAY, 0, bytes(range(16))),
        nl.Envelope(nl.Type.FRAME, 5, 3, 7, 1, 1, 0, signed(wire.MODULE, 0, 77, b'\xa0\xa4\x00\x00\x02\x7f\x20')),
        nl.Envelope(nl.Type.CLOSE, 5, 3, 7, 0, 1, 0, nl.reason_payload(nl.CloseReason.LINE_LOST, 'gone')),
        nl.Envelope(nl.Type.PING, 5, 3, 7, 0, 0, 1, nl.TIMESTAMP.pack(123456789))))
    cases = []
    for size in (1, 7, 31, 32, 33, 64, len(stream)):
        cases.append([stream[at:at + size] for at in range(0, len(stream), size)])
    for _ in range(20):
        cuts = sorted(rng.sample(range(1, len(stream)), rng.randint(1, 6)))
        cases.append([stream[a:b] for a, b in zip([0, *cuts], [*cuts, len(stream)])])
    bad = bytearray(stream)
    bad[len(nl.hello(GATEWAY, 0, bytes(16)).encode()) + 4] = 9
    cases.append([bytes(bad)])
    cases.append([stream[:40], header(nl.Type.PING, payload=bytes(8), length=nl.MAX_PAYLOAD + 1)])
    cases.append([header(nl.Type.PING, payload=bytes(8), flags=3)])
    cases.append([header(nl.Type.GRANT, 5, 3, 7, length=nl.MAX_PAYLOAD + 1)])
    cases.append([stream[:71], header(nl.Type.PING, version=2, length=8)])
    results = []
    for chunks in cases:
        reader = nl.EnvelopeReader()
        outputs = []
        for chunk in chunks:
            try:
                outputs.append([item.encode().hex() for item in reader.feed(chunk)])
            except nl.NodeLinkError as exc:
                outputs.append(error(exc))
                break
        results.append({'chunks': [chunk.hex() for chunk in chunks], 'results': outputs})
    return results


def payload_cases():
    cases = []

    def record(function, item, convert):
        try:
            cases.append({'read': function, 'envelope': item.encode().hex(),
                          'result': convert(getattr(nl, function)(item))})
        except nl.NodeLinkError as exc:
            cases.append({'read': function, 'envelope': item.encode().hex(), **error(exc)})

    hello = nl.hello(GATEWAY, 1, bytes(range(16)), features=0xABCDEF01)
    hellos = [hello, nl.Envelope(nl.Type.HELLO, payload=nl.HELLO.pack(bytes(16), 1, 1, 1, 0, bytes(16))),
              nl.Envelope(nl.Type.HELLO, payload=nl.HELLO.pack(GATEWAY.bytes, 2, 1, 1, 0, bytes(16))),
              nl.Envelope(nl.Type.HELLO, payload=nl.HELLO.pack(GATEWAY.bytes, 0, 0, 1, 0, bytes(16))),
              nl.Envelope(nl.Type.HELLO, payload=nl.HELLO.pack(GATEWAY.bytes, 0, 2, 1, 0, bytes(16))),
              nl.Envelope(nl.Type.HELLO, payload=nl.HELLO.pack(GATEWAY.bytes, 0, 1, 3, 0, bytes(16))),
              nl.hello_ack(1, bytes(16))]
    for item in hellos:
        record('read_hello', item, lambda r: [r[0].hex, int(r[1]), list(r[2]), r[3], r[4].hex()])
    for item in (nl.hello_ack(1, bytes(range(16)), features=3),
                 nl.Envelope(nl.Type.HELLO_ACK, payload=nl.HELLO_ACK.pack(2, 0, bytes(16))), hello):
        record('read_hello_ack', item, lambda r: [r[0], r[1], r[2].hex()])
    route = (5, 3, 7)
    for kind, code, text in ((nl.Type.CLOSE, 2, ''), (nl.Type.CLOSE, 10, 'restart é'), (nl.Type.ERROR, 4, 'role')):
        record('read_reason', nl.Envelope(kind, *route, payload=nl.reason_payload(code, text)), lambda r: [int(r[0]), r[1]])
    record('read_reason', nl.Envelope(nl.Type.PING, *route, payload=bytes(8)), lambda r: r)
    for mode, offset in ((0, 0), (1, 0), (1, 2**64 - 1), (0, 5), (2, 0)):
        record('read_delivered', nl.Envelope(nl.Type.DELIVERED, *route, payload=nl.DELIVERED.pack(mode, offset)),
               lambda r: [int(r[0]), r[1]])
    record('read_delivered', nl.Envelope(nl.Type.PING, *route, payload=bytes(8)), lambda r: r)
    good = descriptor()
    variants = [good, descriptor(transit_node=TRANSIT), descriptor(source_kind=3),
                good[:16] + bytes(16) + good[32:], good[:32] + bytes(4) + good[36:], good[:72] + b'\x00' + good[73:],
                good[:72] + b'\x04' + good[73:], good[:36] + GATEWAY.bytes + good[52:],
                good[:73] + SIM.bytes, good[:73] + GATEWAY.bytes, good[:68] + bytes(4) + good[72:]]
    for raw in variants:
        record('read_open', nl.Envelope(nl.Type.OPEN, *route, direction=1, payload=raw + b'grant-bytes'),
               lambda r: [r[0].encode().hex(), r[1].hex()])
    record('read_open', nl.Envelope(nl.Type.PING, *route, payload=bytes(8)), lambda r: r)
    builders = []
    for args in ((GATEWAY, 1, bytes(16), 0), (UUID(int=0), 1, bytes(16), 0), (GATEWAY, 1, bytes(15), 0),
                 (GATEWAY, 2, bytes(16), 0)):
        try:
            builders.append({'build': 'hello', 'node': args[0].hex, 'reachability': args[1], 'nonce': args[2].hex(),
                             'features': args[3], 'result': nl.hello(*args[:3], features=args[3]).encode().hex()})
        except (nl.NodeLinkError, ValueError) as exc:
            builders.append({'build': 'hello', 'node': args[0].hex, 'reachability': args[1], 'nonce': args[2].hex(),
                             'features': args[3], 'error': [int(getattr(exc, 'code', 9)), getattr(exc, 'route', False)]})
    return cases, builders


class Scenario:
    def __init__(self, name):
        self.name = name
        self.tables = {node: nl.RouteTable(epoch) for node, epoch in EPOCHS.items()}
        self.handles = []
        self.steps = []
        self.pool = []

    STATE_FIELDS = ('route_id', 'generation', 'side', 'peer_epoch', 'delivery', 'sent_seq', 'received_seq',
                    'bytes_written', 'bytes_received', 'acknowledged', 'reported', 'closed', 'live',
                    'reported_errors', 'owner')

    def state(self):
        """Every endpoint as a row in STATE_FIELDS order, and each table's highest generations."""
        endpoints = [[item.route_id, item.generation, int(item.side), item.peer_epoch, int(item.delivery),
                      item.sent_seq, item.received_seq, item.bytes_written, item.bytes_received, item.acknowledged,
                      item.reported, reason(item.closed), item.live,
                      sorted(int(code) for code in item.reported_errors), item.owner]
                     for _, item in self.handles]
        highest = {node: [[route, generation] for route, generation in sorted(table.highest.items())]
                   for node, table in self.tables.items()}
        return {'endpoints': endpoints, 'highest': highest}

    def envelopes(self, items):
        encoded = [item.encode().hex() for item in items]
        self.pool += [(node, item) for node, item in ((None, item) for item in items)]
        return encoded

    def outcome(self, result):
        frame = None if result.frame is None else result.frame.encode().hex()
        value = result.value
        if isinstance(value, bytes):
            value = value.hex()
        reply = None
        if result.reply is not None:
            reply = self.envelopes([result.reply])[0]
        return {'action': result.action, 'frame': frame, 'reply': reply, 'reason': reason(result.reason),
                'value': value}

    def run(self, step):
        op = step['op']
        try:
            if op == 'open':
                table = self.tables[step['node']]
                endpoint, items = table.open(step['route'], step['generation'],
                                             nl.RouteDescriptor.decode(bytes.fromhex(step['descriptor'])),
                                             bytes.fromhex(step['grant']), toward=direction(step.get('toward')))
                self.handles.append((step['node'], endpoint))
                result = {'handle': len(self.handles) - 1, 'envelopes': self.envelopes(items)}
            elif op == 'accept':
                endpoint, items = self.tables[step['node']].accept(nl.Envelope.decode(bytes.fromhex(step['envelope'])),
                                                                   step['delivery'], side=direction(step.get('side')))
                self.handles.append((step['node'], endpoint))
                result = {'handle': len(self.handles) - 1, 'envelopes': self.envelopes(items)}
            elif op == 'dispatch':
                result = self.outcome(self.tables[step['node']].dispatch(
                    nl.Envelope.decode(bytes.fromhex(step['envelope']))))
            elif op == 'receive':
                result = self.outcome(self.handles[step['handle']][1].receive(
                    nl.Envelope.decode(bytes.fromhex(step['envelope']))))
            elif op == 'refusal':
                item = self.tables[step['node']].refusal(nl.Envelope.decode(bytes.fromhex(step['envelope'])),
                                                         step['code'])
                result = None if item is None else self.envelopes([item])[0]
            else:
                endpoint = self.handles[step['handle']][1]
                if op == 'opened':
                    endpoint.opened(nl.Envelope.decode(bytes.fromhex(step['envelope'])))
                    result = None
                elif op == 'send':
                    result = self.envelopes(endpoint.send(*(bytes.fromhex(raw) for raw in step['frames'])))
                elif op == 'delivered':
                    result = self.envelopes([endpoint.delivered(step['offset'])])[0]
                elif op == 'acknowledged_through':
                    result = endpoint.acknowledged_through(step['end'])
                elif op == 'ping':
                    result = self.envelopes([endpoint.ping(step['now'])])[0]
                elif op == 'renew':
                    result = self.envelopes([endpoint.renew(bytes.fromhex(step['grant']))])[0]
                elif op == 'close':
                    result = self.envelopes([endpoint.close(step['reason'])])[0]
                else:
                    raise ValueError(f'Unknown operation {op}')
            expect = {'result': result}
        except nl.NodeLinkError as exc:
            expect = error(exc)
        expect['state'] = self.state()
        self.steps.append({**step, 'expect': expect})
        return expect

    def last_envelopes(self):
        expect = self.steps[-1]['expect']
        result = expect.get('result')
        if isinstance(result, dict) and 'envelopes' in result:
            return result['envelopes']
        if isinstance(result, dict) and result.get('reply'):
            return [result['reply']]
        if isinstance(result, list):
            return result
        if isinstance(result, str):
            return [result]
        return []

    def vector(self):
        return {'name': self.name, 'epochs': EPOCHS, 'steps': self.steps}


def direction(name):
    """A step's `toward` or `side`: the card unless it says `line`."""
    return nl.Direction.LINE if name == 'line' else nl.Direction.CARD


def leg(toward):
    """The step fields that open or accept a line leg; none for a card leg."""
    return {} if toward == nl.Direction.CARD else {'toward': 'line'}


def forward(scenario, node):
    """Hand every envelope of the last step to `node`: OPEN is accepted, as the end its
    direction names, the rest dispatched."""
    for raw in scenario.last_envelopes():
        item = nl.Envelope.decode(bytes.fromhex(raw))
        if item.type == nl.Type.OPEN:
            side = {} if item.direction == nl.Direction.CARD else {'side': 'line'}
            scenario.run({'op': 'accept', 'node': node, 'envelope': raw, 'delivery': 1, **side})
        else:
            scenario.run({'op': 'dispatch', 'node': node, 'envelope': raw})


def opened_route(name, route=5, generation=1, delivery=1, toward=nl.Direction.CARD):
    scenario = Scenario(name)
    scenario.run({'op': 'open', 'node': 'a', 'route': route, 'generation': generation,
                  'descriptor': descriptor().hex(), 'grant': b'grant-1'.hex(), **leg(toward)})
    opening = scenario.last_envelopes()[-1]
    side = {} if toward == nl.Direction.CARD else {'side': 'line'}
    scenario.run({'op': 'accept', 'node': 'b', 'envelope': opening, 'delivery': delivery, **side})
    scenario.run({'op': 'opened', 'handle': 0, 'envelope': scenario.last_envelopes()[-1]})
    return scenario


def reset_frame(sequence=GATEWAY_WIRE):
    return signed(wire.MODULE, 50, sequence).hex()


def handwritten():
    scenarios = []
    s = opened_route('open_exchange_deliver_ping_renew_close')
    s.run({'op': 'send', 'handle': 0, 'frames': [reset_frame(), control(91, 1).hex()]})
    forward(s, 'b')
    s.run({'op': 'send', 'handle': 1, 'frames': [signed(wire.BANK, 0, 300, bytes.fromhex('3b00')).hex()]})
    forward(s, 'a')
    s.run({'op': 'acknowledged_through', 'handle': 0, 'end': 32})
    s.run({'op': 'delivered', 'handle': 1, 'offset': 32})
    forward(s, 'a')
    s.run({'op': 'acknowledged_through', 'handle': 0, 'end': 32})
    s.run({'op': 'acknowledged_through', 'handle': 0, 'end': 33})
    s.run({'op': 'delivered', 'handle': 1, 'offset': 44})
    forward(s, 'a')
    s.run({'op': 'delivered', 'handle': 1, 'offset': 45})
    s.run({'op': 'delivered', 'handle': 1, 'offset': 10})
    s.run({'op': 'ping', 'handle': 0, 'now': 123456789})
    forward(s, 'b')
    forward(s, 'a')
    s.run({'op': 'renew', 'handle': 0, 'grant': b'grant-2'.hex()})
    forward(s, 'b')
    s.run({'op': 'renew', 'handle': 1, 'grant': b'grant-2'.hex()})
    s.run({'op': 'close', 'handle': 0, 'reason': 1})
    forward(s, 'b')
    forward(s, 'b')
    s.run({'op': 'send', 'handle': 0, 'frames': [reset_frame()]})
    scenarios.append(s)

    s = opened_route('unknown_delivery_mode', delivery=0)
    s.run({'op': 'send', 'handle': 0, 'frames': [reset_frame()]})
    forward(s, 'b')
    s.run({'op': 'acknowledged_through', 'handle': 0, 'end': 1})
    s.run({'op': 'delivered', 'handle': 1, 'offset': None})
    forward(s, 'a')
    s.run({'op': 'delivered', 'handle': 1, 'offset': 32})
    forward(s, 'a')
    scenarios.append(s)

    s = opened_route('fencing_rebind_and_restart')
    open1 = s.steps[0]['expect']['result']['envelopes'][-1]
    ack1 = s.steps[1]['expect']['result']['envelopes'][-1]
    s.run({'op': 'send', 'handle': 0, 'frames': [reset_frame()]})
    stale_frame = s.last_envelopes()[0]
    s.run({'op': 'open', 'node': 'a', 'route': 5, 'generation': 1, 'descriptor': descriptor().hex(),
           'grant': b'g'.hex()})
    s.run({'op': 'open', 'node': 'a', 'route': 5, 'generation': 2, 'descriptor': descriptor().hex(),
           'grant': b'g'.hex()})
    forward(s, 'b')
    ack2 = s.last_envelopes()[-1]
    s.run({'op': 'receive', 'handle': 1, 'envelope': stale_frame})
    s.run({'op': 'dispatch', 'node': 'b', 'envelope': stale_frame})
    s.run({'op': 'dispatch', 'node': 'b', 'envelope': stale_frame})
    s.run({'op': 'opened', 'handle': 2, 'envelope': ack1})
    s.run({'op': 'opened', 'handle': 2, 'envelope': ack2})
    s.run({'op': 'opened', 'handle': 2, 'envelope': ack2})
    restarted = nl.Envelope(nl.Type.PING, 5, 2, EPOCHS['a'] + 1, 0, nl.Direction.CARD, 0, nl.TIMESTAMP.pack(1))
    s.run({'op': 'dispatch', 'node': 'b', 'envelope': restarted.encode().hex()})
    newer = nl.Envelope(nl.Type.PING, 5, 3, EPOCHS['b'], 0, nl.Direction.LINE, 0, nl.TIMESTAMP.pack(1))
    s.run({'op': 'dispatch', 'node': 'a', 'envelope': newer.encode().hex()})
    s.run({'op': 'refusal', 'node': 'a', 'envelope': open1, 'code': 1})
    s.run({'op': 'dispatch', 'node': 'a', 'envelope': newer.encode().hex()})
    scenarios.append(s)

    s = opened_route('sequence_role_and_direction_errors')
    for raw in ([reset_frame()], [signed(wire.BANK, 0, 1, b'\x3b\x00').hex()], [control(90).hex()],
                [reset_frame(), bytes(12).hex()], ['00' * 40]):
        s.run({'op': 'send', 'handle': 0, 'frames': raw})
    s.run({'op': 'send', 'handle': 1, 'frames': [control(90).hex()]})
    frames = [nl.Envelope(nl.Type.FRAME, 5, 1, EPOCHS['a'], seq, nl.Direction.CARD, 0, raw)
              for seq, raw in ((1, bytes.fromhex(reset_frame())), (3, bytes.fromhex(reset_frame())))]
    s.run({'op': 'dispatch', 'node': 'b', 'envelope': frames[0].encode().hex()})
    wrong_direction = nl.Envelope(nl.Type.PING, 5, 1, EPOCHS['a'], 0, nl.Direction.LINE, 0, nl.TIMESTAMP.pack(2))
    s.run({'op': 'dispatch', 'node': 'b', 'envelope': wrong_direction.encode().hex()})
    s.run({'op': 'dispatch', 'node': 'b', 'envelope': wrong_direction.encode().hex()})
    stale_epoch = nl.Envelope(nl.Type.PING, 5, 1, EPOCHS['a'] - 1, 0, nl.Direction.CARD, 0, nl.TIMESTAMP.pack(2))
    s.run({'op': 'dispatch', 'node': 'b', 'envelope': stale_epoch.encode().hex()})
    s.run({'op': 'dispatch', 'node': 'b', 'envelope': frames[1].encode().hex()})
    s.run({'op': 'dispatch', 'node': 'b', 'envelope': frames[0].encode().hex()})
    scenarios.append(s)

    s = opened_route('card_side_role_violations')
    bank_frame = nl.Envelope(nl.Type.FRAME, 5, 1, EPOCHS['a'], 1, nl.Direction.CARD, 0,
                             signed(wire.BANK, 0, 1, b'\x3b\x00'))
    s.run({'op': 'dispatch', 'node': 'b', 'envelope': bank_frame.encode().hex()})
    s2 = opened_route('control_toward_line_closes')
    control_up = nl.Envelope(nl.Type.CONTROL, 5, 1, EPOCHS['b'], 1, nl.Direction.LINE, 0, control(90))
    s2.run({'op': 'dispatch', 'node': 'a', 'envelope': control_up.encode().hex()})
    grant_up = nl.Envelope(nl.Type.GRANT, 5, 1, EPOCHS['b'], 0, nl.Direction.LINE, 0, b'grant')
    s2.run({'op': 'dispatch', 'node': 'a', 'envelope': grant_up.encode().hex()})
    scenarios += [s, s2]

    for name, offsets in (('delivered_past_written', (33,)), ('delivered_backwards', (32, 16))):
        s = opened_route(name)
        s.run({'op': 'send', 'handle': 0, 'frames': [reset_frame()]})
        for offset in offsets:
            report = nl.Envelope(nl.Type.DELIVERED, 5, 1, EPOCHS['b'], 0, nl.Direction.LINE, 0,
                                 nl.DELIVERED.pack(1, offset))
            s.run({'op': 'dispatch', 'node': 'a', 'envelope': report.encode().hex()})
        scenarios.append(s)

    s = Scenario('error_answers_open')
    s.run({'op': 'open', 'node': 'a', 'route': 8, 'generation': 4, 'descriptor': descriptor().hex(),
           'grant': b'grant'.hex()})
    opening = s.last_envelopes()[-1]
    s.run({'op': 'refusal', 'node': 'b', 'envelope': opening, 'code': 5})
    forward(s, 'a')
    forward(s, 'a')
    s.run({'op': 'dispatch', 'node': 'b', 'envelope': opening})
    s.run({'op': 'accept', 'node': 'b', 'envelope': opening, 'delivery': 1})
    s.run({'op': 'accept', 'node': 'b', 'envelope': opening, 'delivery': 1})
    s.run({'op': 'open', 'node': 'a', 'route': 9, 'generation': 1, 'descriptor': descriptor().hex(), 'grant': ''})
    s.run({'op': 'open', 'node': 'a', 'route': 0, 'generation': 1, 'descriptor': descriptor().hex(), 'grant': '00'})
    s.run({'op': 'open', 'node': 'a', 'route': 9, 'generation': 0, 'descriptor': descriptor().hex(), 'grant': '00'})
    s.run({'op': 'accept', 'node': 'b', 'envelope': s.steps[0]['expect']['result']['envelopes'][0], 'delivery': 1})
    s.run({'op': 'opened', 'handle': 0, 'envelope': opening})
    scenarios.append(s)
    return scenarios + line_legs()


def line_legs():
    """Placement (b) (NL-31): the owner end at the card side of a line leg, the line device
    end at the line. Frames keep their device roles; the owner's rights stay with the owner."""
    scenarios = []
    line = nl.Direction.LINE
    s = opened_route('line_leg_exchange_deliver_ping_renew_close', toward=line)
    # The owner sends the card's answer and a control toward the line; the device end takes both.
    s.run({'op': 'send', 'handle': 0, 'frames': [signed(wire.BANK, 0, 300, bytes.fromhex('3b00')).hex(),
                                                  control(91, 1).hex()]})
    forward(s, 'b')
    s.run({'op': 'send', 'handle': 1, 'frames': [reset_frame()]})
    forward(s, 'a')
    s.run({'op': 'acknowledged_through', 'handle': 0, 'end': 14})
    s.run({'op': 'delivered', 'handle': 1, 'offset': 14})
    forward(s, 'a')
    s.run({'op': 'acknowledged_through', 'handle': 0, 'end': 14})
    s.run({'op': 'acknowledged_through', 'handle': 0, 'end': 15})
    s.run({'op': 'delivered', 'handle': 0, 'offset': 0})
    s.run({'op': 'ping', 'handle': 1, 'now': 987654321})
    forward(s, 'a')
    forward(s, 'b')
    s.run({'op': 'renew', 'handle': 0, 'grant': b'grant-2'.hex()})
    forward(s, 'b')
    s.run({'op': 'renew', 'handle': 1, 'grant': b'grant-2'.hex()})
    s.run({'op': 'close', 'handle': 1, 'reason': 2})
    forward(s, 'a')
    scenarios.append(s)

    s = opened_route('line_leg_role_rules', toward=line)
    # The owner sends no line frame and the device end no card frame or control.
    s.run({'op': 'send', 'handle': 0, 'frames': [reset_frame()]})
    s.run({'op': 'send', 'handle': 1, 'frames': [signed(wire.BANK, 0, 1, b'\x3b\x00').hex()]})
    s.run({'op': 'send', 'handle': 1, 'frames': [control(90).hex()]})
    control_to_owner = nl.Envelope(nl.Type.CONTROL, 5, 1, EPOCHS['b'], 1, nl.Direction.CARD, 0, control(90))
    grant_to_owner = nl.Envelope(nl.Type.GRANT, 5, 1, EPOCHS['b'], 0, nl.Direction.CARD, 0, b'grant')
    delivered_to_device = nl.Envelope(nl.Type.DELIVERED, 5, 1, EPOCHS['a'], 0, nl.Direction.LINE, 0,
                                      nl.DELIVERED.pack(1, 0))
    toward_the_card = nl.Envelope(nl.Type.PING, 5, 1, EPOCHS['a'], 0, nl.Direction.CARD, 0, nl.TIMESTAMP.pack(3))
    s.run({'op': 'dispatch', 'node': 'a', 'envelope': grant_to_owner.encode().hex()})
    s.run({'op': 'dispatch', 'node': 'b', 'envelope': delivered_to_device.encode().hex()})
    s.run({'op': 'dispatch', 'node': 'b', 'envelope': toward_the_card.encode().hex()})
    s.run({'op': 'dispatch', 'node': 'a', 'envelope': control_to_owner.encode().hex()})
    scenarios.append(s)

    s = Scenario('line_leg_open_is_taken_only_as_the_end_it_names')
    s.run({'op': 'open', 'node': 'a', 'route': 8, 'generation': 2, 'descriptor': descriptor().hex(),
           'grant': b'grant'.hex(), 'toward': 'line'})
    toward_line = s.last_envelopes()[-1]
    s.run({'op': 'accept', 'node': 'b', 'envelope': toward_line, 'delivery': 1})
    s.run({'op': 'open', 'node': 'a', 'route': 9, 'generation': 1, 'descriptor': descriptor().hex(),
           'grant': b'grant'.hex()})
    toward_card = s.last_envelopes()[-1]
    s.run({'op': 'accept', 'node': 'b', 'envelope': toward_card, 'delivery': 1, 'side': 'line'})
    s.run({'op': 'accept', 'node': 'b', 'envelope': toward_line, 'delivery': 0, 'side': 'line'})
    ack = s.last_envelopes()[-1]
    s.run({'op': 'opened', 'handle': 1, 'envelope': ack})
    # The owner of a line leg takes its OPEN_ACK only from the line, toward the card.
    toward_the_line = nl.Envelope.decode(bytes.fromhex(ack))
    s.run({'op': 'opened', 'handle': 0,
           'envelope': nl.Envelope(**{**toward_the_line.__dict__, 'direction': nl.Direction.LINE}).encode().hex()})
    s.run({'op': 'opened', 'handle': 0, 'envelope': ack})
    s.run({'op': 'refusal', 'node': 'b', 'envelope': toward_line, 'code': 5})
    # A later generation toward the card replaces the line leg of the same route.
    s.run({'op': 'open', 'node': 'a', 'route': 8, 'generation': 3, 'descriptor': descriptor().hex(),
           'grant': b'grant'.hex()})
    forward(s, 'b')
    scenarios.append(s)
    return scenarios


def fuzz_scenario(rng, index, toward=nl.Direction.CARD):
    prefix = 'fuzz' if toward == nl.Direction.CARD else 'line_fuzz'
    s = opened_route(f'{prefix}_{index:03d}', route=rng.choice((5, 6)), generation=rng.randint(1, 3),
                     delivery=rng.choice((0, 1)), toward=toward)
    route = s.steps[0]['route']
    for _ in range(rng.randint(8, 30)):
        roll = rng.random()
        handle = rng.randrange(len(s.handles))
        node, endpoint = s.handles[handle]
        if roll < 0.2:
            frames = [rng.choice((reset_frame(rng.choice((GATEWAY_WIRE, 3))), control(rng.choice((90, 91, 40))).hex(),
                                  signed(wire.BANK, 0, rng.randint(1, 99), bytes.fromhex(rng.choice(('3b00', '9000',
                                                                                                        '9f16')))).hex()))
                      for _ in range(rng.randint(1, 3))]
            s.run({'op': 'send', 'handle': handle, 'frames': frames})
            forward(s, 'b' if node == 'a' else 'a') if rng.random() < 0.8 else None
        elif roll < 0.55 and s.pool:
            _, item = rng.choice(s.pool)
            changes = {}
            for field, delta in (('generation', (-1, 1)), ('epoch', (-1, 1)), ('seq', (-1, 1)), ('direction', None),
                                 ('hops', None)):
                if rng.random() < 0.2:
                    if field == 'direction':
                        changes[field] = 1 - item.direction
                    elif field == 'hops':
                        changes[field] = 1 - item.hops
                    else:
                        changes[field] = max(0, getattr(item, field) + rng.choice(delta))
            try:
                mutated = nl.Envelope(**{**{key: getattr(item, key) for key in (
                    'type', 'route_id', 'generation', 'epoch', 'seq', 'direction', 'hops', 'payload')}, **changes})
            except nl.NodeLinkError:
                continue
            # The device end `b` sits on the side the leg's OPEN went toward.
            target = 'b' if mutated.direction == toward else 'a'
            if rng.random() < 0.15:
                target = 'a' if target == 'b' else 'b'
            if mutated.type == nl.Type.OPEN and rng.random() < 0.6:
                side = {} if mutated.direction == nl.Direction.CARD else {'side': 'line'}
                s.run({'op': 'accept', 'node': target, 'envelope': mutated.encode().hex(),
                       'delivery': rng.choice((0, 1)), **side})
            elif rng.random() < 0.15 and mutated.route_id == endpoint.route_id:
                s.run({'op': 'receive', 'handle': handle, 'envelope': mutated.encode().hex()})
            else:
                s.run({'op': 'dispatch', 'node': target, 'envelope': mutated.encode().hex()})
        elif roll < 0.62:
            s.run({'op': 'delivered', 'handle': handle,
                   'offset': rng.choice((None, endpoint.bytes_received, endpoint.reported, endpoint.bytes_received + 1,
                                         max(0, endpoint.reported - 1)))})
            forward(s, 'a') if rng.random() < 0.8 and node == 'b' else None
        elif roll < 0.67:
            s.run({'op': 'acknowledged_through', 'handle': handle, 'end': rng.randint(0, 120)})
        elif roll < 0.72:
            s.run({'op': 'ping', 'handle': handle, 'now': rng.randrange(2**64)})
            forward(s, 'b' if node == 'a' else 'a')
        elif roll < 0.77:
            s.run({'op': 'renew', 'handle': handle, 'grant': rng.choice((b'g', b'', bytes(1025))).hex()})
            forward(s, 'b' if node == 'a' else 'a')
        elif roll < 0.82:
            s.run({'op': 'close', 'handle': handle, 'reason': rng.randint(1, 10)})
            forward(s, 'b' if node == 'a' else 'a')
        elif roll < 0.92:
            s.run({'op': 'open', 'node': 'a', 'route': rng.choice((route, route + 1)),
                   'generation': rng.randint(0, 5), 'descriptor': descriptor().hex(),
                   'grant': rng.choice((b'g', b'')).hex(), **leg(toward)})
            if rng.random() < 0.7:
                forward(s, 'b')
                forward(s, 'a')
        else:
            if s.pool:
                _, item = rng.choice(s.pool)
                s.run({'op': 'refusal', 'node': rng.choice('ab'), 'envelope': item.encode().hex(),
                       'code': rng.randint(1, 10)})
    return s


def tracker_cases(rng):
    cases = []
    for _ in range(40):
        steps = []
        tracker = nl.DeliveryTracker()
        device = 0
        for _ in range(rng.randint(3, 15)):
            if rng.random() < 0.55:
                inner = rng.randint(12, 300)
                device += inner + rng.choice((0, 0, 8, 16))
                tracker.delivered(inner, device)
                steps.append({'op': 'delivered', 'inner': inner, 'device_end': device})
            else:
                acked = rng.choice((None, rng.randint(0, device + 10)))
                result = tracker.advance(lambda end: None if acked is None else acked >= end)
                steps.append({'op': 'advance', 'acknowledged': acked, 'result': result,
                              'pending': len(tracker.pending), 'reported': tracker.reported})
        cases.append(steps)
    return cases


def generate():
    rng = random.Random(SEED)
    line_rng = random.Random(SEED + 1)
    payloads, builders = payload_cases()
    scenarios = handwritten()
    return {'format': 1, 'seed': SEED, 'envelopes': envelope_cases(rng), 'readers': reader_cases(rng),
            'payloads': payloads, 'builders': builders,
            'routes': [item.vector() for item in scenarios],
            'fuzz_routes': [fuzz_scenario(rng, index).vector() for index in range(FUZZ_COUNT)],
            'trackers': tracker_cases(rng),
            'line_fuzz_routes': [fuzz_scenario(line_rng, index, nl.Direction.LINE).vector()
                                 for index in range(LINE_FUZZ_COUNT)]}
