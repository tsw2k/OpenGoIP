"""Offline Node Link codec and route endpoint checks (NODE_LINK_PROTOCOL_SPEC_EN.md)."""

from dataclasses import replace
import unittest
from uuid import UUID, uuid4

from goipcore import node_link as nl
from goipcore import sim_transport as wire
from goipcore.sim import DEVICE_MAGIC, MANAGER_MAGIC


KEY = b'fixture-device-key'
GATEWAY_WIRE = 101
SIM_WIRE = 202


def descriptor(**changes):
    values = dict(gateway_node=uuid4(), gateway_line=uuid4(), gateway_wire_id=GATEWAY_WIRE, sim_node=uuid4(),
                  sim_source=uuid4(), sim_wire_id=SIM_WIRE, source_kind=nl.SourceKind.BANK)
    values.update(changes)
    return nl.RouteDescriptor(**values)


def module_frame(command=0, sequence=1, payload=b'\xa0\xa4\x00\x00\x02'):
    return wire.SignedFrame.build(GATEWAY_WIRE, command, wire.MODULE, sequence, KEY,
                                  payload if command == 0 else b'').relay(SIM_WIRE)


def bank_frame(sequence=1, payload=b'\x9f\x16'):
    return wire.SignedFrame.build(SIM_WIRE, 0, wire.BANK, sequence, KEY, payload).relay(GATEWAY_WIRE)


def wire_trip(envelope):
    return nl.Envelope.decode(envelope.encode())


class Pair:
    """A gateway node and a SIM node with one live route between them."""

    def __init__(self, *, delivery=nl.DeliveryMode.REPORTED, generation=1):
        self.gateway = nl.RouteTable(epoch=7)
        self.sim = nl.RouteTable(epoch=3)
        self.descriptor = descriptor()
        self.line, sent = self.gateway.open(40, generation, self.descriptor, b'grant')
        self.card, replies = self.sim.accept(wire_trip(sent[-1]), delivery)
        self.line.opened(wire_trip(replies[-1]))

    def to_card(self, *frames):
        return [self.sim.dispatch(wire_trip(envelope)) for envelope in self.line.send(*frames)]

    def to_line(self, *frames):
        return [self.gateway.dispatch(wire_trip(envelope)) for envelope in self.card.send(*frames)]


class EnvelopeCodecTests(unittest.TestCase):
    def test_header_size_and_separate_namespace(self):
        self.assertEqual(nl.HEADER.size, 32)
        self.assertNotIn(nl.NODE_LINK_MAGIC, (DEVICE_MAGIC, MANAGER_MAGIC))
        self.assertEqual(nl.Envelope(nl.Type.HELLO_ACK, payload=bytes(nl.HELLO_ACK.size)).encode()[:4], b'NLK1')

    def test_round_trip_keeps_every_field(self):
        envelope = nl.Envelope(nl.Type.FRAME, route_id=2**63, generation=9, epoch=11, seq=5,
                               direction=nl.Direction.CARD, hops=1, payload=module_frame())
        self.assertEqual(wire_trip(envelope), envelope)

    def test_reader_handles_split_and_joined_envelopes(self):
        first = nl.Envelope(nl.Type.FRAME, 1, 1, 1, 1, nl.Direction.CARD, 0, module_frame())
        second = nl.Envelope(nl.Type.PING, 1, 1, 1, payload=nl.TIMESTAMP.pack(42))
        stream = first.encode() + second.encode()
        reader = nl.EnvelopeReader()
        received = []
        for offset in range(0, len(stream), 7):
            received += reader.feed(stream[offset:offset + 7])
        self.assertEqual(received, [first, second])
        self.assertEqual(nl.EnvelopeReader().feed(stream), [first, second])

    def test_reader_rejects_foreign_namespace_version_and_length_early(self):
        device = wire.ControlFrame(GATEWAY_WIRE, 90).encode() + bytes(20)
        for raw, code in ((device, nl.ErrorCode.MALFORMED),
                          (nl.HEADER.pack(nl.NODE_LINK_MAGIC, 2, 9, 0, 0, 0, 0, 0, 0, 8), nl.ErrorCode.UNSUPPORTED_VERSION),
                          (nl.HEADER.pack(nl.NODE_LINK_MAGIC, 1, 5, 0, 0, 1, 1, 1, 1, nl.MAX_PAYLOAD + 1),
                           nl.ErrorCode.MALFORMED)):
            with self.subTest(code=code), self.assertRaises(nl.NodeLinkError) as error:
                nl.EnvelopeReader().feed(raw)
            self.assertEqual(error.exception.code, code)
            self.assertFalse(error.exception.route)

    def test_structure_is_checked_on_build_and_decode(self):
        frame = module_frame()
        bad = (
            dict(type=nl.Type.HELLO, route_id=1, generation=1, epoch=1, payload=bytes(nl.HELLO.size)),
            dict(type=nl.Type.FRAME, route_id=1, generation=1, epoch=1, seq=0, payload=frame),
            dict(type=nl.Type.DELIVERED, route_id=1, generation=1, epoch=1, seq=3, payload=bytes(9)),
            dict(type=nl.Type.FRAME, route_id=1, generation=0, epoch=1, seq=1, payload=frame),
            dict(type=nl.Type.PING, route_id=1, generation=1, epoch=1, payload=bytes(4)),
            dict(type=nl.Type.CONTROL, route_id=1, generation=1, epoch=1, seq=1, payload=frame),
            dict(type=nl.Type.PING, hops=1, payload=bytes(8)),
            dict(type=nl.Type.CLOSE, route_id=1, generation=1, epoch=1, payload=nl.REASON.pack(999)),
            dict(type=nl.Type.FRAME, route_id=1, generation=1, epoch=1, seq=1, hops=2, payload=frame),
        )
        for values in bad:
            with self.subTest(values=values), self.assertRaises(nl.NodeLinkError):
                nl.Envelope(**values)
        raw = bytearray(nl.Envelope(nl.Type.PING, payload=bytes(8)).encode())
        raw[6] = 2
        with self.assertRaises(nl.NodeLinkError):
            nl.Envelope.decode(bytes(raw))

    def test_transit_forwards_one_hop_only(self):
        envelope = nl.Envelope(nl.Type.FRAME, 1, 1, 1, 1, nl.Direction.CARD, 0, module_frame())
        forwarded = envelope.forwarded()
        self.assertEqual((forwarded.hops, forwarded.payload), (1, envelope.payload))
        with self.assertRaises(nl.NodeLinkError):
            forwarded.forwarded()
        with self.assertRaises(nl.NodeLinkError):
            nl.Envelope(nl.Type.PING, payload=bytes(8)).forwarded()

    def test_hello_round_trip(self):
        node, nonce = uuid4(), bytes(range(16))
        sent = wire_trip(nl.hello(node, nl.Reachability.NAT, nonce, features=3))
        self.assertEqual(nl.read_hello(sent), (node, nl.Reachability.NAT, (1, 1), 3, nonce))
        self.assertEqual(nl.read_hello_ack(wire_trip(nl.hello_ack(1, nonce))), (1, 0, nonce))
        with self.assertRaises(nl.NodeLinkError) as error:
            nl.read_hello_ack(nl.Envelope(nl.Type.HELLO_ACK, payload=nl.HELLO_ACK.pack(2, 0, nonce)))
        self.assertEqual(error.exception.code, nl.ErrorCode.UNSUPPORTED_VERSION)
        with self.assertRaises(nl.NodeLinkError):
            nl.read_hello(nl.Envelope(nl.Type.HELLO, payload=nl.HELLO.pack(node.bytes, 7, 1, 1, 0, nonce)))

    def test_route_descriptor(self):
        transit = uuid4()
        value = descriptor(transit_node=transit, source_kind=nl.SourceKind.SOFTSIM)
        self.assertEqual(nl.RouteDescriptor.decode(value.encode()), value)
        self.assertIsNone(nl.RouteDescriptor.decode(descriptor().encode()).transit_node)
        node = uuid4()
        for changes in ({'gateway_node': node, 'sim_node': node}, {'transit_node': None, 'gateway_line': UUID(int=0)},
                        {'sim_wire_id': 0}, {'source_kind': 9}):
            with self.subTest(changes=changes), self.assertRaises(nl.NodeLinkError):
                descriptor(**changes)
        endpoint = descriptor()
        with self.assertRaises(nl.NodeLinkError):
            descriptor(gateway_node=endpoint.gateway_node, sim_node=endpoint.sim_node,
                       transit_node=endpoint.sim_node)


class RouteEndpointTests(unittest.TestCase):
    def test_open_carries_descriptor_grant_and_both_epochs(self):
        pair = Pair()
        self.assertEqual((pair.line.peer_epoch, pair.card.peer_epoch), (3, 7))
        self.assertEqual(pair.line.delivery, nl.DeliveryMode.REPORTED)
        _, sent = nl.RouteTable(epoch=1).open(9, 1, pair.descriptor, b'opaque-grant')
        self.assertEqual(nl.read_open(wire_trip(sent[-1])), (pair.descriptor, b'opaque-grant'))
        self.assertEqual(sent[-1].direction, nl.Direction.CARD)

    def test_frames_cross_unchanged(self):
        pair = Pair()
        reset = module_frame(command=50)
        card = module_frame(sequence=2)
        outcomes = pair.to_card(reset, card)
        self.assertEqual([o.action for o in outcomes], ['deliver', 'deliver'])
        self.assertEqual([o.frame.encode() for o in outcomes], [reset, card])
        decoded = wire.SignedFrame.decode(card)
        self.assertEqual((outcomes[1].frame.digest, outcomes[1].frame.sequence, outcomes[1].frame.source_role),
                         (decoded.digest, decoded.sequence, wire.MODULE))
        answer = bank_frame()
        self.assertEqual(pair.to_line(answer)[0].frame.encode(), answer)
        self.assertEqual(pair.line.bytes_written, len(reset) + len(card))

    def test_control_goes_only_from_route_owner_to_card(self):
        pair = Pair()
        control = wire.ControlFrame(SIM_WIRE, 201).encode()
        outcome, = pair.to_card(control)
        self.assertEqual((outcome.action, outcome.frame.command), ('control', 201))
        with self.assertRaises(nl.NodeLinkError) as error:
            pair.card.send(wire.ControlFrame(GATEWAY_WIRE, 90).encode())
        self.assertEqual(error.exception.code, nl.ErrorCode.ROLE_MISMATCH)

    def test_send_checks_every_frame_before_counting(self):
        pair = Pair()
        with self.assertRaises(nl.NodeLinkError) as error:
            pair.line.send(module_frame(), bank_frame())
        self.assertEqual(error.exception.code, nl.ErrorCode.ROLE_MISMATCH)
        self.assertEqual((pair.line.sent_seq, pair.line.bytes_written), (0, 0))
        with self.assertRaises(nl.NodeLinkError):
            pair.line.send(module_frame()[:31])

    def test_inbound_role_contradicting_direction_closes_route(self):
        pair = Pair()
        wrong = nl.Envelope(nl.Type.FRAME, 40, 1, 7, 1, nl.Direction.CARD, 0, bank_frame())
        outcome = pair.sim.dispatch(wrong)
        self.assertEqual((outcome.action, outcome.reason), ('close', nl.ErrorCode.ROLE_MISMATCH))
        self.assertEqual(nl.read_reason(outcome.reply)[0], nl.ErrorCode.ROLE_MISMATCH)
        self.assertIsNotNone(pair.card.closed)

    def test_wrong_direction_is_dropped_and_reported_once(self):
        pair = Pair()
        delivered = nl.Envelope(nl.Type.DELIVERED, 40, 1, 7, 0, nl.Direction.CARD, 0, nl.DELIVERED.pack(1, 0))
        first, second = pair.sim.dispatch(delivered), pair.sim.dispatch(delivered)
        self.assertEqual((first.action, first.reason), ('drop', nl.ErrorCode.ROLE_MISMATCH))
        self.assertIsNotNone(first.reply)
        self.assertIsNone(second.reply)
        self.assertIsNone(pair.card.closed)

    def test_sequence_gap_or_repeat_closes_route(self):
        for seq in (2, 0):
            pair = Pair()
            pair.to_card(module_frame())
            payload = module_frame(sequence=3)
            if seq == 0:
                outcome = pair.sim.dispatch(nl.Envelope(nl.Type.FRAME, 40, 1, 7, 1, nl.Direction.CARD, 0, payload))
            else:
                outcome = pair.sim.dispatch(nl.Envelope(nl.Type.FRAME, 40, 1, 7, 3, nl.Direction.CARD, 0, payload))
            self.assertEqual((outcome.action, outcome.reason), ('close', nl.ErrorCode.SEQUENCE_GAP))

    def test_stale_generation_is_dropped_and_open_is_fenced(self):
        pair = Pair(generation=2)
        old = nl.Envelope(nl.Type.FRAME, 40, 1, 7, 1, nl.Direction.CARD, 0, module_frame())
        first, second = pair.sim.dispatch(old), pair.sim.dispatch(old)
        self.assertEqual((first.action, first.reason), ('drop', nl.ErrorCode.STALE_GENERATION))
        self.assertEqual(nl.read_reason(first.reply)[0], nl.ErrorCode.STALE_GENERATION)
        self.assertIsNone(second.reply)
        pair.card.close(nl.CloseReason.NORMAL)
        for generation in (1, 2):
            reopen = nl.Envelope(nl.Type.OPEN, 40, generation, 7, 0, nl.Direction.CARD, 0,
                                 pair.descriptor.encode() + b'still-valid-grant')
            with self.subTest(generation=generation), self.assertRaises(nl.NodeLinkError) as error:
                pair.sim.accept(reopen, nl.DeliveryMode.REPORTED)
            self.assertEqual(error.exception.code, nl.ErrorCode.STALE_GENERATION)
            refusal = pair.sim.refusal(reopen, error.exception.code)
            self.assertEqual((refusal.type, refusal.direction), (nl.Type.ERROR, nl.Direction.LINE))

    def test_newer_generation_or_epoch_closes_the_stale_endpoint(self):
        pair = Pair()
        newer = nl.Envelope(nl.Type.FRAME, 40, 2, 7, 1, nl.Direction.CARD, 0, module_frame())
        outcome = pair.sim.dispatch(newer)
        self.assertEqual((outcome.action, outcome.reason), ('close', nl.CloseReason.REBIND))
        pair = Pair()
        restarted = nl.Envelope(nl.Type.FRAME, 40, 1, 8, 1, nl.Direction.CARD, 0, module_frame())
        outcome = pair.sim.dispatch(restarted)
        self.assertEqual((outcome.action, outcome.reason), ('close', nl.CloseReason.PEER_RESTARTED))

    def test_older_epoch_is_dropped(self):
        pair = Pair()
        outcome = pair.sim.dispatch(nl.Envelope(nl.Type.FRAME, 40, 1, 6, 1, nl.Direction.CARD, 0, module_frame()))
        self.assertEqual((outcome.action, outcome.reason), ('drop', nl.ErrorCode.STALE_EPOCH))
        self.assertIsNone(pair.card.closed)

    def test_rebind_closes_the_live_old_route_first(self):
        pair = Pair()
        endpoint, sent = pair.gateway.open(40, 2, pair.descriptor, b'grant-2')
        self.assertEqual([e.type for e in sent], [nl.Type.CLOSE, nl.Type.OPEN])
        self.assertEqual((sent[0].generation, nl.read_reason(sent[0])[0]), (1, nl.CloseReason.REBIND))
        self.assertEqual(pair.line.closed, nl.CloseReason.REBIND)
        self.assertEqual(pair.sim.dispatch(wire_trip(sent[0])).action, 'close')
        card, replies = pair.sim.accept(wire_trip(sent[1]), nl.DeliveryMode.REPORTED)
        self.assertEqual(replies[-1].type, nl.Type.OPEN_ACK)
        endpoint.opened(wire_trip(replies[-1]))
        self.assertTrue(endpoint.live)

    def test_close_and_error_are_never_answered(self):
        pair = Pair()
        refused = nl.RouteTable(epoch=1)
        error = nl.Envelope(nl.Type.ERROR, 99, 1, 3, 0, nl.Direction.LINE, 0,
                            nl.reason_payload(nl.ErrorCode.GRANT_INVALID))
        self.assertIsNone(refused.dispatch(error).reply)
        pending, _ = nl.RouteTable(epoch=5).open(41, 1, pair.descriptor, b'grant')
        outcome = pending.receive(nl.Envelope(nl.Type.ERROR, 41, 1, 3, 0, nl.Direction.LINE, 0,
                                              nl.reason_payload(nl.ErrorCode.GRANT_INVALID)))
        self.assertEqual((outcome.action, outcome.reason, outcome.reply),
                         ('close', nl.ErrorCode.GRANT_INVALID, None))
        close = pair.line.close(nl.CloseReason.CARD_LOST)
        self.assertEqual(pair.sim.dispatch(wire_trip(close)).reason, nl.CloseReason.CARD_LOST)
        self.assertEqual(pair.sim.dispatch(wire_trip(close)).action, 'drop')
        self.assertIsNone(pair.sim.dispatch(wire_trip(close)).reply)

    def test_closed_route_refuses_frames(self):
        pair = Pair()
        pair.card.close(nl.CloseReason.NORMAL)
        outcome = pair.sim.dispatch(nl.Envelope(nl.Type.FRAME, 40, 1, 7, 1, nl.Direction.CARD, 0, module_frame()))
        self.assertEqual((outcome.action, outcome.reason), ('drop', nl.ErrorCode.UNKNOWN_ROUTE))
        with self.assertRaises(nl.NodeLinkError):
            pair.card.send(bank_frame())

    def test_ping_pong_and_grant_roles(self):
        pair = Pair()
        outcome = pair.sim.dispatch(wire_trip(pair.line.ping(123456789)))
        self.assertEqual(outcome.reply.type, nl.Type.PONG)
        self.assertEqual(pair.gateway.dispatch(wire_trip(outcome.reply)).value, 123456789)
        grant = pair.sim.dispatch(wire_trip(pair.line.renew(b'renewed')))
        self.assertEqual((grant.action, grant.value), ('grant', b'renewed'))
        with self.assertRaises(nl.NodeLinkError):
            pair.card.renew(b'not-allowed')


class LinePair:
    """Placement (b) (NL-31): an owner end at the card side of a line leg and the line
    device end at the gateway node."""

    def __init__(self, *, delivery=nl.DeliveryMode.REPORTED):
        self.owner_table = nl.RouteTable(epoch=5)
        self.device_table = nl.RouteTable(epoch=7)
        self.descriptor = descriptor()
        self.owner, sent = self.owner_table.open(41, 1, self.descriptor, b'grant', toward=nl.Direction.LINE)
        self.open = wire_trip(sent[-1])
        self.device, replies = self.device_table.accept(self.open, delivery, side=nl.Direction.LINE)
        self.ack = wire_trip(replies[-1])
        self.owner.opened(self.ack)

    def to_line(self, *frames):
        return [self.device_table.dispatch(wire_trip(envelope)) for envelope in self.owner.send(*frames)]

    def to_owner(self, *frames):
        return [self.owner_table.dispatch(wire_trip(envelope)) for envelope in self.device.send(*frames)]


class LineLegTests(unittest.TestCase):
    """The owner end's rights do not follow the direction: on a line leg the owner sits at
    the card side and the device end at the line (NL-31)."""

    def test_the_owner_opens_toward_the_line_and_the_line_device_end_answers(self):
        pair = LinePair()
        self.assertEqual((pair.open.type, pair.open.direction, pair.open.epoch), (nl.Type.OPEN, nl.Direction.LINE, 5))
        self.assertEqual(nl.read_open(pair.open), (pair.descriptor, b'grant'))
        self.assertEqual((pair.owner.side, pair.owner.owner, pair.owner.live), (nl.Direction.CARD, True, True))
        self.assertEqual((pair.device.side, pair.device.owner, pair.device.peer_epoch),
                         (nl.Direction.LINE, False, 5))
        self.assertEqual((pair.ack.type, pair.ack.direction, pair.owner.peer_epoch), (nl.Type.OPEN_ACK, nl.Direction.CARD, 7))
        # An endpoint made without the flag: the end at the line is the owner, as before.
        self.assertEqual((nl.RouteEndpoint(1, 1, 1, nl.Direction.LINE).owner,
                          nl.RouteEndpoint(1, 1, 1, nl.Direction.CARD).owner), (True, False))

    def test_an_open_is_taken_only_as_the_end_it_goes_toward(self):
        owner = nl.RouteTable(epoch=5)
        _, toward_line = owner.open(41, 1, descriptor(), b'grant', toward=nl.Direction.LINE)
        _, toward_card = owner.open(42, 1, descriptor(), b'grant')
        device = nl.RouteTable(epoch=7)
        for envelope, side in ((toward_line[-1], nl.Direction.CARD), (toward_card[-1], nl.Direction.LINE)):
            with self.subTest(side=side), self.assertRaises(nl.NodeLinkError) as caught:
                device.accept(wire_trip(envelope), nl.DeliveryMode.REPORTED, side=side)
            self.assertEqual(caught.exception.code, nl.ErrorCode.ROLE_MISMATCH)
        self.assertEqual(device.routes, {})
        # The owner takes the answer only from the side it opened toward.
        pair = LinePair()
        wrong = replace(pair.ack, direction=nl.Direction.LINE)
        fresh = nl.RouteTable(epoch=5)
        endpoint, _ = fresh.open(41, 1, pair.descriptor, b'grant', toward=nl.Direction.LINE)
        with self.assertRaises(nl.NodeLinkError):
            endpoint.opened(wrong)
        self.assertIsNone(endpoint.peer_epoch)

    def test_frames_keep_their_device_roles(self):
        pair = LinePair()
        # The owner carries the card's answers and its controls toward the line.
        delivered = pair.to_line(bank_frame(), wire.ControlFrame(GATEWAY_WIRE, 90, 0).encode())
        self.assertEqual([outcome.action for outcome in delivered], ['deliver', 'control'])
        self.assertEqual(delivered[0].frame.source_role, wire.BANK)
        self.assertEqual([outcome.action for outcome in pair.to_owner(module_frame())], ['deliver'])
        for endpoint, frame in ((pair.owner, module_frame()), (pair.device, bank_frame()),
                                (pair.device, wire.ControlFrame(GATEWAY_WIRE, 90, 0).encode())):
            with self.subTest(owner=endpoint.owner), self.assertRaises(nl.NodeLinkError) as caught:
                endpoint.send(frame)
            self.assertEqual(caught.exception.code, nl.ErrorCode.ROLE_MISMATCH)

    def test_the_line_device_end_reports_delivery_and_the_owner_renews(self):
        pair = LinePair()
        pair.to_line(bank_frame())
        report = pair.device.delivered(pair.device.bytes_received)
        self.assertEqual(report.direction, nl.Direction.CARD)
        outcome = pair.owner_table.dispatch(wire_trip(report))
        self.assertEqual((outcome.action, outcome.value), ('acknowledged', pair.owner.bytes_written))
        self.assertTrue(pair.owner.acknowledged_through(pair.owner.bytes_written))
        with self.assertRaises(nl.NodeLinkError):
            pair.owner.delivered(0)
        renewal = pair.owner.renew(b'grant-2')
        self.assertEqual(renewal.direction, nl.Direction.LINE)
        self.assertEqual(pair.device_table.dispatch(wire_trip(renewal)).action, 'grant')
        with self.assertRaises(nl.NodeLinkError):
            pair.device.renew(b'grant-2')

    def test_the_owners_rights_are_refused_from_the_line_device_end(self):
        pair = LinePair()
        grant = nl.Envelope(nl.Type.GRANT, 41, 1, 7, 0, nl.Direction.CARD, 0, b'grant')
        self.assertEqual(pair.owner_table.dispatch(grant).reason, nl.ErrorCode.ROLE_MISMATCH)
        report = nl.Envelope(nl.Type.DELIVERED, 41, 1, 5, 0, nl.Direction.LINE, 0, nl.DELIVERED.pack(1, 0))
        self.assertEqual(pair.device_table.dispatch(report).reason, nl.ErrorCode.ROLE_MISMATCH)
        self.assertTrue(pair.owner.live and pair.device.live)
        control = nl.Envelope(nl.Type.CONTROL, 41, 1, 7, 1, nl.Direction.CARD, 0,
                              wire.ControlFrame(GATEWAY_WIRE, 90, 0).encode())
        outcome = pair.owner_table.dispatch(control)
        self.assertEqual((outcome.action, outcome.reason), ('close', nl.ErrorCode.ROLE_MISMATCH))


class DeliveryTests(unittest.TestCase):
    def test_acknowledgement_follows_delivered(self):
        pair = Pair()
        frame = module_frame()
        pair.to_card(frame)
        end = pair.line.bytes_written
        self.assertIs(pair.line.acknowledged_through(end), False)
        outcome = pair.gateway.dispatch(wire_trip(pair.card.delivered(len(frame))))
        self.assertEqual((outcome.action, outcome.value), ('acknowledged', end))
        self.assertIs(pair.line.acknowledged_through(end), True)

    def test_unknown_delivery_mode_reports_none(self):
        pair = Pair(delivery=nl.DeliveryMode.UNKNOWN)
        pair.to_card(module_frame())
        self.assertIsNone(pair.line.acknowledged_through(pair.line.bytes_written))
        self.assertEqual(pair.gateway.dispatch(wire_trip(pair.card.delivered())).action, 'acknowledged')

    def test_invalid_delivery_reports_close_the_route(self):
        for build in (lambda pair: nl.DELIVERED.pack(1, pair.line.bytes_written + 1),
                      lambda pair: nl.DELIVERED.pack(0, 0)):
            pair = Pair()
            pair.to_card(module_frame())
            envelope = nl.Envelope(nl.Type.DELIVERED, 40, 1, 3, 0, nl.Direction.LINE, 0, build(pair))
            outcome = pair.gateway.dispatch(envelope)
            self.assertEqual((outcome.action, outcome.reason), ('close', nl.ErrorCode.MALFORMED))
        pair = Pair()
        pair.to_card(module_frame())
        with self.assertRaises(nl.NodeLinkError):
            pair.card.delivered(pair.card.bytes_received + 1)

    def test_tracker_reports_only_a_contiguous_prefix(self):
        tracker = nl.DeliveryTracker()
        tracker.delivered(40, 52)
        tracker.delivered(12, 70)
        tracker.delivered(40, 122)
        acked = {52: True, 70: False, 122: True}
        self.assertEqual(tracker.advance(acked.get), 40)
        self.assertIsNone(tracker.advance(acked.get))
        acked[70] = True
        self.assertEqual(tracker.advance(acked.get), 92)
        self.assertIsNone(nl.DeliveryTracker().advance(lambda end: None))
        unknown = nl.DeliveryTracker()
        unknown.delivered(40, 40)
        self.assertIsNone(unknown.advance(lambda end: None))


class TransitTests(unittest.TestCase):
    """A transit node's forwarding entries (NL-10)."""

    def setUp(self):
        self.transit_node = uuid4()
        self.descriptor = descriptor(transit_node=self.transit_node)
        self.gateway, self.sim = self.descriptor.gateway_node, self.descriptor.sim_node
        self.table = nl.TransitTable(self.transit_node, epoch=40)
        self.sent = []
        self.unreachable = set()
        self.checked = []
        self.verdict = None

    def send(self, node, envelope):
        if node in self.unreachable:
            return False
        self.sent.append((node, wire_trip(envelope)))
        return True

    def check(self, route_id, generation, descriptor, grant, toward=nl.Direction.CARD):
        self.checked.append((route_id, generation, descriptor, grant))
        self.toward = toward
        return self.verdict

    def receive(self, peer, envelope):
        return self.table.receive(peer, wire_trip(envelope), self.check, self.send)

    def open(self, generation=3, *, hops=0, route_id=9, payload=None):
        payload = self.descriptor.encode() + b'grant' if payload is None else payload
        return nl.Envelope(nl.Type.OPEN, route_id, generation, 11, 0, nl.Direction.CARD, hops, payload)

    def frame(self, kind, *, generation=3, epoch=11, seq=0, direction=nl.Direction.CARD, hops=0, payload=b''):
        return nl.Envelope(kind, 9, generation, epoch, seq, direction, hops, payload)

    def opened(self, generation=3):
        self.assertEqual(self.receive(self.gateway, self.open(generation)),
                         [nl.TransitEvent('opened', 9, generation)])
        self.sent.clear()

    def reason(self, envelope):
        return nl.read_reason(envelope)[0]

    def test_an_open_from_the_gateway_node_with_a_valid_grant_goes_on_to_the_sim_node(self):
        events = self.receive(self.gateway, self.open())
        self.assertEqual(events, [nl.TransitEvent('opened', 9, 3)])
        self.assertEqual(self.checked, [(9, 3, self.descriptor, b'grant')])
        [(node, onward)] = self.sent
        self.assertEqual(node, self.sim)
        self.assertEqual(onward, nl.replace(self.open(), hops=1))
        self.assertEqual(self.table.entries[9], nl.TransitEntry(3, self.gateway, self.sim, 11))

    def test_an_open_is_refused_from_another_node_with_another_grant_or_without_a_way_on(self):
        cases = (
            (lambda: self.receive(self.sim, self.open()), 'path', nl.ErrorCode.GRANT_INVALID, self.sim),
            (lambda: self.receive(uuid4(), self.open()), 'path', nl.ErrorCode.GRANT_INVALID, None),
        )
        for action, reason, code, peer in cases:
            self.sent.clear()
            self.assertEqual(action(), [nl.TransitEvent('refused', 9, 3, reason)])
            [(to, error)] = self.sent
            self.assertEqual((error.type, self.reason(error), error.route_id, error.generation, error.epoch),
                             (nl.Type.ERROR, code, 9, 3, 40))
            self.assertEqual(error.direction, nl.Direction.LINE)
            if peer is not None:
                self.assertEqual(to, peer)
        other = descriptor(gateway_node=self.gateway, transit_node=uuid4())
        self.sent.clear()
        self.assertEqual(self.receive(self.gateway, self.open(payload=other.encode() + b'grant')),
                         [nl.TransitEvent('refused', 9, 3, 'not_transit')])
        self.verdict = 'expired'
        self.assertEqual(self.receive(self.gateway, self.open()), [nl.TransitEvent('refused', 9, 3, 'expired')])
        self.verdict = None
        self.unreachable.add(self.sim)
        self.sent.clear()
        self.assertEqual(self.receive(self.gateway, self.open()), [nl.TransitEvent('refused', 9, 3, 'unreachable')])
        [(to, error)] = self.sent
        self.assertEqual((to, self.reason(error)), (self.gateway, nl.ErrorCode.UNKNOWN_ROUTE))
        self.assertEqual(self.table.entries, {})
        self.assertEqual(len(self.checked), 2)

    def test_a_refused_open_removes_the_routes_entry(self):
        self.opened()
        self.verdict = 'signature'
        self.assertEqual(self.receive(self.gateway, self.open(4)), [nl.TransitEvent('refused', 9, 4, 'signature')])
        self.assertNotIn(9, self.table.entries)

    def test_an_open_that_is_not_for_the_transit_node_is_refused(self):
        for envelope, code in ((self.open(hops=1), nl.ErrorCode.UNKNOWN_ROUTE),
                               (nl.Envelope(nl.Type.OPEN, 9, 3, 11, 0, nl.Direction.CARD, 0,
                                            descriptor().encode() + b'grant'), nl.ErrorCode.UNKNOWN_ROUTE),
                               (self.open(payload=bytes(nl.DESCRIPTOR.size) + b'grant'), nl.ErrorCode.MALFORMED)):
            self.sent.clear()
            self.assertEqual(self.receive(self.gateway, envelope), [])
            [(to, error)] = self.sent
            self.assertEqual((to, self.reason(error)), (self.gateway, code))
        self.assertEqual((self.checked, self.table.entries), ([], {}))

    def test_a_routes_envelopes_go_to_the_other_end_one_hop_on(self):
        self.opened()
        frame = self.frame(nl.Type.FRAME, seq=1, payload=module_frame())
        self.assertEqual(self.receive(self.gateway, frame), [])
        ack = self.frame(nl.Type.OPEN_ACK, epoch=23, direction=nl.Direction.LINE, payload=nl.OPEN_ACK.pack(1))
        self.assertEqual(self.receive(self.sim, ack), [])
        self.assertEqual(self.sent, [(self.sim, nl.replace(frame, hops=1)), (self.gateway, nl.replace(ack, hops=1))])
        self.assertEqual(self.table.entries[9].sim_epoch, 23)
        # The ends fence; the transit node forwards an older generation without a look.
        self.sent.clear()
        stale = self.frame(nl.Type.OPEN_ACK, generation=2, epoch=5, direction=nl.Direction.LINE,
                           payload=nl.OPEN_ACK.pack(1))
        self.receive(self.sim, stale)
        self.assertEqual(self.sent, [(self.gateway, nl.replace(stale, hops=1))])
        self.assertEqual(self.table.entries[9].sim_epoch, 23)
        # A gateway OPEN_ACK does not set the SIM node's epoch.
        self.receive(self.gateway, nl.replace(ack, epoch=99))
        self.assertEqual(self.table.entries[9].sim_epoch, 23)

    def test_an_envelope_from_another_node_or_one_that_crossed_a_transit_node_is_not_forwarded(self):
        self.opened()
        outsider = uuid4()
        frame = self.frame(nl.Type.FRAME, seq=1, payload=module_frame())
        self.assertEqual(self.receive(outsider, frame), [])
        self.assertEqual(self.receive(self.gateway, nl.replace(frame, hops=1)), [])
        [(first, unknown), (second, malformed)] = self.sent
        self.assertEqual((first, self.reason(unknown)), (outsider, nl.ErrorCode.UNKNOWN_ROUTE))
        self.assertEqual((second, self.reason(malformed)), (self.gateway, nl.ErrorCode.MALFORMED))
        self.assertIn(9, self.table.entries)

    def test_a_close_or_error_of_the_entrys_generation_removes_it_after_it_passed(self):
        for kind, payload in ((nl.Type.CLOSE, nl.reason_payload(nl.CloseReason.NORMAL)),
                              (nl.Type.ERROR, nl.reason_payload(nl.ErrorCode.STALE_EPOCH))):
            self.opened()
            old = self.frame(kind, generation=2, payload=payload)
            self.assertEqual(self.receive(self.gateway, old), [])
            self.assertIn(9, self.table.entries)
            current = self.frame(kind, payload=payload, direction=nl.Direction.LINE)
            self.assertEqual(self.receive(self.sim, current), [nl.TransitEvent('closed', 9, 3, 'closed')])
            self.assertEqual(self.sent[-1], (self.gateway, nl.replace(current, hops=1)))
            self.assertNotIn(9, self.table.entries)
            self.sent.clear()
        # Without an entry, a late CLOSE gets no reply and a FRAME gets ERROR(unknown_route).
        self.assertEqual(self.receive(self.gateway, self.frame(nl.Type.CLOSE, payload=nl.reason_payload(1))), [])
        self.assertEqual(self.sent, [])
        self.receive(self.gateway, self.frame(nl.Type.FRAME, seq=2, payload=module_frame()))
        [(to, error)] = self.sent
        self.assertEqual((to, self.reason(error)), (self.gateway, nl.ErrorCode.UNKNOWN_ROUTE))

    def check_closes(self, sim_epoch, reason, events):
        self.assertEqual(events, [nl.TransitEvent('closed', 9, 3, reason)])
        closes = {node: envelope for node, envelope in self.sent if envelope.type == nl.Type.CLOSE}
        to_gateway, to_sim = closes.get(self.gateway), closes.get(self.sim)
        if to_gateway is not None:
            self.assertEqual((to_gateway.direction, to_gateway.epoch, to_gateway.generation, to_gateway.hops,
                              self.reason(to_gateway)), (nl.Direction.LINE, sim_epoch, 3, 1, nl.CloseReason.CARD_LOST))
        if to_sim is not None:
            self.assertEqual((to_sim.direction, to_sim.epoch, to_sim.generation, to_sim.hops, self.reason(to_sim)),
                             (nl.Direction.CARD, 11, 3, 1, nl.CloseReason.LINE_LOST))
        self.assertEqual(self.table.entries, {})
        return to_gateway, to_sim

    def test_losing_either_end_closes_the_route_at_both_ends(self):
        self.opened()
        ack = self.frame(nl.Type.OPEN_ACK, epoch=23, direction=nl.Direction.LINE, payload=nl.OPEN_ACK.pack(1))
        self.receive(self.sim, ack)
        self.sent.clear()
        self.assertEqual(self.table.channel_lost(uuid4(), self.send), [])
        self.unreachable.add(self.sim)
        to_gateway, to_sim = self.check_closes(23, 'channel_lost', self.table.channel_lost(self.sim, self.send))
        self.assertIsNotNone(to_gateway)
        # Before the SIM node's OPEN_ACK passed, the close toward the gateway carries the
        # transit node's own epoch.
        self.unreachable.clear()
        self.opened()
        self.check_closes(40, 'channel_lost', self.table.channel_lost(self.gateway, self.send))
        self.assertEqual(len(self.sent), 2)

    def test_an_envelope_that_cannot_go_on_closes_the_route(self):
        self.opened()
        self.unreachable.add(self.gateway)
        ack = self.frame(nl.Type.OPEN_ACK, epoch=23, direction=nl.Direction.LINE, payload=nl.OPEN_ACK.pack(1))
        _, to_sim = self.check_closes(23, 'unreachable', self.receive(self.sim, ack))
        self.assertIsNotNone(to_sim)


    def test_a_line_leg_goes_from_its_owner_at_the_sim_node_to_the_gateway_node(self):
        # Placement (b) (NL-31): the OPEN goes toward the line, from the SIM node, the owner.
        line_open = nl.Envelope(nl.Type.OPEN, 9, 3, 11, 0, nl.Direction.LINE, 0, self.descriptor.encode() + b'grant')
        self.assertEqual(self.receive(self.gateway, line_open),
                         [nl.TransitEvent('refused', 9, 3, 'path')])
        self.sent.clear()
        self.assertEqual(self.receive(self.sim, line_open), [nl.TransitEvent('opened', 9, 3)])
        self.assertEqual(self.toward, nl.Direction.LINE)
        self.assertEqual(self.sent, [(self.gateway, replace(line_open, hops=1))])
        self.assertEqual(self.table.entries[9], nl.TransitEntry(3, self.gateway, self.sim, None, 11))
        # The line device end answers from the gateway node; its epoch is kept for a close.
        ack = self.frame(nl.Type.OPEN_ACK, epoch=23, direction=nl.Direction.CARD, payload=nl.OPEN_ACK.pack(1))
        self.sent.clear()
        self.assertEqual(self.receive(self.gateway, ack), [])
        self.assertEqual(self.sent, [(self.sim, replace(ack, hops=1))])
        self.assertEqual(self.table.entries[9].gateway_epoch, 23)
        self.sent.clear()
        self.table.channel_lost(self.sim, self.send)
        closes = {node: envelope for node, envelope in self.sent}
        self.assertEqual((closes[self.gateway].epoch, self.reason(closes[self.gateway])), (11, nl.CloseReason.CARD_LOST))
        self.assertEqual((closes[self.sim].epoch, self.reason(closes[self.sim])), (23, nl.CloseReason.LINE_LOST))
        # Before the line device end answered, the owner hears this node's epoch.
        self.receive(self.sim, line_open)
        self.sent.clear()
        self.table.channel_lost(self.gateway, self.send)
        self.assertEqual({node: envelope.epoch for node, envelope in self.sent}, {self.gateway: 11, self.sim: 40})

if __name__ == '__main__':
    unittest.main()
