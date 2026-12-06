"""Offline Node Link codec and route endpoint checks (NODE_LINK_PROTOCOL_SPEC_EN.md)."""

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


if __name__ == '__main__':
    unittest.main()
