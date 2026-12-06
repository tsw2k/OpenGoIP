"""Node Link phase 1: schema 44 upgrade, node identity, epochs, and the relay peer session."""

import asyncio
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import datetime, timezone
import sys
import unittest
from uuid import uuid4

import psycopg

from goipcontrol import native_sim_relay as relay_module
from goipcontrol import node_identity
from goipcontrol.database import Connection, migrate
from goipcontrol.native_sim_relay import NativeRelay, PhysicalStartup, Route, Session
from goipcontrol.node_link_session import CardSide, RelayPeerSession, delivery_mode
from goipcore import node_link as nl
from goipcore import sim_transport as wire

from test_foundation import PostgresCase


KEY = b'fixture-device-key'
GATEWAY_WIRE = 101
SIM_WIRE = 202
LOCAL_BANK_WIRE = 303
ATR = bytes.fromhex('3B9F96801FC78031A073BE21136743200718000001A5')
PEER = ('192.0.2.20', 38000)


def connection_row(db, transport):
    db.execute("INSERT INTO device_connections (service,transport,result,peer_ip,minute) "
               "VALUES ('sim',?, 'closed','192.0.2.1',date_trunc('minute',clock_timestamp()))", (transport,))


class NodeLinkSchemaTests(PostgresCase):
    def test_upgrade_keeps_rows_and_admits_node_link_transport(self):
        migrate(self.settings, target=43)
        with Connection(self.settings) as db:
            connection_row(db, 'tcp')
            with self.assertRaises(psycopg.errors.CheckViolation):
                connection_row(db, 'node_link')
        migrate(self.settings)
        with Connection(self.settings) as db:
            connection_row(db, 'node_link')
            rows = db.execute('SELECT transport FROM device_connections ORDER BY id').fetchall()
            self.assertEqual([row['transport'] for row in rows], ['tcp', 'node_link'])
            with self.assertRaises(psycopg.errors.CheckViolation):
                connection_row(db, 'udp_node_link')

    def test_node_identity_is_stable_and_epochs_only_grow(self):
        migrate(self.settings)
        first_node, first = node_identity.start_epoch(self.settings, 'sim-tcp-a', connect=Connection)
        second_node, second = node_identity.start_epoch(self.settings, 'sim-tcp-a', connect=Connection)
        self.assertEqual(first_node, second_node)
        self.assertGreater(second, first)
        with Connection(self.settings) as db:
            self.assertEqual(node_identity.node_id(db), first_node)
        with ThreadPoolExecutor(4) as pool:
            started = list(pool.map(lambda n: node_identity.start_epoch(self.settings, f'w{n}', connect=Connection),
                                    range(8)))
        epochs = [epoch for _, epoch in started]
        self.assertEqual(len(set(epochs)), 8)
        self.assertGreater(min(epochs), second)
        self.assertEqual({node for node, _ in started}, {first_node})

    def test_epoch_range_ends_at_u32(self):
        migrate(self.settings)
        with Connection(self.settings) as db:
            db.execute('ALTER TABLE node_link_epochs ALTER COLUMN epoch RESTART WITH 4294967295')
        _, last = node_identity.start_epoch(self.settings, 'sim-tcp-a', connect=Connection)
        self.assertEqual(last, nl.U32)
        with self.assertRaises(node_identity.EpochExhausted):
            node_identity.start_epoch(self.settings, 'sim-tcp-a', connect=Connection)
        with Connection(self.settings) as db:
            self.assertEqual(db.execute('SELECT count(*) AS n FROM node_link_epochs').fetchone()['n'], 1)
        with self.assertRaises(ValueError):
            node_identity.start_epoch(self.settings, '', connect=Connection)


class FakeWriter:
    def __init__(self):
        self.data = bytearray()
        self.closed = False

    @property
    def transport(self):
        return self

    def get_write_buffer_size(self):
        return 0

    def write(self, data):
        self.data.extend(data)

    def is_closing(self):
        return self.closed

    def close(self):
        self.closed = True

    def get_extra_info(self, name, default=None):
        return ('192.0.2.10', 38001) if name == 'peername' else default


@dataclass
class AckedSession(Session):
    acked: int = 0

    def tcp_acknowledged(self, end_offset):
        return self.acked >= end_offset


class Channel:
    def __init__(self, *, accept=True):
        self.sent = []
        self.accept = accept
        self.closing = False
        self.queued = 0
        self.peername = ('198.51.100.7', 47100)

    def submit(self, envelope):
        if self.accept:
            self.sent.append(nl.Envelope.decode(envelope.encode()))
        return self.accept

    def buffered(self):
        return self.queued

    def take(self):
        sent, self.sent = self.sent, []
        return sent


def local_session(cls, connection_id, wire_id, role, **extra):
    return cls(connection_id=connection_id, generation='g-' + connection_id, wire_id=wire_id, role=role,
               device_id='device-' + connection_id, ordinal=1, mode='tcp', cipher=b'', writer=FakeWriter(), **extra)


class RelayPeerSessionTests(unittest.TestCase):
    """The relay's own reset, ATR and GET RESPONSE code driven across two nodes."""

    def setUp(self):
        self.gateway_table, self.sim_table = nl.RouteTable(epoch=7), nl.RouteTable(epoch=3)
        self.descriptor = nl.RouteDescriptor(uuid4(), uuid4(), GATEWAY_WIRE, uuid4(), uuid4(), SIM_WIRE,
                                             nl.SourceKind.BANK)
        self.gateway_channel, self.sim_channel = Channel(), Channel()
        line_endpoint, sent = self.gateway_table.open(40, 1, self.descriptor, b'grant')
        card_endpoint, replies = self.sim_table.accept(sent[-1], nl.DeliveryMode.REPORTED)
        line_endpoint.opened(replies[-1])
        self.bank = RelayPeerSession.for_route(line_endpoint, self.gateway_channel, self.descriptor, device_id='remote')
        self.line = local_session(Session, 'line', GATEWAY_WIRE, wire.MODULE)
        self.local_bank = local_session(AckedSession, 'bank', LOCAL_BANK_WIRE, wire.BANK)
        self.card = CardSide(card_endpoint, self.local_bank, self.descriptor)
        self.relay = NativeRelay(None)
        self.route = Route('binding-1', 1, self.line, self.bank)

    def carry_to_card(self):
        delivered = []
        for envelope in self.gateway_channel.take():
            outcome = self.sim_table.dispatch(envelope)
            self.assertIn(outcome.action, ('deliver', 'control'), outcome)
            self.assertTrue(self.card.deliver(outcome))
            delivered.append(outcome.frame)
        return delivered

    def carry_to_line(self, envelopes):
        outcomes = [self.bank.receive(envelope) for envelope in envelopes]
        for outcome in outcomes:
            if outcome.reply is not None:
                self.gateway_channel.submit(outcome.reply)
        return outcomes

    def reasons(self):
        return [event[4] for event in self.relay.card_events]

    def test_reset_atr_and_get_response_repeat_across_nodes(self):
        reset = wire.SignedFrame.build(GATEWAY_WIRE, 50, wire.MODULE, 1, KEY)
        self.relay.send_reset(self.route, self.line, reset, PEER, PhysicalStartup(datetime.now(timezone.utc)),
                              False, False)
        self.assertTrue(self.bank.bank_reset_dispatched)
        delivered, = self.carry_to_card()
        self.assertEqual((delivered.command, delivered.digest), (50, reset.digest))
        on_bank = wire.SignedFrame.decode(bytes(self.local_bank.writer.data))
        self.assertEqual((on_bank.wire_id, on_bank.source_role, on_bank.digest, on_bank.sequence),
                         (LOCAL_BANK_WIRE, wire.MODULE, reset.digest, reset.sequence))

        atr = wire.SignedFrame.build(LOCAL_BANK_WIRE, 0, wire.BANK, 9, KEY, ATR)
        outcome, = self.carry_to_line(self.card.forward(atr))
        self.assertEqual(outcome.action, 'deliver')
        self.assertTrue(self.relay.forward_bank_atr(self.route, outcome.frame, PEER))
        on_line = wire.SignedFrame.decode(bytes(self.line.writer.data))
        self.assertEqual((on_line.wire_id, on_line.payload, on_line.digest), (GATEWAY_WIRE, ATR, atr.digest))
        self.assertEqual(self.route.startup.atr, ATR)

        card_request = wire.SignedFrame.build(GATEWAY_WIRE, 0, wire.MODULE, 2, KEY, b'\xa0\xc0\x00\x00\x16')
        self.assertTrue(self.bank.send(card_request.relay(self.bank.wire_id)))
        self.route.bank_card_end = self.bank.bytes_written
        self.carry_to_card()
        self.route.get_response_repeat_after, self.route.get_response_sequence = 0.0, -1
        asyncio.run(self.relay.repeat_get_response(self.route, self.line, card_request, PEER))
        self.assertEqual(self.reasons()[-1], 'card_get_response_tcp_pending')
        self.assertEqual(self.gateway_channel.sent, [])

        self.local_bank.acked = self.local_bank.bytes_written
        report = self.card.report()
        self.assertEqual(nl.read_delivered(report), (nl.DeliveryMode.REPORTED, self.bank.bytes_written))
        acknowledged, = self.carry_to_line([nl.Envelope.decode(report.encode())])
        self.assertEqual(acknowledged.action, 'acknowledged')
        self.assertIsNone(self.card.report())
        asyncio.run(self.relay.repeat_get_response(self.route, self.line, card_request, PEER))
        self.assertEqual(self.reasons()[-1], 'card_get_response_repeat_relay')
        repeat, = self.carry_to_card()
        self.assertEqual(repeat.encode(), card_request.relay(SIM_WIRE))

    def test_control_is_readdressed_for_the_local_device(self):
        self.assertTrue(self.bank.send(wire.ControlFrame(SIM_WIRE, 201).encode()))
        frame, = self.carry_to_card()
        self.assertEqual(wire.ControlFrame.decode(bytes(self.local_bank.writer.data)),
                         wire.ControlFrame(LOCAL_BANK_WIRE, 201))
        self.assertEqual(frame.command, 201)

    def test_peer_close_and_writer_close(self):
        self.carry_to_line([self.card.endpoint.close(nl.CloseReason.CARD_LOST)])
        self.assertTrue(self.bank.writer.is_closing())
        self.assertFalse(self.bank.send(wire.SignedFrame.build(GATEWAY_WIRE, 50, wire.MODULE, 1, KEY).relay(SIM_WIRE)))
        self.assertEqual(self.gateway_channel.sent, [])
        self.setUp()
        self.bank.writer.close()
        self.bank.writer.close()
        close, = self.gateway_channel.take()
        self.assertEqual(nl.read_reason(close)[0], nl.CloseReason.NORMAL)
        self.assertEqual(self.sim_table.dispatch(close).action, 'close')

    def test_full_channel_or_bad_frame_closes_the_route(self):
        self.gateway_channel.queued = relay_module.BUFFER_LIMIT
        self.assertFalse(self.bank.send(wire.SignedFrame.build(GATEWAY_WIRE, 50, wire.MODULE, 1, KEY).relay(SIM_WIRE)))
        self.assertEqual(nl.read_reason(self.gateway_channel.take()[0])[0], nl.CloseReason.NORMAL)
        self.setUp()
        bank_role = wire.SignedFrame.build(SIM_WIRE, 0, wire.BANK, 1, KEY, ATR).encode()
        self.assertFalse(self.bank.send(bank_role))
        self.assertEqual([e.type for e in self.gateway_channel.take()], [nl.Type.CLOSE])
        self.assertEqual(self.bank.bytes_written, 0)

    def test_session_surface(self):
        self.assertEqual((self.bank.role, self.bank.wire_id, self.bank.mode), (wire.BANK, SIM_WIRE, 'node_link'))
        self.assertEqual(self.bank.writer.get_extra_info('peername'), self.gateway_channel.peername)
        self.assertIsNone(self.bank.writer.get_extra_info('socket'))
        with self.assertRaises(RuntimeError):
            self.bank.write(b'x')
        self.assertIs(self.bank.tcp_acknowledged(1), False)

    def test_delivery_mode_follows_the_device_transport(self):
        udp = local_session(Session, 'udp-bank', LOCAL_BANK_WIRE, wire.BANK)
        udp.mode = 'udp_rc4'
        self.assertEqual(delivery_mode(udp), nl.DeliveryMode.UNKNOWN)
        expected = nl.DeliveryMode.REPORTED if sys.platform == 'linux' else nl.DeliveryMode.UNKNOWN
        self.assertEqual(delivery_mode(self.local_bank), expected)


if __name__ == '__main__':
    unittest.main()
