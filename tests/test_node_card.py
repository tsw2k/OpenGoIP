"""The card device end of a Python node (NL-30, NL-34 to NL-37), without sockets.

An owner end is played with the reference route table; the bank slot is a relay session
with a recording writer. `tests_postgres/test_node_card.py` runs the same code as a process
against a site agent.
"""

import asyncio
from dataclasses import replace
import json
from pathlib import Path
import sys
import time
import unittest
from unittest import mock
from uuid import UUID

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from goipcore import node_grant, sim_transport as wire
from goipcore.node_link import (CloseReason, DeliveryMode, Direction, ErrorCode, RouteDescriptor, RouteTable,
                                SourceKind, Type, read_delivered, read_reason)
from goipcontrol import native_sim_relay
from goipcontrol.native_sim_relay import NativeRelay, Session
from goipcontrol.node_card import GRANT_DRAIN_SECONDS, NodeRoutes


ROOT = Path(__file__).resolve().parents[1]
GATEWAY, SIM, TRANSIT, OTHER = (UUID(int=value) for value in (1, 2, 3, 4))
LINE_WIRE, BANK_WIRE = 401, 501
KEY = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
NOW = 1_800_000_000
ATR = bytes.fromhex('3b9f96801fc78031a073be21136743200718000001a5')


def keys():
    public = node_grant.public_bytes(KEY.public_key())
    return [node_grant.PublishedKey(node_grant.key_id(public), public, NOW - 3600, NOW + 3600)]


def descriptor(*, sim=SIM, transit=None):
    return RouteDescriptor(GATEWAY, UUID(int=11), LINE_WIRE, sim, UUID(int=12), BANK_WIRE, SourceKind.BANK, transit)


def grant(route, generation, item=None, *, ghsfvt_long=False, require_bank_atr=False, not_after=NOW + 600,
          line_leg=False):
    return node_grant.sign(KEY, item or descriptor(), route_id=route, generation=generation, issued_at=NOW - 10,
                           not_after=not_after, ghsfvt_long=ghsfvt_long, require_bank_atr=require_bank_atr,
                           line_leg=line_leg)


def line_frame(command, payload=b'', sequence=1):
    return wire.SignedFrame.build(LINE_WIRE, command, wire.MODULE, sequence, b'linepw', payload)


def bank_frame(command, payload=b'', sequence=1):
    return wire.SignedFrame.build(BANK_WIRE, command, wire.BANK, sequence, b'bankpw', payload)


class Transport:
    def __init__(self, writer):
        self.writer = writer

    def get_write_buffer_size(self):
        return 0

    def abort(self):
        self.writer.aborted = True
        self.writer.closing = True


class Writer:
    def __init__(self):
        self.data = bytearray()
        self.closing = False
        self.aborted = False
        self.transport = Transport(self)

    def write(self, data):
        self.data.extend(data)

    def is_closing(self):
        return self.closing

    def close(self):
        self.closing = True

    def get_extra_info(self, name, default=None):
        return ('127.0.0.1', 4000) if name == 'peername' else default


class Bank(Session):
    """A plain `tcp` bank slot whose TCP acknowledgement the test sets."""

    acknowledged_through = 0

    def tcp_acknowledged(self, end_offset):
        return self.acknowledged_through >= end_offset


def bank_session(connection='bank-1', wire_id=BANK_WIRE, role=wire.BANK, mode='tcp'):
    return Bank(connection, 'gen-bank', wire_id, role, 'bank-device', 1, mode, b'', Writer())


class Relay(NativeRelay):
    """The relay without its database."""

    def __init__(self):
        super().__init__(None)
        self.startup_atrs = []
        self.closed_slots = []

    def observe_startup_atr(self, session, raw):
        self.startup_atrs.append(raw)

    def close_bank_slot(self, session, peer, reason):
        self.closed_slots.append(reason)

    def close_line_session(self, session, peer, reason):
        pass

    def control_event(self, session, command, reason):
        pass


class Service:
    def __init__(self):
        self.sent = []
        self.accepting = True

    def submit(self, peer, envelope):
        self.sent.append((peer, envelope))
        return self.accepting


class CardEndCase(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.now = NOW
        self.monotonic = 1000.0
        self.relay = Relay()
        self.routes = NodeRoutes(SIM, 5, self.relay, clock=lambda: self.now)
        self.routes.legs.clock = lambda: self.monotonic
        self.service = Service()
        self.routes.service = self.service
        self.routes.keys = keys()
        self.bank = bank_session()
        self.relay.sessions[(wire.BANK, BANK_WIRE)] = self.bank
        self.logged = []
        patcher = mock.patch('goipcontrol.node_card.log', lambda event, **fields: self.logged.append((event, fields)))
        patcher.start()
        self.addCleanup(patcher.stop)

    def events(self, name):
        return [fields for event, fields in self.logged if event == name]

    def sent(self, kind=None):
        items = [envelope for _, envelope in self.service.sent]
        return items if kind is None else [envelope for envelope in items if envelope.type == kind]

    def open(self, route=9, generation=1, *, item=None, peer=GATEWAY, signed=None, **flags):
        """Send the owner's OPEN; the owner's endpoint, opened when the leg was accepted."""
        item = item or descriptor()
        signed = grant(route, generation, item, **flags) if signed is None else signed
        # The owner's own fencing is not under test: each OPEN comes from a fresh table.
        endpoint, envelopes = RouteTable(7).open(route, generation, item, signed)
        self.service.sent.clear()
        envelope = envelopes[-1]
        if peer != item.gateway_node:
            envelope = envelope.forwarded()
        self.routes.receive(peer, envelope)
        acks = self.sent(Type.OPEN_ACK)
        if acks:
            endpoint.opened(acks[-1])
        self.owner = endpoint
        return endpoint

    def send(self, *raw):
        self.service.sent.clear()
        for envelope in self.owner.send(*raw):
            self.routes.receive(GATEWAY, envelope)

    def forwarded(self):
        return [envelope.payload for envelope in self.sent(Type.FRAME)]

    def close_reasons(self):
        return [read_reason(envelope)[0] for envelope in self.sent() if envelope.type in (Type.CLOSE, Type.ERROR)]


class OpenTests(CardEndCase):
    def test_an_open_attaches_the_free_bank_slot_and_its_frames_cross_readdressed(self):
        self.open()
        ack = self.sent(Type.OPEN_ACK)[0]
        self.assertEqual(ack.direction, Direction.LINE)
        self.assertEqual(self.owner.delivery, DeliveryMode.REPORTED)
        self.assertEqual(self.events('leg_opened'), [{'route': 9, 'generation': 1, 'connection': 'bank-1'}])
        self.assertEqual(self.relay.card_events[-1][4], 'card_leg_opened')

        reset = line_frame(50)
        self.send(reset.encode(), wire.ControlFrame(LINE_WIRE, 90).encode())
        self.assertEqual(bytes(self.bank.writer.data),
                         reset.relay(BANK_WIRE) + wire.ControlFrame(BANK_WIRE, 90).encode())
        self.assertTrue(self.bank.bank_reset_dispatched)

    async def test_bank_frames_go_to_the_owner_addressed_to_its_line(self):
        self.open()
        self.send(line_frame(50).encode())
        atr = bank_frame(0, ATR)
        await self.relay.handle(self.bank, atr, ('127.0.0.1', 4000))
        self.assertEqual(self.forwarded(), [atr.relay(LINE_WIRE)])

    def test_an_open_over_another_path_or_for_another_node_is_refused(self):
        cases = (
            ({'peer': OTHER}, 'path'),
            ({'item': descriptor(transit=TRANSIT), 'peer': OTHER}, 'path'),
            ({'item': descriptor(sim=OTHER)}, 'not_sim_node'),
            ({'signed': grant(10, 1)}, 'route'),
        )
        for options, reason in cases:
            with self.subTest(reason=reason):
                self.logged.clear()
                self.open(**options)
                self.assertEqual(self.close_reasons(), [ErrorCode.GRANT_INVALID])
                self.assertEqual(self.events('leg_refused')[0]['reason'], reason)
                self.assertEqual(self.routes.legs.legs, {})
        self.routes.keys = None
        self.logged.clear()
        self.open()
        self.assertEqual(self.events('leg_refused')[0]['reason'], 'no_authority')

    def test_an_open_toward_the_line_is_no_card_leg(self):
        # A line leg (NL-31) goes to a line device end; this card device end takes none,
        # with a line leg's grant or with a card leg's.
        item = descriptor()
        for flags, error, reason in (({'line_leg': True}, ErrorCode.GRANT_INVALID, 'leg'),
                                     ({}, ErrorCode.ROLE_MISMATCH, None)):
            with self.subTest(flags=flags):
                self.logged.clear()
                _, envelopes = RouteTable(7).open(9, 1, item, grant(9, 1, item, **flags), toward=Direction.LINE)
                self.service.sent.clear()
                self.routes.receive(GATEWAY, envelopes[-1])
                self.assertEqual(self.close_reasons(), [error])
                self.assertEqual([event['reason'] for event in self.events('leg_refused')], [reason] if reason else [])
                self.assertEqual(self.routes.legs.legs, {})

    def test_an_open_through_the_transit_node_comes_one_hop_from_it(self):
        self.open(item=descriptor(transit=TRANSIT), peer=TRANSIT)
        self.assertEqual(len(self.sent(Type.OPEN_ACK)), 1)
        self.assertEqual(self.events('leg_refused'), [])

    def test_a_slot_that_is_gone_busy_or_closing_takes_no_leg(self):
        del self.relay.sessions[(wire.BANK, BANK_WIRE)]
        self.open()
        self.assertEqual(self.close_reasons(), [ErrorCode.UNKNOWN_ROUTE])
        self.relay.sessions[(wire.BANK, BANK_WIRE)] = self.bank
        self.relay.routes[self.bank.connection_id] = object()
        self.open(generation=2)
        self.assertEqual(self.close_reasons(), [ErrorCode.UNKNOWN_ROUTE])
        del self.relay.routes[self.bank.connection_id]
        self.bank.writer.closing = True
        self.open(generation=3)
        self.assertEqual(self.close_reasons(), [ErrorCode.UNKNOWN_ROUTE])
        self.bank.writer.closing = False
        self.open(generation=4)
        self.open(route=10, generation=1)
        self.assertEqual(self.close_reasons(), [ErrorCode.UNKNOWN_ROUTE], 'the slot already serves route 9')
        self.assertEqual(self.events('leg_refused'), [])

    def test_a_leg_holds_its_slot_against_a_local_route(self):
        self.open()
        line = bank_session('line-1', LINE_WIRE, wire.MODULE)
        line.writer = Writer()
        self.relay.sessions[(wire.MODULE, LINE_WIRE)] = line
        pair = {'id': 'binding', 'generation': 1, 'line_wire': LINE_WIRE, 'bank_wire': BANK_WIRE,
                'firmware': '', 'data_format': ''}
        with mock.patch.object(self.relay, 'candidates', return_value=[pair]), \
                mock.patch.object(self.relay, 'valid_pair', return_value=True), \
                mock.patch.object(self.relay, 'plan', return_value=None), \
                mock.patch.object(self.relay, 'resume', return_value=True):
            asyncio.run(self.relay.attach(line, 1))
        self.assertEqual(self.relay.routes, {})


class BankRuleTests(CardEndCase):
    async def test_a_keepalive_is_answered_here_and_forwarded(self):
        self.open()
        keepalive = bank_frame(1)
        self.assertTrue(self.relay.keepalive(self.bank, keepalive, ('127.0.0.1', 4000)))
        self.assertEqual(bytes(self.bank.writer.data), keepalive.encode())
        self.assertEqual(self.forwarded(), [keepalive.relay(LINE_WIRE)])
        self.assertIsNone(self.bank.discovery_task)

    async def test_a_startup_atr_stays_on_this_node(self):
        self.open()
        atr = bank_frame(0, ATR)
        await self.relay.handle(self.bank, atr, ('127.0.0.1', 4000))
        self.assertEqual(self.relay.startup_atrs, [ATR])
        self.assertEqual(self.forwarded(), [])
        # A reset that an earlier leg delivered counts for every later leg of the slot.
        self.send(line_frame(50).encode())
        self.routes.legs.forget(9, 'local', 'normal')
        self.open(generation=2)
        await self.relay.handle(self.bank, atr, ('127.0.0.1', 4000))
        self.assertEqual(self.forwarded(), [atr.relay(LINE_WIRE)])
        self.assertEqual(self.relay.startup_atrs, [ATR])

    async def test_plain_tcp_reader_hints_follow_the_exchange(self):
        self.open(ghsfvt_long=True)
        relay, bank = self.relay, self.bank
        self.assertTrue(relay.expects_bank_atr(bank))
        self.send(line_frame(50).encode())
        self.assertTrue(relay.expects_bank_atr(bank))
        await relay.handle(bank, bank_frame(0, ATR), None)
        self.assertFalse(relay.expects_bank_atr(bank))
        for to_card, from_card in ((b'\xff\x00\xff', b'\x00\xff'), (bytes.fromhex('a0a40000027f20'), b'\x9f\x16')):
            self.send(line_frame(0, to_card).encode())
            await relay.handle(bank, bank_frame(0, from_card), None)
        get_response = bytes.fromhex('a0c0000016')
        self.send(line_frame(0, get_response).encode())
        self.assertEqual(relay.bank_get_response_size(bank), 0x16 + 3)
        # A repeated GET RESPONSE leaves the size in force.
        self.send(line_frame(0, get_response, 2).encode())
        self.assertEqual(relay.bank_get_response_size(bank), 0x16 + 3)
        await relay.handle(bank, bank_frame(0, b'\xc0' + bytes(0x16) + b'\x90\x00'), None)
        self.assertIsNone(relay.bank_get_response_size(bank))
        # A new reset waits for the bank's ATR again.
        self.send(line_frame(50, sequence=3).encode())
        self.assertTrue(relay.expects_bank_atr(bank))

    async def test_a_required_atr_waits_for_a_valid_one(self):
        self.open(require_bank_atr=True)
        self.send(line_frame(50).encode())
        await self.relay.handle(self.bank, bank_frame(0, b'\x3b'), None)
        self.assertTrue(self.relay.expects_bank_atr(self.bank))
        await self.relay.handle(self.bank, bank_frame(0, ATR), None)
        self.assertFalse(self.relay.expects_bank_atr(self.bank))

    async def test_the_leg_closes_with_card_lost_when_the_slot_disconnects(self):
        self.open()
        self.service.sent.clear()
        await self.relay.disconnect(self.bank, ('127.0.0.1', 4000), 'bank_slot_disconnected')
        self.assertEqual(self.close_reasons(), [CloseReason.CARD_LOST])
        self.assertEqual(self.routes.legs.legs, {})
        self.assertEqual(self.relay.closed_slots, ['bank_slot_disconnected'])

    async def test_a_new_registration_of_the_slot_closes_the_leg_without_a_loss(self):
        self.open()
        self.service.sent.clear()
        await self.relay.register(bank_session('bank-2'))
        self.assertEqual(self.close_reasons(), [CloseReason.NORMAL])
        self.assertTrue(self.bank.writer.closing)
        self.assertEqual(self.routes.legs.legs, {})

    def test_card_lost_from_the_owner_closes_the_slot_and_normal_does_not(self):
        self.open()
        self.routes.receive(GATEWAY, self.owner.close(CloseReason.NORMAL))
        self.assertFalse(self.bank.writer.aborted)
        self.assertEqual(self.routes.legs.legs, {})
        self.open(generation=2)
        self.routes.receive(GATEWAY, self.owner.close(CloseReason.CARD_LOST))
        self.assertTrue(self.bank.writer.aborted)
        self.assertEqual(self.bank.disconnect_reason, 'card_leg_aborted')

    def test_a_slot_that_takes_no_more_closes_the_leg_with_card_lost(self):
        self.open()
        self.bank.writer.closing = True
        self.send(line_frame(50).encode())
        self.assertEqual(self.close_reasons(), [CloseReason.CARD_LOST])
        self.assertEqual(self.routes.legs.legs, {})

    def test_a_channel_that_takes_no_more_closes_the_leg(self):
        self.open()
        self.service.accepting = False
        self.relay.keepalive(self.bank, bank_frame(1), None)
        self.assertEqual(self.routes.legs.legs, {})

    def test_delivered_reports_what_the_bank_acknowledged(self):
        self.open()
        reset, command = line_frame(50), line_frame(0, b'\xff\x00\xff')
        self.send(reset.encode(), command.encode())
        self.assertEqual(self.sent(Type.DELIVERED), [])
        self.bank.acknowledged_through = len(reset.encode())
        self.routes.legs.report()
        self.assertEqual(read_delivered(self.sent(Type.DELIVERED)[-1]), (DeliveryMode.REPORTED, len(reset.encode())))
        self.bank.acknowledged_through = self.bank.bytes_written
        self.routes.legs.report()
        self.assertEqual(read_delivered(self.sent(Type.DELIVERED)[-1])[1], self.owner.bytes_written)
        count = len(self.sent(Type.DELIVERED))
        self.routes.legs.report()
        self.assertEqual(len(self.sent(Type.DELIVERED)), count, 'nothing new, no report')

    def test_an_expiring_slot_reports_before_it_goes(self):
        self.open()
        self.send(line_frame(50).encode())
        self.bank.acknowledged_through = self.bank.bytes_written
        self.service.sent.clear()
        self.relay.expire_tcp_socket(self.bank)
        self.assertEqual(len(self.sent(Type.DELIVERED)), 1)
        self.assertTrue(self.bank.writer.aborted)

    def test_a_lost_owner_channel_ends_its_legs_and_keeps_the_slot(self):
        self.open()
        self.service.sent.clear()
        self.routes.channel_lost(GATEWAY)
        self.assertEqual(self.routes.legs.legs, {})
        self.assertEqual(self.sent(), [])
        self.assertFalse(self.bank.writer.closing)
        self.open(generation=2)
        self.assertEqual(len(self.sent(Type.OPEN_ACK)), 1)


class GrantTests(CardEndCase):
    def renew(self, signed):
        self.service.sent.clear()
        self.routes.receive(GATEWAY, self.owner.renew(signed))

    def test_a_renewal_with_the_same_profile_replaces_the_grant(self):
        self.open()
        renewal = grant(9, 1, not_after=NOW + 1200)
        self.renew(renewal)
        self.assertEqual(self.events('grant_renewed'), [{'route': 9, 'generation': 1}])
        self.assertEqual(self.routes.legs.legs[9].grant, renewal)

    def test_a_renewal_that_changes_the_profile_or_has_expired_ends_the_leg(self):
        for generation, flags, code, reason in ((1, {'ghsfvt_long': True}, ErrorCode.GRANT_INVALID, 'grant_invalid'),
                                                (2, {'not_after': NOW - 1}, ErrorCode.GRANT_EXPIRED, 'grant_expired')):
            with self.subTest(reason=reason):
                self.logged.clear()
                self.open(generation=generation)
                self.renew(grant(9, generation, **flags))
                self.assertEqual(self.close_reasons(), [code])
                self.assertEqual(self.events('leg_ended')[0]['reason'], reason)
                self.assertEqual(self.routes.legs.legs, {})

    def test_a_revoked_key_ends_the_leg(self):
        self.open()
        self.routes.keys = []
        self.service.sent.clear()
        self.routes.legs.check_grants()
        self.assertEqual(self.close_reasons(), [CloseReason.GRANT_REVOKED])
        self.assertEqual(self.events('leg_ended')[0]['reason'], 'grant_revoked')

    def test_an_expired_grant_ends_an_idle_leg_at_once(self):
        self.open()
        self.routes.legs.check_grants()
        self.assertEqual(self.close_reasons(), [])
        self.now = NOW + 601
        self.routes.legs.check_grants()
        self.assertEqual(self.close_reasons(), [CloseReason.GRANT_EXPIRED])
        self.assertEqual(self.events('leg_draining'), [])

    async def test_an_expired_grant_lets_the_open_exchange_finish_and_starts_no_other(self):
        self.open()
        self.send(line_frame(50).encode())
        self.now = NOW + 601
        self.service.sent.clear()
        self.routes.legs.check_grants()
        self.assertEqual(self.events('leg_draining'), [{'route': 9, 'generation': 1}])
        self.assertEqual(self.close_reasons(), [])
        # A grant that seems valid again does not undo the draining (NL-28).
        self.now = NOW
        self.routes.legs.check_grants()
        self.assertEqual(len(self.events('leg_draining')), 1)
        # The ATR ends the reset's exchange, and with it the leg.
        await self.relay.handle(self.bank, bank_frame(0, ATR), None)
        self.assertEqual(self.close_reasons(), [CloseReason.GRANT_EXPIRED])
        self.assertEqual(self.forwarded(), [bank_frame(0, ATR).relay(LINE_WIRE)])

    def test_a_draining_leg_refuses_a_new_exchange_and_ends_at_its_deadline(self):
        self.open()
        self.send(line_frame(50).encode())
        self.now = NOW + 601
        self.routes.legs.check_grants()
        # A second reset would start a new exchange.
        data = bytes(self.bank.writer.data)
        self.send(line_frame(50, sequence=2).encode())
        self.assertEqual(self.close_reasons(), [CloseReason.GRANT_EXPIRED])
        self.assertEqual(bytes(self.bank.writer.data), data)

        self.now = NOW
        self.open(generation=2)
        self.send(line_frame(50).encode())
        self.now = NOW + 601
        self.routes.legs.check_grants()
        self.service.sent.clear()
        # The deadline holds although the grant seems valid again (NL-28).
        self.now = NOW
        self.monotonic += GRANT_DRAIN_SECONDS
        self.routes.legs.check_grants()
        self.assertEqual(self.close_reasons(), [CloseReason.GRANT_EXPIRED])


class LegRecordTests(CardEndCase):
    def records(self, kind=None):
        return [(item[1], item[2], item[3], item[4], item[6]) for item in self.routes.records.pending
                if kind is None or item[1] == kind]

    def closes(self):
        return [(generation, fields['by'], fields['reason'], fields['exchange_open'])
                for _, _, _, generation, fields in self.records('closed')]

    def test_a_leg_is_recorded_from_its_open_to_its_end(self):
        self.open()
        (kind, role, route, generation, opened), live = self.records()
        self.assertEqual((kind, role, route, generation), ('opened', 'card', 9, 1))
        self.assertEqual(opened, {'binding': None, 'peer': GATEWAY, 'descriptor': descriptor(),
                                  'device_id': 'bank-device', 'endpoint': 1, 'delivery': 'reported'})
        self.assertEqual(live, ('live', 'card', 9, 1, {'delivery': 'reported'}))
        self.routes.receive(GATEWAY, self.owner.close(CloseReason.NORMAL))
        (*_, closed), = self.records('closed')
        self.assertEqual(closed, {'by': 'remote', 'reason': 'normal', 'bank_lost': None, 'exchange_open': False,
                                  'observed': '', 'path': None})
        item = descriptor(transit=TRANSIT)
        self.open(generation=2, item=item, peer=TRANSIT)
        self.assertEqual(self.records('opened')[-1][4]['peer'], TRANSIT)

    async def test_every_end_of_a_leg_is_recorded_with_who_ended_it_and_why(self):
        self.open()
        await self.relay.disconnect(self.bank, ('127.0.0.1', 4000), 'bank_slot_disconnected')
        self.bank = bank_session('bank-2')
        await self.relay.register(self.bank)
        self.open(generation=2)
        await self.relay.register(bank_session('bank-3'))
        self.bank = self.relay.sessions[(wire.BANK, BANK_WIRE)]
        self.open(generation=3)
        self.routes.receive(GATEWAY, self.owner.close(CloseReason.CARD_LOST))
        self.bank = bank_session('bank-4')
        self.relay.sessions[(wire.BANK, BANK_WIRE)] = self.bank
        self.open(generation=4)
        self.routes.channel_lost(GATEWAY)
        self.open(generation=5)
        self.routes.keys = []
        self.routes.legs.check_grants()
        self.routes.keys = keys()
        self.open(generation=6)
        self.routes.receive(GATEWAY, self.owner.renew(grant(9, 6, ghsfvt_long=True)))
        self.open(generation=7)
        frame = self.owner.send(line_frame(50).encode())[0]
        self.routes.receive(GATEWAY, replace(frame, seq=frame.seq + 1))
        self.open(generation=8)
        self.bank.writer.closing = True
        self.send(line_frame(50).encode())
        # A bank frame that the owner's channel no longer takes.
        self.bank = bank_session('bank-5')
        self.relay.sessions[(wire.BANK, BANK_WIRE)] = self.bank
        self.open(generation=9)
        self.service.accepting = False
        self.relay.keepalive(self.bank, bank_frame(1), None)
        self.assertEqual(self.closes(), [(1, 'local', 'card_lost', False), (2, 'local', 'normal', False),
                                         (3, 'remote', 'card_lost', False), (4, 'channel', 'channel_lost', False),
                                         (5, 'local', 'grant_revoked', False),
                                         (6, 'local', 'error_grant_invalid', False),
                                         (7, 'local', 'error_sequence_gap', False), (8, 'local', 'card_lost', False),
                                         (9, 'local', 'card_lost', False)])

    def test_an_exchange_open_at_the_end_has_an_unknown_outcome(self):
        self.open()
        self.send(line_frame(50).encode())
        self.routes.channel_lost(GATEWAY)
        self.assertEqual(self.closes(), [(1, 'channel', 'channel_lost', True)])


class ListenerTests(unittest.TestCase):
    def test_the_listener_carries_a_legs_frames_as_a_local_routes(self):
        """The stored listener sessions with a route, played with a card leg instead: the same
        socket writes and relay calls, with no database round trip for card frames, and no
        authorization reset, which the owner end does for a leg."""
        sys.path.insert(0, str(ROOT / 'tools'))
        try:
            import listener_vectors as lv
        finally:
            sys.path.remove(str(ROOT / 'tools'))

        class LegRelay(lv.StubRelay):
            def physical_route(self, session):
                return None

            def leg_of(self, session):
                return self.route if self.scenario['route'] and session is self.registered else None

        document = json.loads((ROOT / 'agent' / 'vectors' / 'listener.json').read_text(encoding='utf-8'))
        scenarios = [item for item in document['sessions'] if item['route']]
        self.assertGreater(len(scenarios), 100)
        with mock.patch.object(lv, 'StubRelay', LegRelay):
            for scenario in scenarios:
                expected = [entry for entry in scenario['expect'] if entry[0] != 'authorization_reset']
                self.assertEqual(lv.session_run(scenario)['expect'], expected, scenario['name'])


class DispatchTests(CardEndCase):
    def test_this_node_still_forwards_the_routes_it_is_transit_node_for(self):
        item = RouteDescriptor(GATEWAY, UUID(int=11), LINE_WIRE, OTHER, UUID(int=12), BANK_WIRE, SourceKind.BANK, SIM)
        self.open(item=item, signed=grant(9, 1, item))
        self.assertEqual([peer for peer, _ in self.service.sent], [OTHER])
        self.assertEqual(self.routes.legs.legs, {})

    def test_an_envelope_of_an_unknown_route_gets_an_error(self):
        self.open()
        self.routes.legs.forget(9, 'local', 'normal')
        self.send(line_frame(50).encode())
        self.assertEqual(self.close_reasons(), [ErrorCode.UNKNOWN_ROUTE])


if __name__ == '__main__':
    unittest.main()
