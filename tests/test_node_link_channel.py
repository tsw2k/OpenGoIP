"""Node Link channels over real loopback sockets (NL-08, NL-12, NL-38).

Each node has its own loopback address, as each has its own tunnel address inside
WireGuard. A raw peer speaks the envelope protocol by hand to check the refusals.
"""

import asyncio
import itertools
import os
import unittest
from unittest import mock
from uuid import UUID

from goipcore import node_link as nl
from goipcontrol import node_link_channel as channel
from goipcontrol.node_link_channel import ChannelService, Peer, Settings


LOW = UUID('10000000-0000-0000-0000-000000000001')
HIGH = UUID('20000000-0000-0000-0000-000000000002')
OTHER = UUID('30000000-0000-0000-0000-000000000003')
FAST = dict(ping_interval=0.1, silence_limit=1.0, hello_timeout=1.0, redial=0.1)
NETWORKS = itertools.count(30)
# The raw peers of the running test, closed after it.
OPENED = []


class Routes:
    def __init__(self):
        self.received = []
        self.lost = []

    def receive(self, peer, envelope):
        self.received.append((peer, envelope))

    def channel_lost(self, peer):
        self.lost.append(peer)


class Raw:
    """A peer that speaks the envelope protocol by hand."""

    @classmethod
    async def connect(cls, source, target):
        raw = cls()
        raw.reader, raw.writer = await asyncio.open_connection(*target, local_addr=(source, 0))
        raw.buffer = nl.EnvelopeReader()
        raw.pending = []
        OPENED.append(raw)
        return raw

    def send(self, envelope):
        self.writer.write(envelope.encode())

    def send_bytes(self, data):
        self.writer.write(data)

    async def next(self, timeout=3.0, *, pings=False):
        """The next envelope, or None at end of stream; channel PINGs only with `pings`."""
        async with asyncio.timeout(timeout):
            while True:
                while not self.pending:
                    try:
                        data = await self.reader.read(65536)
                    except ConnectionResetError:
                        data = b''
                    if not data:
                        return None
                    self.pending.extend(self.buffer.feed(data))
                envelope = self.pending.pop(0)
                if pings or envelope.type != nl.Type.PING or envelope.route_id:
                    return envelope

    async def handshake(self, node):
        hello = await self.next()
        _, _, _, _, nonce = nl.read_hello(hello)
        self.nonce = os.urandom(16)
        self.send(nl.hello(node, nl.Reachability.NAT, self.nonce))
        self.send(nl.hello_ack(nl.VERSION, nonce))
        ack = await self.next()
        self.assert_ack(ack)
        return hello

    def assert_ack(self, ack):
        assert ack is not None and ack.type == nl.Type.HELLO_ACK, ack
        assert nl.read_hello_ack(ack)[2] == self.nonce

    def close(self):
        self.writer.close()
        self.writer.transport.abort()


async def until(predicate, timeout=5.0):
    async with asyncio.timeout(timeout):
        while not predicate():
            await asyncio.sleep(0.01)


class ChannelTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.base = next(NETWORKS)
        self.services = []

    def address(self, host):
        return f'127.35.{self.base}.{host}'

    async def service(self, node, host, listen=None, peers=(), routes=None, events=None, **timers):
        settings = Settings(node, self.address(host), listen, list(peers), **(timers or FAST))
        routes = routes or Routes()

        def log(event, **fields):
            if events is not None:
                events.append((event, fields))
        service = ChannelService(settings, routes, log=log)
        await service.start()
        self.services.append(service)
        return service, routes

    async def asyncTearDown(self):
        for service in self.services:
            await service.stop()
        while OPENED:
            OPENED.pop().close()
        await asyncio.sleep(0)

    async def test_a_nat_node_dials_a_public_node_and_the_channel_carries_route_envelopes(self):
        public_events, nat_events = [], []
        public, public_routes = await self.service(HIGH, 1, 7400, [Peer(LOW, self.address(2))], events=public_events)
        nat, nat_routes = await self.service(LOW, 2, None, [Peer(HIGH, self.address(1), 7400)], events=nat_events)
        await until(lambda: public.connected(LOW) and nat.connected(HIGH))
        self.assertEqual([(state.peer, state.outbound, state.up, state.active) for state in public.channels()],
                         [(LOW, False, True, True)])
        self.assertEqual([(state.peer, state.outbound, state.active) for state in nat.channels()], [(HIGH, True, True)])
        self.assertEqual(public_events, [('channel_up', {'peer': LOW})])
        frame = nl.Envelope(nl.Type.ERROR, 5, 1, 2, 0, nl.Direction.LINE, 0, nl.reason_payload(nl.ErrorCode.OVERLOAD))
        self.assertTrue(nat.submit(HIGH, frame))
        await until(lambda: public_routes.received)
        self.assertEqual(public_routes.received, [(LOW, frame)])
        # Both sides measure the channel with PING.
        await until(lambda: public.rtt(LOW) is not None and nat.rtt(HIGH) is not None)
        [(peer, rtt_us)] = nat.channel_report()
        self.assertEqual(peer, HIGH)
        self.assertLess(rtt_us, 1_000_000)
        self.assertFalse(public.submit(OTHER, frame))
        self.assertIsNone(public.rtt(OTHER))
        # The NAT node stops: the public node hears of the loss once.
        await nat.stop()
        await until(lambda: public_routes.lost)
        self.assertEqual(public_routes.lost, [LOW])
        event, fields = public_events[-1]
        self.assertEqual((event, fields['peer']), ('channel_down', LOW))
        self.assertIn(fields['reason'], ('peer_closed', 'tcp_peer_reset'))
        self.assertEqual(nat.closed[-1], channel.Closed(HIGH, True, 'stopped', True))
        self.assertEqual(nat_routes.lost, [HIGH])

    async def test_two_public_nodes_keep_the_channel_dialled_by_the_lower_node(self):
        low, low_routes = await self.service(LOW, 1, 7400)
        high, high_routes = await self.service(HIGH, 2, 7400)
        # Both dial at once, so that two channels come up.
        low.set_peers([Peer(HIGH, self.address(2), 7400)])
        high.set_peers([Peer(LOW, self.address(1), 7400)])
        await until(lambda: len(low.open) == 1 and len(high.open) == 1 and low.connected(HIGH)
                    and high.connected(LOW))
        await asyncio.sleep(0.5)
        [kept_low] = low.channels()
        [kept_high] = high.channels()
        self.assertTrue(kept_low.outbound and kept_low.active and kept_low.up)
        self.assertFalse(kept_high.outbound)
        self.assertTrue(kept_high.active)
        # Whichever channel came up second was closed as a duplicate, and no route heard of it.
        self.assertEqual(low_routes.lost + high_routes.lost, [])
        reasons = [closed.reason for closed in list(low.closed) + list(high.closed)]
        self.assertTrue(all(reason == 'duplicate_channel' for reason in reasons), reasons)
        frame = nl.Envelope(nl.Type.ERROR, 5, 1, 2, 0, nl.Direction.LINE, 0, nl.reason_payload(nl.ErrorCode.OVERLOAD))
        self.assertTrue(high.submit(LOW, frame))
        await until(lambda: low_routes.received)

    async def test_the_same_dialer_keeps_its_newer_channel(self):
        events = []
        public, routes = await self.service(HIGH, 1, 7400, [Peer(LOW, self.address(2))], events=events)
        first = await Raw.connect(self.address(2), (self.address(1), 7400))
        await first.handshake(LOW)
        second = await Raw.connect(self.address(2), (self.address(1), 7400))
        await second.handshake(LOW)
        # The older channel gets CLOSE(duplicate_channel); the newer one carries the routes.
        close = await first.next()
        self.assertEqual((close.type, nl.read_reason(close)[0]), (nl.Type.CLOSE, nl.CloseReason.DUPLICATE_CHANNEL))
        await until(lambda: len(public.open) == 2)
        [older, newer] = public.channels()
        self.assertEqual((older.active, newer.active), (False, True))
        first.send(nl.Envelope(nl.Type.CLOSE, payload=nl.reason_payload(nl.CloseReason.DUPLICATE_CHANNEL)))
        await until(lambda: len(public.open) == 1)
        self.assertEqual(public.closed[-1], channel.Closed(LOW, False, 'duplicate_channel', False))
        self.assertEqual(routes.lost, [])
        self.assertEqual([event for event, _ in events], ['channel_up'])
        first.close()
        second.close()

    async def test_a_losing_duplicate_drains_until_its_peer_closes_it_or_the_hello_timeout(self):
        public, routes = await self.service(HIGH, 1, 7400, [Peer(LOW, self.address(2))], ping_interval=0.1,
                                            silence_limit=5.0, hello_timeout=0.5, redial=0.1)
        kept = await Raw.connect(self.address(2), (self.address(1), 7400))
        await kept.handshake(LOW)
        # A channel this node dials loses to the one LOW dialled, since LOW < HIGH.
        self.assertTrue(public.keeps(channel.Channel(9, LOW, False, None, None),
                                     channel.Channel(8, LOW, True, None, None)))
        self.assertFalse(public.keeps(channel.Channel(9, LOW, True, None, None),
                                      channel.Channel(8, LOW, False, None, None)))
        drained = await Raw.connect(self.address(2), (self.address(1), 7400))
        await until(lambda: len(public.open) == 2)
        # As if this node had dialled it.
        public.open[max(public.open)].outbound = True
        await drained.handshake(LOW)
        close = await drained.next()
        self.assertEqual(nl.read_reason(close)[0], nl.CloseReason.DUPLICATE_CHANNEL)
        # Envelopes on the losing channel are still delivered while it drains.
        frame = nl.Envelope(nl.Type.ERROR, 5, 1, 2, 0, nl.Direction.LINE, 0, nl.reason_payload(nl.ErrorCode.OVERLOAD))
        drained.send(frame)
        await until(lambda: routes.received)
        self.assertEqual(routes.received, [(LOW, frame)])
        await until(lambda: len(public.open) == 1, timeout=3)
        self.assertEqual(public.closed[-1].reason, 'duplicate_channel')
        self.assertTrue(public.connected(LOW))
        kept.close()
        drained.close()

    async def test_an_inbound_channel_from_an_address_no_peer_owns_is_refused(self):
        public, _ = await self.service(HIGH, 1, 7400, [Peer(LOW, self.address(2))])
        stranger = await Raw.connect(self.address(3), (self.address(1), 7400))
        self.assertIsNone(await stranger.next())
        self.assertEqual(public.open, {})

    async def test_a_peer_holds_at_most_four_channels(self):
        public, _ = await self.service(HIGH, 1, 7400, [Peer(LOW, self.address(2))])
        raws = [await Raw.connect(self.address(2), (self.address(1), 7400)) for _ in range(4)]
        for raw in raws:
            self.assertEqual((await raw.next()).type, nl.Type.HELLO)
        fifth = await Raw.connect(self.address(2), (self.address(1), 7400))
        self.assertIsNone(await fifth.next())
        self.assertEqual(len(public.open), 4)
        for raw in raws:
            raw.close()

    async def test_a_hello_from_another_node_ends_the_channel_without_a_reply(self):
        public, _ = await self.service(HIGH, 1, 7400, [Peer(LOW, self.address(2))])
        raw = await Raw.connect(self.address(2), (self.address(1), 7400))
        hello = await raw.next()
        self.assertEqual(nl.read_hello(hello)[:3], (HIGH, nl.Reachability.PUBLIC, (1, 1)))
        raw.send(nl.hello(OTHER, nl.Reachability.NAT, bytes(16)))
        self.assertIsNone(await raw.next())
        self.assertEqual(public.closed[-1], channel.Closed(LOW, False, 'unknown_node', False))

    async def test_protocol_violations_get_a_channel_error_and_close(self):
        public, _ = await self.service(HIGH, 1, 7400, [Peer(LOW, self.address(2))])
        unsupported = nl.Envelope(nl.Type.HELLO, payload=nl.HELLO.pack(LOW.bytes, 0, 2, 3, 0, bytes(16)))
        ping = nl.Envelope(nl.Type.PING, payload=bytes(8))
        cases = (
            ('unsupported_version', [unsupported], nl.ErrorCode.UNSUPPORTED_VERSION),
            ('malformed', [ping], nl.ErrorCode.MALFORMED),
            ('malformed', [nl.hello(LOW, 0, bytes(16)), nl.hello(LOW, 0, bytes(16))], nl.ErrorCode.MALFORMED),
            ('malformed', [nl.hello_ack(1, bytes(16))], nl.ErrorCode.MALFORMED),
            ('malformed', [b'GARBAGE-NOT-A-NODE-LINK-ENVELOPE'], nl.ErrorCode.MALFORMED),
        )
        for reason, sends, code in cases:
            with self.subTest(reason=reason, sends=sends):
                raw = await Raw.connect(self.address(2), (self.address(1), 7400))
                self.assertEqual((await raw.next()).type, nl.Type.HELLO)
                for item in sends:
                    raw.send_bytes(item if isinstance(item, bytes) else item.encode())
                replies = []
                while (reply := await raw.next()) is not None:
                    replies.append(reply)
                errors = [reply for reply in replies if reply.type == nl.Type.ERROR]
                self.assertEqual([(error.route_id, nl.read_reason(error)[0]) for error in errors], [(0, code)])
                await until(lambda: not public.open)
                self.assertEqual(public.closed[-1].reason, reason)

    async def test_a_hello_after_the_handshake_is_malformed(self):
        public, routes = await self.service(HIGH, 1, 7400, [Peer(LOW, self.address(2))])
        raw = await Raw.connect(self.address(2), (self.address(1), 7400))
        await raw.handshake(LOW)
        raw.send(nl.hello(LOW, 0, bytes(16)))
        error = await raw.next()
        self.assertEqual(nl.read_reason(error)[0], nl.ErrorCode.MALFORMED)
        self.assertIsNone(await raw.next())
        await until(lambda: routes.lost)
        self.assertEqual(public.closed[-1], channel.Closed(LOW, False, 'malformed', True))

    async def test_ping_close_and_error_on_an_up_channel(self):
        public, routes = await self.service(HIGH, 1, 7400, [Peer(LOW, self.address(2))])
        for kind, reason in ((nl.Type.CLOSE, 'closed_by_peer'), (nl.Type.ERROR, 'error_from_peer')):
            raw = await Raw.connect(self.address(2), (self.address(1), 7400))
            await raw.handshake(LOW)
            ping = nl.Envelope(nl.Type.PING, payload=nl.TIMESTAMP.pack(123456789))
            raw.send(ping)
            pong = await raw.next()
            while pong.type == nl.Type.PING:
                pong = await raw.next()
            self.assertEqual((pong.type, pong.payload), (nl.Type.PONG, ping.payload))
            # A route PING is the routes' business.
            route_ping = nl.Envelope(nl.Type.PING, 7, 1, 1, 0, nl.Direction.CARD, 0, ping.payload)
            raw.send(route_ping)
            await until(lambda: routes.received)
            self.assertEqual(routes.received.pop(), (LOW, route_ping))
            # CLOSE(9) is duplicate_channel, ERROR(9) is malformed: only the CLOSE retires it.
            raw.send(nl.Envelope(kind, payload=nl.reason_payload(9)))
            await until(lambda: not public.open)
            self.assertEqual(public.closed[-1].reason, 'duplicate_channel' if kind == nl.Type.CLOSE else reason)
            raw.close()
            raw = await Raw.connect(self.address(2), (self.address(1), 7400))
            await raw.handshake(LOW)
            raw.send(nl.Envelope(kind, payload=nl.reason_payload(1)))
            self.assertIsNone(await raw.next())
            await until(lambda: not public.open)
            self.assertEqual(public.closed[-1], channel.Closed(LOW, False, reason, True))
        self.assertEqual(routes.lost, [LOW] * 4)

    async def test_a_silent_peer_is_pinged_and_then_closed(self):
        public, routes = await self.service(HIGH, 1, 7400, [Peer(LOW, self.address(2))], ping_interval=0.1,
                                            silence_limit=0.6, hello_timeout=0.5, redial=0.1)
        raw = await Raw.connect(self.address(2), (self.address(1), 7400))
        await raw.handshake(LOW)
        pings = 0
        while (envelope := await raw.next(pings=True)) is not None:
            self.assertEqual(envelope.type, nl.Type.PING)
            pings += 1
            self.assertLess(pings, 30, 'the silent peer was never closed')
        self.assertGreaterEqual(pings, 3)
        self.assertEqual(public.closed[-1], channel.Closed(LOW, False, 'silent', True))
        self.assertEqual(routes.lost, [LOW])
        # A peer that never finishes the handshake is closed after the hello timeout.
        raw = await Raw.connect(self.address(2), (self.address(1), 7400))
        self.assertEqual((await raw.next()).type, nl.Type.HELLO)
        self.assertIsNone(await raw.next())
        self.assertEqual(public.closed[-1], channel.Closed(LOW, False, 'hello_timeout', False))

    async def test_the_peer_list_changes_while_the_channels_run(self):
        events = []
        public, public_routes = await self.service(HIGH, 1, 7400, [Peer(LOW, self.address(2))])
        # The NAT node first has the wrong port: nothing listens there.
        nat, nat_routes = await self.service(LOW, 2, None, [Peer(HIGH, self.address(1), 7401)], events=events)
        await asyncio.sleep(0.3)
        self.assertFalse(nat.connected(HIGH))
        changes = nat.set_peers([Peer(HIGH, self.address(1), 7400)])
        self.assertEqual(changes, channel.PeerChanges(changed=[Peer(HIGH, self.address(1), 7400)]))
        await until(lambda: nat.connected(HIGH) and public.connected(LOW))
        # A listen port change keeps the open channel.
        changes = nat.set_peers([Peer(HIGH, self.address(1), 7402)])
        self.assertEqual(changes.changed, [Peer(HIGH, self.address(1), 7402)])
        await asyncio.sleep(0.3)
        self.assertTrue(nat.connected(HIGH))
        self.assertEqual(nat_routes.lost, [])
        # The same list again changes nothing.
        self.assertEqual(nat.set_peers([Peer(HIGH, self.address(1), 7402)]), channel.PeerChanges())
        # The public node drops the NAT node: its channel closes, and the NAT node redials in vain.
        changes = public.set_peers([Peer(OTHER, self.address(3))])
        self.assertEqual(changes, channel.PeerChanges(added=[Peer(OTHER, self.address(3))],
                                                       removed=[Peer(LOW, self.address(2))]))
        await until(lambda: public_routes.lost and nat_routes.lost)
        self.assertEqual(public.closed[-1], channel.Closed(LOW, False, 'peer_removed', True))
        self.assertEqual((events[-1][0], events[-1][1]['peer']), ('channel_down', HIGH))
        # An address change closes the channels from the old address.
        public.set_peers([Peer(LOW, self.address(2))])
        nat.set_peers([Peer(HIGH, self.address(1), 7400)])
        await until(lambda: nat.connected(HIGH) and public.connected(LOW))
        public.set_peers([Peer(LOW, self.address(4))])
        await until(lambda: not public.open)
        self.assertEqual(public.closed[-1].reason, 'peer_changed')

    async def test_a_peer_removed_while_its_dial_is_under_way_gets_no_channel(self):
        public, public_routes = await self.service(HIGH, 1, 7400, [Peer(LOW, self.address(2))])
        gate, dialling = asyncio.Event(), asyncio.Event()
        connect = asyncio.open_connection

        async def held(*args, **kwargs):
            dialling.set()
            await gate.wait()
            return await connect(*args, **kwargs)
        with mock.patch.object(channel.asyncio, 'open_connection', held):
            nat, nat_routes = await self.service(LOW, 2, None, [Peer(HIGH, self.address(1), 7400)])
            await until(dialling.is_set)
            nat.set_peers([])
            gate.set()
            await until(lambda: nat.closed)
        self.assertEqual(nat.closed[-1], channel.Closed(HIGH, True, 'peer_removed', False))
        await asyncio.sleep(0.3)
        self.assertEqual((nat.open, nat_routes.lost, public_routes.received), ({}, [], []))
        self.assertFalse(public.connected(LOW))

    async def test_an_invalid_peer_list_is_refused_and_changes_nothing(self):
        node, _ = await self.service(HIGH, 1, None, [Peer(LOW, self.address(2))])
        for peers in ([Peer(HIGH, self.address(3))],
                      [Peer(LOW, self.address(1))],
                      [Peer(LOW, self.address(2)), Peer(OTHER, self.address(2))],
                      [Peer(LOW, self.address(2)), Peer(LOW, self.address(3))],
                      [Peer(LOW, '0.0.0.0')],
                      [Peer(LOW, self.address(2), 0)],
                      [Peer(UUID(int=0), self.address(2))]):
            with self.subTest(peers=peers):
                with self.assertRaises(ValueError):
                    node.set_peers(peers)
                self.assertEqual(node.peers, [Peer(LOW, self.address(2))])
        for settings in (Settings(UUID(int=0), self.address(1)),
                         Settings(HIGH, '0.0.0.0'),
                         Settings(HIGH, self.address(1), 0),
                         Settings(HIGH, self.address(1), ping_interval=30.0),
                         Settings(HIGH, self.address(1), redial=0.0),
                         Settings(HIGH, self.address(1), hello_timeout=0.0)):
            with self.subTest(settings=settings):
                with self.assertRaises(ValueError):
                    ChannelService(settings, Routes())

    def test_a_peers_name_in_relay_events_is_its_tunnel_address_and_listen_port(self):
        node = ChannelService(Settings(HIGH, self.address(1), None, [Peer(LOW, self.address(2), 7400),
                                                                     Peer(OTHER, self.address(3))]), Routes())
        self.assertEqual(node.peername(LOW), (self.address(2), 7400))
        self.assertEqual(node.peername(OTHER), (self.address(3), 0))
        self.assertEqual(node.peername(UUID(int=9)), ('0.0.0.0', 0))

    async def test_a_channel_holding_too_many_unsent_bytes_refuses_more(self):
        public, _ = await self.service(HIGH, 1, 7400, [Peer(LOW, self.address(2))])
        raw = await Raw.connect(self.address(2), (self.address(1), 7400))
        await raw.handshake(LOW)
        await until(lambda: public.connected(LOW))
        # The raw peer reads nothing more, so the kernel buffers fill and then the channel's.
        frame = nl.Envelope(nl.Type.FRAME, 5, 1, 2, 1, nl.Direction.LINE, 0, bytes(4096))
        with mock.patch.object(channel, 'BUFFER_LIMIT', 64 * 1024):
            for count in range(20000):
                if not public.submit(LOW, frame):
                    break
                if count % 64 == 0:
                    await asyncio.sleep(0)
            else:
                self.fail('the channel took every envelope')
            [state] = public.channels()
            buffered = public.open[max(public.open)].buffered()
            self.assertGreater(buffered, 64 * 1024)
            self.assertLess(buffered, 64 * 1024 + 2 * len(frame.encode()))
        self.assertTrue(state.active)
        raw.close()


if __name__ == '__main__':
    unittest.main()
