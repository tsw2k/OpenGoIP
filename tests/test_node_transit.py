"""The Python transit node's control plane client and grant check, offline (NL-10, NL-17, NL-27).

The authority is a scripted HTTP/1.1 server on a loopback address; the client calls it
from its own loopback address, as a node calls from its tunnel address.
"""

import asyncio
import base64
from ipaddress import IPv4Address
import json
import os
import tempfile
import time
import unittest
from unittest import mock
from uuid import UUID, uuid4

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from goipcore import node_grant
from goipcore import node_link as nl
from goipcore import node_wireguard
from goipcontrol import node_transit
from goipcontrol.node_link_channel import PeerChanges, Peer
from goipcontrol.node_transit import AuthorityClient, Invalid, Refused, TransitRoutes, Unreachable, parse_reply


NODE = UUID('33333333-3333-3333-3333-333333333333')
GATEWAY = UUID('11111111-1111-1111-1111-111111111111')
SIM = UUID('22222222-2222-2222-2222-222222222222')
SOURCE, AUTHORITY = '127.37.0.1', '127.37.0.9'
WG_OWN, WG_SIM, WG_NEXT, WG_AUTHORITY = (base64.b64encode(bytes([byte]) * 32).decode() for byte in (3, 2, 4, 5))


def reply(status, body):
    data = body if isinstance(body, bytes) else json.dumps(body).encode()
    return (f'HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {len(data)}\r\n'
            f'Connection: close\r\n\r\n').encode() + data


class FakeAuthority:
    """Answers each request with `answer(method, path, body)`: (status, JSON value) or raw bytes."""

    def __init__(self, answer):
        self.answer = answer
        self.requests = []

    async def start(self):
        self.server = await asyncio.start_server(self.handle, AUTHORITY, 0)
        self.port = self.server.sockets[0].getsockname()[1]
        return self

    async def handle(self, reader, writer):
        head = await reader.readuntil(b'\r\n\r\n')
        lines = head.decode().split('\r\n')
        method, path, _ = lines[0].split(' ')
        headers = dict(line.split(': ', 1) for line in lines[1:] if line)
        body = await reader.readexactly(int(headers.get('Content-Length', 0)))
        value = json.loads(body) if body else None
        self.requests.append((writer.get_extra_info('peername')[0], method, path, headers, value))
        answer = self.answer(method, path, value)
        writer.write(answer if isinstance(answer, bytes) else reply(*answer))
        await writer.drain()
        writer.close()

    async def stop(self):
        self.server.close()
        await self.server.wait_closed()


def signing_key():
    key = Ed25519PrivateKey.generate()
    public = node_grant.public_bytes(key.public_key())
    now = int(time.time())
    return key, node_grant.PublishedKey(node_grant.key_id(public), public, now - 60, now + 3600)


def published(key):
    return {'key_id': key.key_id.hex(), 'public_key': key.public_key.hex(), 'not_before': key.not_before,
            'not_after': key.not_after}


class ReplyTests(unittest.TestCase):
    def test_a_reply_is_a_status_and_a_json_object(self):
        self.assertEqual(parse_reply(reply(200, {'epoch': 3})), (200, {'epoch': 3}))
        self.assertEqual(parse_reply(reply(409, {'error': 'stale'}) + b'trailing'), (409, {'error': 'stale'}))
        self.assertEqual(parse_reply(b'HTTP/1.0 200 OK\r\n\r\n{}'), (200, {}))
        for raw, reason in ((b'HTTP/1.1 200 OK\r\nContent-Length: 2\r\n{}', 'no header end'),
                            (b'SIP/2.0 200 OK\r\n\r\n{}', 'status'),
                            (b'HTTP/1.1 OK\r\n\r\n{}', 'status'),
                            (b'HTTP/1.1 200 OK\r\nbroken\r\n\r\n{}', 'header line'),
                            (b'HTTP/1.1 200 OK\r\nContent-Length: x\r\n\r\n{}', 'content-length'),
                            (b'HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n{}', 'transfer-encoding'),
                            (b'HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\n{}', 'short body'),
                            (b'HTTP/1.1 200 OK\r\n\r\nnot json', 'body is not JSON'),
                            (b'HTTP/1.1 200 OK\r\n\r\n[1]', 'body is not a JSON object'),
                            (b'HTTP/1.1 200 OK\xff\r\n\r\n{}', 'header is not text')):
            with self.subTest(raw=raw):
                with self.assertRaises(Invalid) as caught:
                    parse_reply(raw)
                self.assertEqual(str(caught.exception), f'invalid reply: {reason}')


class ClientTests(unittest.IsolatedAsyncioTestCase):
    async def authority(self, answer):
        fake = await FakeAuthority(answer).start()
        self.addAsyncCleanup(fake.stop)
        return fake, AuthorityClient(AUTHORITY, fake.port, SOURCE, NODE)

    async def test_the_client_calls_the_authority_from_its_tunnel_address(self):
        key = signing_key()[1]

        def answer(method, path, body):
            if path.endswith('/grant-keys'):
                return 200, {'keys': [published(key)]}
            if path.endswith('/peers'):
                return 200, {'peers': [{'node': str(GATEWAY), 'address': '127.9.0.1', 'port': None,
                                        'wg_endpoint': None, 'wg_public_key': None},
                                       {'node': str(SIM), 'address': '127.9.0.2', 'port': 7400,
                                        'wg_public_key': WG_SIM, 'wg_endpoint': 'sim.example.net:51820',
                                        'wg_next_key': WG_NEXT, 'wg_switch_at': 2_000_000_000}],
                             'wg_public_key': WG_OWN, 'wg_next_key': None, 'wg_switch_at': None}
            return 200, {'epoch': 4}
        fake, client = await self.authority(answer)
        await client.register(4, 7400)
        await client.heartbeat(4, [(GATEWAY, 1500), (SIM, 60_000_000)])
        self.assertEqual(await client.grant_keys(), [key])
        listed = await client.peers()
        self.assertEqual([item.peer for item in listed.peers], [Peer(GATEWAY, '127.9.0.1'), Peer(SIM, '127.9.0.2', 7400)])
        keys = node_wireguard.Keys(base64.b64decode(WG_SIM), node_wireguard.Switch(base64.b64decode(WG_NEXT),
                                                                                    2_000_000_000))
        self.assertEqual([item.wireguard for item in listed.peers],
                         [None, node_wireguard.WireGuard(keys, 'sim.example.net:51820')])
        self.assertEqual(listed.own, node_wireguard.Keys(base64.b64decode(WG_OWN)))
        prefix = f'/node-link/v1/nodes/{NODE}'
        self.assertEqual([(source, method, path, body) for source, method, path, _, body in fake.requests], [
            (SOURCE, 'POST', f'{prefix}/register', {'epoch': 4, 'listen_port': 7400, 'features': 0}),
            (SOURCE, 'POST', f'{prefix}/heartbeat', {'epoch': 4, 'channels': [
                {'node': str(GATEWAY), 'rtt_us': 1500}, {'node': str(SIM), 'rtt_us': 60_000_000}]}),
            (SOURCE, 'GET', '/node-link/v1/grant-keys', None),
            (SOURCE, 'GET', f'{prefix}/peers', None)])
        headers = fake.requests[0][3]
        self.assertEqual((headers['Content-Type'], headers['Connection']), ('application/json', 'close'))
        self.assertNotIn('Content-Type', fake.requests[2][3])
        # A heartbeat reports at most 256 channels.
        await client.heartbeat(4, [(uuid4(), 1)] * 300)
        self.assertEqual(len(fake.requests[-1][4]['channels']), 256)

    async def test_refusals_and_replies_the_client_cannot_use(self):
        answers = {}
        fake, client = await self.authority(lambda method, path, body: answers[path.rsplit('/', 1)[1]])
        answers['register'] = (409, {'error': 'Epoch 3 is older than the registered epoch 4'})
        with self.assertRaises(Refused) as caught:
            await client.register(3, None)
        self.assertEqual((caught.exception.status, str(caught.exception)),
                         (409, 'refused 409: Epoch 3 is older than the registered epoch 4'))
        answers['heartbeat'] = (500, {'error': 7})
        with self.assertRaises(Refused) as caught:
            await client.heartbeat(3, [])
        self.assertEqual(caught.exception.message, '')
        key = signing_key()[1]
        bad_keys = ({'keys': {}}, {'keys': [1]}, {'keys': [dict(published(key), key_id='00' * 8)]},
                    {'keys': [dict(published(key), not_after='soon')]}, {'keys': [dict(published(key), key_id='zz')]},
                    {})
        for body in bad_keys:
            with self.subTest(keys=body):
                answers['grant-keys'] = (200, body)
                with self.assertRaises(Invalid):
                    await client.grant_keys()
        good = {'node': str(GATEWAY), 'address': '127.9.0.1', 'port': 7400}
        for item in (dict(good, node='x'), dict(good, address='::1'), dict(good, address='300.1.1.1'),
                     dict(good, port=0), dict(good, port='7400'), dict(good, port=True), {'node': str(GATEWAY)},
                     dict(good, node=None), dict(good, wg_public_key='AQID'),
                     dict(good, wg_endpoint='peer.example.net:51820'),
                     dict(good, wg_public_key=WG_SIM, wg_endpoint='peer.example.net'),
                     dict(good, wg_public_key=WG_SIM, wg_next_key=WG_SIM, wg_switch_at=1),
                     dict(good, wg_public_key=WG_SIM, wg_next_key=WG_NEXT),
                     dict(good, wg_next_key=WG_NEXT, wg_switch_at=1)):
            with self.subTest(peer=item):
                answers['peers'] = (200, {'peers': [item]})
                with self.assertRaises(Invalid):
                    await client.peers()
        answers['peers'] = (200, {'peers': [], 'wg_public_key': 'AQID'})
        with self.assertRaises(Invalid):
            await client.peers()
        answers['peers'] = b'HTTP/1.1 200 OK\r\nContent-Length: 1000\r\n\r\n{}'
        with self.assertRaises(Invalid):
            await client.peers()
        answers['peers'] = reply(200, b' ' * node_transit.MAX_REPLY + b'{}')
        with self.assertRaises(Invalid) as caught:
            await client.peers()
        self.assertEqual(str(caught.exception), 'invalid reply: reply too long')

    async def test_leg_records_go_to_the_authority_and_its_reply_is_checked(self):
        answers = []
        fake, client = await self.authority(lambda method, path, body: answers.pop(0))
        legs = [{'role': 'owner', 'route_id': 9}, {'role': 'card', 'route_id': 10}]
        answers.append((200, {'accepted': 1, 'refused': [{'index': 1, 'error': 'not the card end'}]}))
        self.assertEqual(await client.report_legs(4, legs),
                         {'accepted': 1, 'refused': [{'index': 1, 'error': 'not the card end'}]})
        self.assertEqual(fake.requests[0][1:3], ('POST', f'/node-link/v1/nodes/{NODE}/legs'))
        self.assertEqual(fake.requests[0][4], {'epoch': 4, 'legs': legs})
        for body in ({'accepted': 2}, {'refused': []}, {'accepted': True, 'refused': []},
                     {'accepted': 2, 'refused': {}}, {'accepted': 1, 'refused': []},
                     {'accepted': 1, 'refused': [{'index': 2, 'error': 'x'}]},
                     {'accepted': 1, 'refused': [{'index': True, 'error': 'x'}]},
                     {'accepted': 1, 'refused': [{'index': 0}]}, {'accepted': 1, 'refused': [7]}):
            with self.subTest(reply=body):
                answers.append((200, body))
                with self.assertRaises(Invalid):
                    await client.report_legs(4, legs)
        # The counts add up, but `accepted` is not a count.
        for accepted in (2.0, '2'):
            with self.subTest(accepted=accepted):
                answers.append((200, {'accepted': accepted, 'refused': []}))
                with self.assertRaises(Invalid):
                    await client.report_legs(4, legs)
        answers.append((200, {'accepted': True, 'refused': []}))
        with self.assertRaises(Invalid):
            await client.report_legs(4, legs[:1])
        answers.append((409, {'error': 'Epoch 3 is not the registered epoch'}))
        with self.assertRaises(Refused):
            await client.report_legs(3, legs)

    async def test_an_authority_that_does_not_answer_is_unreachable(self):
        fake, client = await self.authority(lambda *args: (200, {}))
        await fake.stop()
        with self.assertRaises(Unreachable):
            await client.register(1, None)

        async def silent(reader, writer):
            # Read the request and the client's close, and answer nothing.
            while await reader.read(65536):
                pass
            writer.close()
        server = await asyncio.start_server(silent, AUTHORITY, 0)
        self.addAsyncCleanup(server.wait_closed)
        self.addCleanup(server.close)
        client = AuthorityClient(AUTHORITY, server.sockets[0].getsockname()[1], SOURCE, NODE)
        with mock.patch.object(node_transit, 'TIMEOUT_SECONDS', 0.2):
            with self.assertRaises(Unreachable) as caught:
                await client.grant_keys()
        self.assertEqual(str(caught.exception), 'unreachable: TimeoutError')


class Service:
    """The channel service as `refresh` and `TransitRoutes` see it."""

    def __init__(self):
        self.lists = []
        self.submitted = []
        self.reachable = True

    def channel_report(self):
        return [(GATEWAY, 1500)]

    def set_peers(self, peers):
        if any(peer.node == NODE for peer in peers):
            raise ValueError('peer 0 has no node UUID of its own')
        changes = PeerChanges(added=list(peers)) if not self.lists else PeerChanges()
        self.lists.append(peers)
        return changes

    def submit(self, peer, envelope):
        self.submitted.append((peer, envelope))
        return self.reachable


class RefreshTests(unittest.IsolatedAsyncioTestCase):
    async def test_the_node_registers_then_sends_heartbeats_and_registers_again_after_409(self):
        key = signing_key()[1]
        state = {'heartbeats': 0, 'peers': [{'node': str(GATEWAY), 'address': '127.9.0.1', 'port': None}]}

        def answer(method, path, body):
            operation = path.rsplit('/', 1)[1]
            if operation == 'heartbeat':
                state['heartbeats'] += 1
                if state['heartbeats'] == 2:
                    return 409, {'error': 'Epoch 5 is not the registered epoch'}
            if operation == 'grant-keys':
                return 200, {'keys': [published(key)]}
            if operation == 'peers':
                return 200, {'peers': state['peers']}
            return 200, {'epoch': 5}
        fake = await FakeAuthority(answer).start()
        self.addAsyncCleanup(fake.stop)
        client = AuthorityClient(AUTHORITY, fake.port, SOURCE, NODE)
        service, routes, stop, events = Service(), TransitRoutes(NODE, 5), asyncio.Event(), []

        def log(event, **fields):
            events.append((event, fields))
        with mock.patch.object(node_transit, 'log', log), mock.patch.object(node_transit, 'RETRY_SECONDS', 0.05):
            task = asyncio.create_task(node_transit.refresh(client, service, routes, 5, 7400, 0.05, stop))
            async with asyncio.timeout(5):
                while sum(1 for request in fake.requests if request[2].endswith('/register')) < 2:
                    await asyncio.sleep(0.01)
                state['peers'] = [{'node': str(NODE), 'address': '127.9.0.3', 'port': 7400}]
                while ('peers_refused', {'error': mock.ANY}) not in events:
                    await asyncio.sleep(0.01)
            stop.set()
            await task
        operations = [request[2].rsplit('/', 1)[1] for request in fake.requests]
        self.assertEqual(operations[:9], ['register', 'grant-keys', 'peers', 'heartbeat', 'grant-keys', 'peers',
                                          'heartbeat', 'register', 'grant-keys'])
        self.assertEqual(fake.requests[3][4], {'epoch': 5, 'channels': [{'node': str(GATEWAY), 'rtt_us': 1500}]})
        names = [event for event, _ in events]
        self.assertEqual(names[:4], ['authority_registered', 'grant_keys', 'peer_added', 'authority_failed'])
        self.assertEqual(events[0], ('authority_registered', {'epoch': 5}))
        self.assertEqual(events[1], ('grant_keys', {'keys': key.key_id.hex()}))
        self.assertEqual(events[2], ('peer_added', {'peer': GATEWAY, 'address': Peer(GATEWAY, '127.9.0.1').address,
                                                    'port': None}))
        self.assertEqual(str(events[3][1]['error']), 'refused 409: Epoch 5 is not the registered epoch')
        self.assertEqual(names.count('authority_registered'), 2)
        # The keys are logged when they change, and the routes check grants with them.
        self.assertEqual(names.count('grant_keys'), 1)
        self.assertEqual(routes.keys, [key])

    async def test_the_peer_list_gives_the_wireguard_peers_and_a_switch_follows_the_clock(self):
        switch_at = int(time.time()) + 1
        other = uuid4()
        peers = [{'node': str(GATEWAY), 'address': '127.9.0.1', 'port': None, 'wg_public_key': WG_SIM,
                  'wg_endpoint': 'gateway.example.net:51820', 'wg_next_key': WG_NEXT, 'wg_switch_at': switch_at},
                 {'node': str(SIM), 'address': '127.9.0.2', 'port': 7400, 'wg_public_key': None,
                  'wg_endpoint': None, 'wg_next_key': None, 'wg_switch_at': None},
                 {'node': str(other), 'address': AUTHORITY, 'port': None, 'wg_public_key': WG_AUTHORITY,
                  'wg_endpoint': None, 'wg_next_key': None, 'wg_switch_at': None}]

        def answer(method, path, body):
            if path.endswith('/grant-keys'):
                return 200, {'keys': []}
            if path.endswith('/peers'):
                return 200, {'peers': peers, 'wg_public_key': WG_OWN, 'wg_next_key': None, 'wg_switch_at': None}
            return 200, {'epoch': 5}
        fake = await FakeAuthority(answer).start()
        self.addAsyncCleanup(fake.stop)
        client = AuthorityClient(AUTHORITY, fake.port, SOURCE, NODE)
        stop, events = asyncio.Event(), []

        def log(event, **fields):
            events.append((event, fields))
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, 'wg-peers.conf')
            writer = node_wireguard.PeerWriter(path, nat=False, reserved=(IPv4Address(SOURCE), IPv4Address(AUTHORITY)),
                                               log=log)
            with mock.patch.object(node_transit, 'log', log):
                task = asyncio.create_task(node_transit.refresh(client, Service(), TransitRoutes(NODE, 5), 5, 7400,
                                                                60.0, stop, writer))
                keeper = asyncio.create_task(node_transit.keep_peers_file(writer, stop))
                async with asyncio.timeout(5):
                    while sum(1 for event, _ in events if event == 'wireguard_peers') < 2:
                        await asyncio.sleep(0.01)
                stop.set()
                await task
                await keeper
            with open(path) as file:
                written = file.read()
        gateway = node_wireguard.Peer(GATEWAY, IPv4Address('127.9.0.1'), base64.b64decode(WG_NEXT),
                                      'gateway.example.net:51820')
        self.assertEqual(written, node_wireguard.render(base64.b64decode(WG_OWN), [gateway], False))
        self.assertTrue(time.time() >= switch_at)
        writes = [fields for event, fields in events if event.startswith('wireguard')]
        self.assertEqual(writes[:4], [{'path': path, 'peers': 1}, {'peer': SIM, 'reason': 'no_key'},
                                      {'peer': other, 'reason': 'reserved_address'}, {'key': WG_OWN}])
        # Only one peer list was asked for: the switch came from the clock.
        self.assertEqual(sum(1 for request in fake.requests if request[2].endswith('/peers')), 1)

    def test_the_transit_node_writes_as_a_public_node_without_the_base_addresses(self):
        writer = node_transit.peers_writer('/run/x/wg-peers.conf', IPv4Address(SOURCE), AUTHORITY)
        self.assertEqual((writer.path, writer.nat, writer.reserved),
                         ('/run/x/wg-peers.conf', False, (IPv4Address(SOURCE), IPv4Address(AUTHORITY))))
        events = []
        with mock.patch.object(node_transit, 'log', lambda event, **fields: events.append((event, fields))):
            writer.log('wireguard_peers', peers=0)
        self.assertEqual(events, [('wireguard_peers', {'peers': 0})])

    async def test_a_failed_call_is_retried_sooner_than_the_interval(self):
        fake = await FakeAuthority(lambda *args: (503, {'error': 'busy'})).start()
        self.addAsyncCleanup(fake.stop)
        client = AuthorityClient(AUTHORITY, fake.port, SOURCE, NODE)
        stop, events = asyncio.Event(), []
        with mock.patch.object(node_transit, 'log', lambda event, **fields: events.append(event)), \
                mock.patch.object(node_transit, 'RETRY_SECONDS', 0.05):
            task = asyncio.create_task(node_transit.refresh(client, Service(), TransitRoutes(NODE, 5), 5, None, 60.0,
                                                            stop))
            async with asyncio.timeout(5):
                while len(fake.requests) < 3:
                    await asyncio.sleep(0.01)
            stop.set()
            await task
        self.assertEqual(set(events), {'authority_failed'})
        self.assertTrue(all(request[2].endswith('/register') for request in fake.requests))
        self.assertEqual(fake.requests[0][4]['listen_port'], None)


class TransitRoutesTests(unittest.TestCase):
    def setUp(self):
        self.private, self.key = signing_key()
        self.descriptor = nl.RouteDescriptor(GATEWAY, uuid4(), 401, SIM, uuid4(), 501, nl.SourceKind.BANK, NODE)
        self.routes = TransitRoutes(NODE, 40)
        self.service = Service()
        self.routes.service = self.service
        self.events = []
        patcher = mock.patch.object(node_transit, 'log', lambda event, **fields: self.events.append((event, fields)))
        patcher.start()
        self.addCleanup(patcher.stop)

    def grant(self, **changes):
        now = int(time.time())
        values = dict(route_id=9, generation=3, issued_at=now - 10, not_after=now + 600)
        values.update(changes)
        return node_grant.sign(self.private, self.descriptor, **values)

    def test_a_grant_is_checked_under_the_published_keys_for_this_node(self):
        self.assertEqual(self.routes.check(9, 3, self.descriptor, self.grant(), nl.Direction.CARD), 'no_authority')
        self.routes.keys = [self.key]
        self.assertIsNone(self.routes.check(9, 3, self.descriptor, self.grant(), nl.Direction.CARD))
        now = int(time.time())
        self.assertEqual(self.routes.check(9, 3, self.descriptor, self.grant(issued_at=now - 50, not_after=now - 1), nl.Direction.CARD),
                         'expired')
        self.assertEqual(self.routes.check(9, 4, self.descriptor, self.grant(), nl.Direction.CARD), 'route')
        self.routes.keys = []
        self.assertEqual(self.routes.check(9, 3, self.descriptor, self.grant(), nl.Direction.CARD), 'unknown_key')
        # The clock is the routes' own.
        self.routes = TransitRoutes(NODE, 40, clock=lambda: time.time() + 3600)
        self.routes.keys = [self.key]
        self.assertEqual(self.routes.check(9, 3, self.descriptor, self.grant(), nl.Direction.CARD), 'expired')

    def test_the_routes_forward_and_log_what_happened_to_each_entry(self):
        self.routes.keys = [self.key]
        payload = self.descriptor.encode() + self.grant()
        opening = nl.Envelope(nl.Type.OPEN, 9, 3, 11, 0, nl.Direction.CARD, 0, payload)
        self.routes.receive(GATEWAY, opening)
        self.assertEqual(self.service.submitted, [(SIM, nl.replace(opening, hops=1))])
        self.routes.receive(GATEWAY, nl.replace(opening, generation=4))
        self.routes.channel_lost(SIM)
        self.assertEqual(self.events, [('transit_opened', {'route': 9, 'generation': 3}),
                                       ('transit_refused', {'route': 9, 'generation': 4, 'reason': 'route'})])
        self.routes.receive(GATEWAY, opening)
        self.routes.channel_lost(SIM)
        self.assertEqual(self.events[-1], ('transit_closed', {'route': 9, 'generation': 3, 'reason': 'channel_lost'}))
        self.service.reachable = False
        self.routes.receive(GATEWAY, opening)
        self.assertEqual(self.events[-1], ('transit_refused', {'route': 9, 'generation': 3, 'reason': 'unreachable'}))



class RunTests(unittest.IsolatedAsyncioTestCase):
    async def test_the_routes_finish_after_their_maintenance_and_the_channels_end(self):
        steps = []

        class Channels:
            def __init__(self, settings, routes, log):
                pass

            async def start(self):
                steps.append('started')

            async def stop(self):
                steps.append('channels closed')

        class Routes:
            async def maintain(self, stop):
                await stop.wait()
                steps.append('maintained')

            async def finish(self):
                steps.append('finished')

        async def refresh(client, service, routes, epoch, listen, interval, stop, wireguard):
            stop.set()

        with mock.patch.object(node_transit, 'ChannelService', Channels), \
                mock.patch.object(node_transit, 'refresh', refresh), \
                mock.patch.object(node_transit, 'log', lambda event, **fields: steps.append(event)):
            await node_transit.run(NODE, 5, SOURCE, 7400, (AUTHORITY, 1), Routes(), asyncio.Event())
        self.assertEqual(steps, ['started', 'ready', 'maintained', 'channels closed', 'finished', 'stopped'])

        # Routes without a finish, as the transit node's, stop as before.
        steps.clear()
        with mock.patch.object(node_transit, 'ChannelService', Channels), \
                mock.patch.object(node_transit, 'refresh', refresh), \
                mock.patch.object(node_transit, 'log', lambda event, **fields: steps.append(event)):
            await node_transit.run(NODE, 5, SOURCE, 7400, (AUTHORITY, 1), TransitRoutes(NODE, 5), asyncio.Event())
        self.assertEqual(steps, ['started', 'ready', 'channels closed', 'stopped'])

if __name__ == '__main__':
    unittest.main()
