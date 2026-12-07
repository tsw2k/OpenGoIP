"""Node Link authority: ledger, grant keys and the control plane over real HTTP (NL-17, NL-18, NL-27)."""

import base64
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
import http.client
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
from uuid import UUID

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import psycopg
import uvicorn

from goipcontrol import node_authority as authority
from goipcontrol.database import Connection, migrate
from goipcontrol.settings import Settings
from goipcore import node_grant as grants
from goipcore.node_link import RouteDescriptor

from test_foundation import PostgresCase


GATEWAY = UUID('6f1c2a3e-0b7d-4c55-9a11-2d4e5f607181')
SIM = UUID('0c9d8e7f-6a5b-4c3d-8e2f-1a0b9c8d7e6f')
OTHER = UUID('5a5a5a5a-1111-4222-8333-444455556666')
HOST = '127.7.0.1'
ADDRESSES = {GATEWAY: '127.7.0.2', SIM: '127.7.0.3', OTHER: '127.7.0.4'}
STRANGER = '127.7.0.9'
WRAPPING = 'ab' * 32


def free_port():
    with socket.socket() as probe:
        probe.bind((HOST, 0))
        return probe.getsockname()[1]


class NodeAuthorityTests(PostgresCase):
    def setUp(self):
        super().setUp()
        migrate(self.settings)
        self.settings = Settings(database_url=self.settings.database_url.get_secret_value(),
                                 node_authority_wrapping_key=WRAPPING)
        self.now = time.time()
        with Connection(self.settings) as db:
            for node, address in ADDRESSES.items():
                authority.enroll(db, node, address)
            self.key = authority.add_key(db, self.settings, not_before=int(self.now) - 60,
                                         not_after=int(self.now) + 3600)
            self.route = authority.add_binding(db, name='binding-remote', gateway_node=GATEWAY, gateway_wire_id=401,
                                               sim_node=SIM, sim_wire_id=501, ghsfvt_long=True)
        self.port = free_port()
        server = uvicorn.Server(uvicorn.Config(authority.application(self.settings), host=HOST, port=self.port,
                                               proxy_headers=False, access_log=False, log_level='warning'))
        thread = threading.Thread(target=server.run, daemon=True)
        thread.start()
        deadline = time.monotonic() + 10
        while not server.started:
            self.assertLess(time.monotonic(), deadline, 'the authority did not start')
            time.sleep(0.02)

        def stop():
            server.should_exit = True
            thread.join(10)
        self.addCleanup(stop)

    def call(self, method, path, body=None, *, node=GATEWAY, source=None, headers=None, raw=None):
        connection = http.client.HTTPConnection(HOST, self.port, timeout=10,
                                                source_address=(source or ADDRESSES[node], 0))
        try:
            data = raw if raw is not None else (json.dumps(body).encode() if body is not None else None)
            sent = {'Content-Type': 'application/json'} if data is not None else {}
            sent.update(headers or {})
            connection.request(method, authority.PREFIX + path, body=data, headers=sent)
            response = connection.getresponse()
            return response.status, json.loads(response.read())
        finally:
            connection.close()

    def register(self, node=GATEWAY, epoch=5, port=7400):
        return self.call('POST', f'/nodes/{node}/register', {'epoch': epoch, 'listen_port': port, 'features': 0},
                         node=node)

    def open(self, epoch=5, route=None, node=GATEWAY):
        return self.call('POST', f'/bindings/{route or self.route}/open', {'epoch': epoch}, node=node)

    def published(self):
        status, value = self.call('GET', '/grant-keys', node=SIM)
        self.assertEqual(status, 200, value)
        return [grants.PublishedKey(bytes.fromhex(key['key_id']), bytes.fromhex(key['public_key']),
                                    key['not_before'], key['not_after']) for key in value['keys']]

    def descriptor(self):
        status, value = self.call('GET', f'/nodes/{GATEWAY}/bindings')
        self.assertEqual(status, 200, value)
        item = value['bindings'][0]
        return RouteDescriptor(GATEWAY, UUID(item['gateway_line']), item['gateway_wire_id'], UUID(item['sim_node']),
                               UUID(item['sim_source']), item['sim_wire_id'], item['source_kind'])

    def verify(self, reply, generation):
        return grants.verify(bytes.fromhex(reply['grant']), self.descriptor(), route_id=self.route,
                             generation=generation, keys=self.published(), receiver=SIM, now=time.time())

    def test_registration_and_heartbeat_follow_the_epoch(self):
        self.assertEqual(self.register(epoch=5), (200, {'epoch': 5}))
        self.assertEqual(self.register(epoch=4)[0], 409)
        self.assertEqual(self.register(epoch=5)[0], 200)
        heartbeat = lambda epoch: self.call('POST', f'/nodes/{GATEWAY}/heartbeat', {'epoch': epoch})[0]
        self.assertEqual(heartbeat(5), 200)
        self.assertEqual(heartbeat(4), 409)
        self.assertEqual(self.register(epoch=6, port=None), (200, {'epoch': 6}))
        # The old process learns that a newer one replaced it.
        self.assertEqual(heartbeat(5), 409)
        with Connection(self.settings) as db:
            row = db.execute('SELECT epoch, listen_port FROM node_link_nodes WHERE node_id = ?', (GATEWAY,)).fetchone()
        self.assertEqual((row['epoch'], row['listen_port']), (6, None))

    def test_the_source_address_is_the_identity(self):
        self.register(SIM, 3)
        self.assertEqual(self.call('POST', f'/nodes/{SIM}/register', {'epoch': 9}, node=GATEWAY)[0], 403)
        self.assertEqual(self.call('GET', '/grant-keys', source=STRANGER)[0], 403)
        forged = {'X-Forwarded-For': ADDRESSES[GATEWAY], 'X-Real-IP': ADDRESSES[GATEWAY]}
        self.assertEqual(self.call('GET', f'/nodes/{GATEWAY}/bindings', source=STRANGER, headers=forged)[0], 403)
        self.assertEqual(self.call('GET', f'/nodes/{GATEWAY}/bindings', node=SIM)[0], 403)
        # The SIM node is no gateway of any binding and cannot open one.
        self.assertEqual(self.call('GET', f'/nodes/{SIM}/bindings', node=SIM), (200, {'bindings': []}))
        self.assertEqual(self.open(3, node=SIM)[0], 404)

    def test_bindings_describe_the_route(self):
        status, value = self.call('GET', f'/nodes/{GATEWAY}/bindings')
        self.assertEqual(status, 200)
        [item] = value['bindings']
        self.assertEqual({key: item[key] for key in ('route_id', 'name', 'gateway_wire_id', 'sim_node', 'sim_wire_id',
                                                     'source_kind', 'transit_node', 'ghsfvt_long', 'require_bank_atr')},
                         {'route_id': self.route, 'name': 'binding-remote', 'gateway_wire_id': 401,
                          'sim_node': str(SIM), 'sim_wire_id': 501, 'source_kind': 1, 'transit_node': None,
                          'ghsfvt_long': True, 'require_bank_atr': False})
        self.assertNotEqual(item['gateway_line'], item['sim_source'])

    def test_every_open_raises_the_generation_and_is_granted(self):
        self.register()
        generations = []
        for _ in range(3):
            status, reply = self.open()
            self.assertEqual(status, 200, reply)
            grant = self.verify(reply, reply['generation'])
            self.assertTrue(grant.ghsfvt_long)
            self.assertEqual(grant.key_id, self.key)
            self.assertEqual(reply['not_after'] - reply['issued_at'], authority.GRANT_SECONDS)
            generations.append(reply['generation'])
        self.assertEqual(generations, [1, 2, 3])
        # A stale process, another route, a malformed route.
        self.assertEqual(self.open(epoch=4)[0], 409)
        self.assertEqual(self.open(route=999)[0], 404)
        self.assertEqual(self.call('POST', '/bindings/abc/open', {'epoch': 5})[0], 404)
        self.assertEqual(self.call('POST', '/bindings/0/open', {'epoch': 5})[0], 404)
        # Not registered at all: no epoch matches.
        self.assertEqual(self.call('POST', f'/bindings/{self.route}/open', {'epoch': 1}, node=OTHER)[0], 409)

    def test_peers_follow_the_live_bindings(self):
        def peers(node):
            status, value = self.call('GET', f'/nodes/{node}/peers', node=node)
            self.assertEqual(status, 200, value)
            return value['peers']

        self.assertEqual(peers(GATEWAY), [{'node': str(SIM), 'address': ADDRESSES[SIM], 'port': None, 'wg_public_key': None, 'wg_endpoint': None}],
                         'not registered yet, so not dialled')
        self.call('POST', f'/nodes/{SIM}/register', {'epoch': 1, 'listen_port': 7402, 'features': 0}, node=SIM)
        self.assertEqual(peers(GATEWAY), [{'node': str(SIM), 'address': ADDRESSES[SIM], 'port': 7402, 'wg_public_key': None, 'wg_endpoint': None}])
        self.register()
        self.assertEqual(peers(SIM), [{'node': str(GATEWAY), 'address': ADDRESSES[GATEWAY], 'port': 7400, 'wg_public_key': None, 'wg_endpoint': None}])
        self.assertEqual(peers(OTHER), [], 'no binding, no peer')
        with Connection(self.settings) as db:
            authority.add_binding(db, name='other-remote', gateway_node=OTHER, gateway_wire_id=402, sim_node=SIM,
                                  sim_wire_id=502)
            authority.enroll(db, SIM, '127.7.0.5')
        self.assertEqual([item['node'] for item in peers(OTHER)], [str(SIM)])
        self.assertEqual(peers(OTHER)[0]['address'], '127.7.0.5', 'a node moved to a new tunnel address')
        status, _ = self.call('GET', f'/nodes/{SIM}/peers', node=SIM)
        self.assertEqual(status, 403, 'the old address is no longer the node')
        self.assertEqual(self.call('GET', f'/nodes/{SIM}/peers', node=GATEWAY)[0], 403, 'only its own peers')
        with Connection(self.settings) as db:
            authority.release_binding(db, self.route)
        self.assertEqual(peers(GATEWAY), [], 'released')

    def test_wireguard_keys_and_endpoints_at_enrollment(self):
        gateway_key, sim_key = base64.b64encode(bytes([0x61]) * 32).decode(), base64.b64encode(bytes([0x62]) * 32).decode()
        with Connection(self.settings) as db:
            authority.enroll(db, GATEWAY, ADDRESSES[GATEWAY], wg_public_key=gateway_key,
                             wg_endpoint='gateway.example.net:51820')
            authority.enroll(db, SIM, ADDRESSES[SIM], wg_public_key=sim_key)
        status, value = self.call('GET', f'/nodes/{SIM}/peers', node=SIM)
        self.assertEqual((status, value['peers']), (200, [{
            'node': str(GATEWAY), 'address': ADDRESSES[GATEWAY], 'port': None, 'wg_public_key': gateway_key,
            'wg_endpoint': 'gateway.example.net:51820'}]))
        status, value = self.call('GET', f'/nodes/{GATEWAY}/peers', node=GATEWAY)
        self.assertEqual((value['peers'][0]['wg_public_key'], value['peers'][0]['wg_endpoint']), (sim_key, None))

        # The authority host's peers: every enrolled node with a key, in address order.
        with Connection(self.settings) as db:
            text, count = authority.wireguard_peers(db)
        self.assertEqual(count, 2)
        self.assertEqual(text, authority.PEERS_HEADER
                         + f'\n[Peer]\n# node {GATEWAY}\nPublicKey = {gateway_key}\nAllowedIPs = 127.7.0.2/32\n'
                           'Endpoint = gateway.example.net:51820\n'
                         + f'\n[Peer]\n# node {SIM}\nPublicKey = {sim_key}\nAllowedIPs = 127.7.0.3/32\n')
        with tempfile.TemporaryDirectory() as directory:
            output = os.path.join(directory, 'wg-peers.conf')
            env = {**os.environ, 'GOIP_DATABASE_URL': self.settings.database_url.get_secret_value()}
            result = subprocess.run([sys.executable, '-m', 'goipcontrol', 'node-wg-peers', '--output', output],
                                    env=env, capture_output=True, text=True, timeout=20)
            self.assertEqual((result.returncode, result.stdout), (0, f'2 WireGuard peers written to {output}.\n'))
            with open(output) as file:
                self.assertEqual(file.read(), text)
            self.assertEqual(os.listdir(directory), ['wg-peers.conf'])
            missing = os.path.join(directory, 'absent', 'wg-peers.conf')
            result = subprocess.run([sys.executable, '-m', 'goipcontrol', 'node-wg-peers', '--output', missing],
                                    env=env, capture_output=True, text=True, timeout=20)
            self.assertEqual(result.returncode, 1)
            self.assertIn('No such file or directory', result.stderr)
            result = subprocess.run([sys.executable, '-m', 'goipcontrol', 'node-enroll', str(OTHER),
                                     ADDRESSES[OTHER], '--wg-public-key', gateway_key], env=env,
                                    capture_output=True, text=True, timeout=20)
            self.assertEqual((result.returncode, result.stderr.strip()),
                             (1, f'The WireGuard key belongs to node {GATEWAY}'))

        with Connection(self.settings) as db:
            for key, endpoint in ((sim_key, None), ('AQID', None), (gateway_key[:-2] + 'F=', None),
                                  ('not base64!', None), (None, 'other.example.net:51820'),
                                  (base64.b64encode(bytes(32)).decode(), 'other.example.net'),
                                  (base64.b64encode(bytes(32)).decode(), 'other.example.net:51820\nAllowedIPs = 0/0'),
                                  (base64.b64encode(bytes(32)).decode(), '[127.0.0.1]:51820'),
                                  (base64.b64encode(bytes(32)).decode(), '999.1.1.1:51820'),
                                  (base64.b64encode(bytes(32)).decode(), 'a:051820'),
                                  (base64.b64encode(bytes(32)).decode(), 'a:01820'),
                                  (base64.b64encode(bytes(32)).decode(), 'a:0')):
                with self.assertRaises(authority.AuthorityError, msg=(key, endpoint)) as caught:
                    authority.enroll(db, OTHER, ADDRESSES[OTHER], wg_public_key=key, wg_endpoint=endpoint)
                self.assertEqual(caught.exception.status, 409 if key == sim_key else 400, (key, endpoint))
            # IPv6 endpoints in brackets.
            authority.enroll(db, OTHER, ADDRESSES[OTHER], wg_public_key=base64.b64encode(bytes(32)).decode(),
                             wg_endpoint='[2001:db8::1]:51820')
            # Enrolled again without a key: the node has no WireGuard peers any more.
            authority.enroll(db, GATEWAY, ADDRESSES[GATEWAY])
            self.assertEqual(authority.wireguard_peers(db)[1], 2)
            # The database holds the same rules.
            for column, value in (('wg_public_key', b'short'), ('wg_endpoint', 'no port')):
                with self.assertRaises(psycopg.errors.CheckViolation):
                    with db.write_transaction():
                        db.execute(f'UPDATE node_link_nodes SET {column} = ? WHERE node_id = ?', (value, SIM))
        status, value = self.call('GET', f'/nodes/{SIM}/peers', node=SIM)
        self.assertEqual((value['peers'][0]['wg_public_key'], value['peers'][0]['wg_endpoint']), (None, None))

    def test_a_binding_through_a_transit_node(self):
        transit = OTHER
        with Connection(self.settings) as db:
            for node, status in ((GATEWAY, 400), (SIM, 400), (UUID(int=98), 404)):
                with self.assertRaises(authority.AuthorityError) as caught:
                    authority.add_binding(db, name='transit-remote', gateway_node=GATEWAY, gateway_wire_id=402,
                                          sim_node=SIM, sim_wire_id=502, transit_node=node)
                self.assertEqual(caught.exception.status, status, node)
            route = authority.add_binding(db, name='transit-remote', gateway_node=GATEWAY, gateway_wire_id=402,
                                          sim_node=SIM, sim_wire_id=502, transit_node=transit)
            authority.release_binding(db, self.route)
        status, value = self.call('GET', f'/nodes/{GATEWAY}/bindings')
        [item] = value['bindings']
        self.assertEqual((item['route_id'], item['transit_node']), (route, str(transit)))

        # The two ends hold channels to the transit node only; it holds both.
        def peers(node):
            status, value = self.call('GET', f'/nodes/{node}/peers', node=node)
            self.assertEqual(status, 200, value)
            return [peer['node'] for peer in value['peers']]
        self.assertEqual(peers(GATEWAY), [str(transit)])
        self.assertEqual(peers(SIM), [str(transit)])
        self.assertEqual(sorted(peers(transit)), sorted([str(GATEWAY), str(SIM)]))

        # A transit node that has not registered as public carries nothing yet.
        self.register()
        self.assertEqual(self.open(route=route)[0], 409)
        self.register(transit, 2, port=None)
        self.assertEqual(self.open(route=route)[0], 409)
        self.register(transit, 3, port=7403)
        status, reply = self.open(route=route)
        self.assertEqual(status, 200, reply)
        self.assertEqual(reply['generation'], 1, 'a refused OPEN uses no generation')
        # The grant signs the transit node: the SIM node and the transit node accept it.
        descriptor = RouteDescriptor(GATEWAY, UUID(item['gateway_line']), 402, SIM, UUID(item['sim_source']), 502,
                                     item['source_kind'], transit)
        check = lambda descriptor, receiver: grants.verify(  # noqa: E731
            bytes.fromhex(reply['grant']), descriptor, route_id=route, generation=1, keys=self.published(),
            receiver=receiver, now=time.time())
        for receiver in (SIM, transit):
            check(descriptor, receiver)
        with self.assertRaises(grants.GrantError) as caught:
            check(descriptor, GATEWAY)
        self.assertEqual(caught.exception.reason, 'receiver')
        with self.assertRaises(grants.GrantError) as caught:
            check(replace(descriptor, transit_node=None), SIM)
        self.assertEqual(caught.exception.reason, 'signature', 'a descriptor without the transit node')

    def test_a_binding_with_an_rtt_limit(self):
        with Connection(self.settings) as db:
            for limit in (0, 2001, -5, 1.5, True, '250'):
                with self.assertRaises(authority.AuthorityError) as caught:
                    authority.add_binding(db, name='limited-remote', gateway_node=GATEWAY, gateway_wire_id=402,
                                          sim_node=SIM, sim_wire_id=502, rtt_limit_ms=limit)
                self.assertEqual(caught.exception.status, 400, limit)
            route = authority.add_binding(db, name='limited-remote', gateway_node=GATEWAY, gateway_wire_id=402,
                                          sim_node=SIM, sim_wire_id=502, rtt_limit_ms=250)
        status, value = self.call('GET', f'/nodes/{GATEWAY}/bindings')
        self.assertEqual(status, 200, value)
        limits = {item['route_id']: item['rtt_limit_ms'] for item in value['bindings']}
        # The gateway node uses the 2000 ms ceiling for a binding without a limit (NL-23).
        self.assertEqual(limits, {self.route: None, route: 250})

    def test_concurrent_opens_get_distinct_generations(self):
        self.register()
        with ThreadPoolExecutor(8) as pool:
            replies = list(pool.map(lambda _: self.open(), range(8)))
        self.assertEqual(sorted(reply['generation'] for _, reply in replies), list(range(1, 9)))

    def test_renewal_keeps_the_current_generation(self):
        self.register()
        self.open()
        _, second = self.open()
        status, renewed = self.call('POST', f'/bindings/{self.route}/grant', {'epoch': 5, 'generation': 2})
        self.assertEqual(status, 200, renewed)
        self.assertEqual(renewed['generation'], 2)
        self.verify(renewed, 2)
        self.assertEqual(self.call('POST', f'/bindings/{self.route}/grant', {'epoch': 5, 'generation': 1})[0], 409)
        self.assertEqual(self.call('POST', f'/bindings/{self.route}/grant', {'epoch': 4, 'generation': 2})[0], 409)
        self.assertEqual(self.call('POST', f'/bindings/{self.route}/grant', {'epoch': 5})[0], 400)

    def test_release_raises_the_generation_and_stops_opens(self):
        self.register()
        self.open()
        with Connection(self.settings) as db:
            self.assertEqual(authority.release_binding(db, self.route), 2)
            with self.assertRaises(authority.AuthorityError):
                authority.release_binding(db, self.route)
        self.assertEqual(self.open()[0], 409)
        self.assertEqual(self.call('GET', f'/nodes/{GATEWAY}/bindings'), (200, {'bindings': []}))
        with Connection(self.settings) as db:
            # The line and the bank slot are free for a new binding with its own route id.
            route = authority.add_binding(db, name='binding-remote', gateway_node=GATEWAY, gateway_wire_id=401,
                                          sim_node=SIM, sim_wire_id=501)
        self.assertNotEqual(route, self.route)
        self.assertEqual(self.open(route=route)[1]['generation'], 1)

    def test_the_last_generation_is_refused(self):
        self.register()
        with Connection(self.settings) as db:
            db.execute('UPDATE node_link_bindings SET generation = 4294967294 WHERE route_id = ?', (self.route,))
        self.assertEqual(self.open()[1]['generation'], 4294967295)
        self.assertEqual(self.open()[0], 409)

    def test_keys_rotate_and_revoke(self):
        self.register()
        now = int(time.time())
        with Connection(self.settings) as db:
            newer = authority.add_key(db, self.settings, not_before=now - 1, not_after=now + 7200)
            future = authority.add_key(db, self.settings, not_before=now + 3000, not_after=now + 9000)
        self.assertEqual([key.key_id for key in self.published()], [self.key, newer, future])
        _, reply = self.open()
        self.assertEqual(self.verify(reply, 1).key_id, newer)
        with Connection(self.settings) as db:
            authority.revoke_key(db, newer)
        self.assertEqual([key.key_id for key in self.published()], [self.key, future])
        _, reply = self.open()
        self.assertEqual(self.verify(reply, 2).key_id, self.key)
        # A grant under the revoked key no longer verifies.
        with self.assertRaises(grants.GrantError) as caught:
            grants.verify(self.signed_with(newer), self.descriptor(), route_id=self.route, generation=1,
                          keys=self.published(), receiver=SIM, now=time.time())
        self.assertEqual(caught.exception.reason, 'unknown_key')
        with Connection(self.settings) as db:
            authority.revoke_key(db, self.key)
        self.assertEqual(self.open()[0], 503)

    def test_an_ended_key_stays_published_while_its_grants_can_live(self):
        now = int(time.time())
        with Connection(self.settings) as db:
            ending = authority.add_key(db, self.settings, not_before=now - 7200, not_after=now - 60)
            ended = authority.add_key(db, self.settings, not_before=now - 7200,
                                      not_after=now - authority.GRANT_SECONDS - 60)
        published = [key.key_id for key in self.published()]
        self.assertIn(ending, published, 'a grant it signed before its window ended may still be valid')
        self.assertNotIn(ended, published)
        # Signing still takes only a key whose window contains the present.
        self.register()
        _, reply = self.open()
        self.assertEqual(self.verify(reply, 1).key_id, self.key)

    def signed_with(self, key_id):
        with Connection(self.settings) as db:
            row = db.execute('SELECT wrapped_private_key FROM node_link_grant_keys WHERE key_id = ?',
                             (key_id,)).fetchone()
        wrapped = bytes(row['wrapped_private_key'])
        raw = authority.wrapping(self.settings).decrypt(wrapped[:12], wrapped[12:], authority.WRAP_CONTEXT + key_id)
        now = int(time.time())
        return grants.sign(Ed25519PrivateKey.from_private_bytes(raw), self.descriptor(), route_id=self.route,
                           generation=1, issued_at=now, not_after=now + 60)

    def test_a_wrong_wrapping_key_cannot_sign(self):
        self.register()
        other = Settings(database_url=self.settings.database_url.get_secret_value(),
                         node_authority_wrapping_key='cd' * 32)
        with Connection(other) as db, self.assertRaises(authority.AuthorityError) as caught:
            authority.signing_key(db, other, time.time())
        self.assertEqual(caught.exception.status, 503)
        with Connection(self.settings) as db:
            stored = bytes(db.execute('SELECT wrapped_private_key FROM node_link_grant_keys').fetchone()[
                'wrapped_private_key'])
        self.assertEqual(len(stored), 12 + 32 + 16)

    def test_malformed_requests(self):
        path = f'/nodes/{GATEWAY}/register'
        self.assertEqual(self.call('POST', path, raw=b'{"epoch": 5}', headers={'Content-Type': 'text/plain'})[0], 415)
        self.assertEqual(self.call('POST', path, raw=b'{' + b' ' * 5000 + b'}')[0], 413)
        self.assertEqual(self.call('POST', path, raw=b'{"epoch":')[0], 400)
        self.assertEqual(self.call('POST', path, [5])[0], 400)
        for body in ({'epoch': '5'}, {'epoch': True}, {'epoch': 0}, {'epoch': 2 ** 32},
                     {'epoch': 5, 'listen_port': 70000}, {'epoch': 5, 'features': -1}):
            with self.subTest(body=body):
                self.assertEqual(self.call('POST', path, body)[0], 400)
        self.assertEqual(self.call('POST', '/nodes/not-a-uuid/register', {'epoch': 5})[0], 400)
        self.assertEqual(self.call('GET', path), (405, {'error': 'Method not allowed'}))
        self.assertEqual(self.call('GET', '/nothing'), (404, {'error': 'Not found'}))

    def test_operator_ledger_rules(self):
        with Connection(self.settings) as db:
            def refused(status, **changes):
                values = dict(name='other', gateway_node=GATEWAY, gateway_wire_id=402, sim_node=SIM, sim_wire_id=502)
                values.update(changes)
                with self.assertRaises(authority.AuthorityError) as caught:
                    authority.add_binding(db, **values)
                self.assertEqual(caught.exception.status, status, changes)
            refused(409, name='binding-remote')
            refused(409, gateway_wire_id=401)
            refused(409, sim_wire_id=501)
            refused(404, sim_node=UUID(int=99))
            refused(400, sim_node=GATEWAY)
            refused(400, name='has space')
            refused(400, gateway_wire_id=0)
            # The same bank wire on another SIM node is a different bank slot.
            authority.add_binding(db, name='other', gateway_node=GATEWAY, gateway_wire_id=402, sim_node=OTHER,
                                  sim_wire_id=501)
            with self.assertRaises(authority.AuthorityError) as caught:
                authority.enroll(db, OTHER, ADDRESSES[SIM])
            self.assertEqual(caught.exception.status, 409)
            authority.enroll(db, OTHER, '127.7.0.5')
            with self.assertRaises(authority.AuthorityError):
                authority.enroll(db, OTHER, '::1')
