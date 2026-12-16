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
from goipcore import node_wireguard
from goipcore.node_link import RouteDescriptor

from test_foundation import PostgresCase


GATEWAY = UUID('6f1c2a3e-0b7d-4c55-9a11-2d4e5f607181')
SIM = UUID('0c9d8e7f-6a5b-4c3d-8e2f-1a0b9c8d7e6f')
OTHER = UUID('5a5a5a5a-1111-4222-8333-444455556666')
NEAR = UUID('7b7b7b7b-2222-4333-8444-555566667777')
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

        self.assertEqual(peers(GATEWAY), [{'node': str(SIM), 'address': ADDRESSES[SIM], 'port': None, 'wg_public_key': None, 'wg_endpoint': None, 'wg_next_key': None, 'wg_switch_at': None}],
                         'not registered yet, so not dialled')
        self.call('POST', f'/nodes/{SIM}/register', {'epoch': 1, 'listen_port': 7402, 'features': 0}, node=SIM)
        self.assertEqual(peers(GATEWAY), [{'node': str(SIM), 'address': ADDRESSES[SIM], 'port': 7402, 'wg_public_key': None, 'wg_endpoint': None, 'wg_next_key': None, 'wg_switch_at': None}])
        self.register()
        self.assertEqual(peers(SIM), [{'node': str(GATEWAY), 'address': ADDRESSES[GATEWAY], 'port': 7400, 'wg_public_key': None, 'wg_endpoint': None, 'wg_next_key': None, 'wg_switch_at': None}])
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
            'wg_endpoint': 'gateway.example.net:51820', 'wg_next_key': None, 'wg_switch_at': None}]))
        self.assertEqual((value['wg_public_key'], value['wg_next_key'], value['wg_switch_at']), (sim_key, None, None))
        status, value = self.call('GET', f'/nodes/{GATEWAY}/peers', node=GATEWAY)
        self.assertEqual((value['peers'][0]['wg_public_key'], value['peers'][0]['wg_endpoint']), (sim_key, None))

        # The authority host's peers: every enrolled node with a key, in address order.
        with Connection(self.settings) as db:
            text, count = authority.wireguard_peers(db, time.time())
        self.assertEqual(count, 2)
        self.assertEqual(text, node_wireguard.HEADER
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
            # The same peers again: the file is left alone, so a timer may run this often.
            modified = os.stat(output).st_mtime_ns
            time.sleep(0.02)
            result = subprocess.run([sys.executable, '-m', 'goipcontrol', 'node-wg-peers', '--output', output],
                                    env=env, capture_output=True, text=True, timeout=20)
            self.assertEqual((result.returncode, result.stdout), (0, f'2 WireGuard peers unchanged in {output}.\n'))
            self.assertEqual(os.stat(output).st_mtime_ns, modified)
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
            self.assertEqual(authority.wireguard_peers(db, time.time())[1], 2)
            # The database holds the same rules.
            for column, value in (('wg_public_key', b'short'), ('wg_endpoint', 'no port')):
                with self.assertRaises(psycopg.errors.CheckViolation):
                    with db.write_transaction():
                        db.execute(f'UPDATE node_link_nodes SET {column} = ? WHERE node_id = ?', (value, SIM))
        status, value = self.call('GET', f'/nodes/{SIM}/peers', node=SIM)
        self.assertEqual((value['peers'][0]['wg_public_key'], value['peers'][0]['wg_endpoint']), (None, None))

    def test_a_scheduled_wireguard_key_switch(self):
        key = lambda byte: base64.b64encode(bytes([byte]) * 32).decode()
        gateway_key, current, following, third = key(0x61), key(0x62), key(0x63), key(0x64)
        now = int(time.time())
        with Connection(self.settings) as db:
            authority.enroll(db, GATEWAY, ADDRESSES[GATEWAY], wg_public_key=gateway_key)
            authority.enroll(db, SIM, ADDRESSES[SIM], wg_public_key=current)
            notice, horizon = authority.KEY_SWITCH_NOTICE_SECONDS, authority.KEY_SWITCH_HORIZON_SECONDS
            # Refused: too soon, too late, not whole seconds, a node without a key, a node
            # that is not enrolled, the current key, another node's key, not a key.
            for node, next_key, at, status in (
                    (SIM, following, now + notice - 1, 400), (SIM, following, now + horizon + 1, 400),
                    (SIM, following, float(now + notice), 400), (SIM, following, True, 400),
                    (OTHER, following, now + notice, 409), (UUID(int=97), following, now + notice, 404),
                    (SIM, current, now + notice, 409), (SIM, gateway_key, now + notice, 409),
                    (SIM, 'AQID', now + notice, 400)):
                with self.assertRaises(authority.AuthorityError, msg=(node, next_key, at)) as caught:
                    authority.schedule_key_switch(db, node, next_key, at, now)
                self.assertEqual(caught.exception.status, status, (node, next_key, at))
            self.assertEqual(authority.schedule_key_switch(db, SIM, following, now + horizon, now), now + horizon)
            self.assertEqual(authority.schedule_key_switch(db, SIM, following, now + notice, now), now + notice)
            # A next key names one node too.
            with self.assertRaises(authority.AuthorityError) as caught:
                authority.schedule_key_switch(db, GATEWAY, following, now + notice, now)
            self.assertEqual((caught.exception.status, caught.exception.message),
                             (409, f'The WireGuard key belongs to node {SIM}'))
            with self.assertRaises(authority.AuthorityError) as caught:
                authority.enroll(db, OTHER, ADDRESSES[OTHER], wg_public_key=following)
            self.assertEqual(caught.exception.status, 409)

        # Until the switch time the peer list gives the current key with the switch, to the
        # peers and to the node itself; the authority host keeps the current key.
        status, value = self.call('GET', f'/nodes/{GATEWAY}/peers', node=GATEWAY)
        self.assertEqual((status, {name: value['peers'][0][name] for name in ('wg_public_key', 'wg_next_key',
                                                                           'wg_switch_at')}),
                         (200, {'wg_public_key': current, 'wg_next_key': following, 'wg_switch_at': now + notice}))
        self.assertEqual((value['wg_public_key'], value['wg_next_key'], value['wg_switch_at']), (gateway_key, None, None))
        status, value = self.call('GET', f'/nodes/{SIM}/peers', node=SIM)
        self.assertEqual((value['wg_public_key'], value['wg_next_key'], value['wg_switch_at']),
                         (current, following, now + notice))
        self.assertEqual(value['peers'][0]['wg_next_key'], None)
        with Connection(self.settings) as db:
            self.assertIn(f'PublicKey = {current}\n', authority.wireguard_peers(db, now + notice - 1)[0])
            # Scheduling again replaces the pending switch; cancelling drops it, once.
            authority.schedule_key_switch(db, SIM, third, now + notice + 60, now)
            row = db.execute('SELECT wg_next_key, wg_switch_at FROM node_link_nodes WHERE node_id = ?', (SIM,)).fetchone()
            self.assertEqual((authority.encoded_key(row['wg_next_key']), authority.unix(row['wg_switch_at'])),
                             (third, now + notice + 60))
            authority.cancel_key_switch(db, SIM, now)
            with self.assertRaises(authority.AuthorityError) as caught:
                authority.cancel_key_switch(db, SIM, now)
            self.assertEqual(caught.exception.status, 404)
            # Enrolling again states the whole identity and drops a pending switch.
            authority.schedule_key_switch(db, SIM, following, now + notice, now)
            authority.enroll(db, SIM, ADDRESSES[SIM], wg_public_key=current)
            self.assertIsNone(db.execute('SELECT wg_next_key FROM node_link_nodes WHERE node_id = ?',
                                         (SIM,)).fetchone()['wg_next_key'])
            authority.schedule_key_switch(db, SIM, following, now + notice, now)
            # From the switch time the next key is the node's key: the authority host's peers
            # carry it, and the current key is free for another node.
            self.assertIn(f'PublicKey = {following}\n', authority.wireguard_peers(db, now + notice)[0])
            row = db.execute('SELECT wg_public_key, wg_next_key, wg_switch_at FROM node_link_nodes WHERE node_id = ?',
                             (SIM,)).fetchone()
            self.assertEqual((authority.encoded_key(row['wg_public_key']), row['wg_next_key'], row['wg_switch_at']),
                             (following, None, None))
            with self.assertRaises(authority.AuthorityError) as caught:
                authority.cancel_key_switch(db, SIM, now + notice)
            self.assertEqual(caught.exception.status, 404, 'a switch whose time has come is done')
            authority.enroll(db, OTHER, ADDRESSES[OTHER], wg_public_key=current)
            authority.enroll(db, OTHER, ADDRESSES[OTHER])
            # A switch whose time has come by the authority's own clock, at the peer list.
            authority.schedule_key_switch(db, SIM, third, now + notice, now)
            with db.write_transaction():
                db.execute('UPDATE node_link_nodes SET wg_switch_at = ? WHERE node_id = ?',
                           (authority.moment(time.time() - 1), SIM))
        status, value = self.call('GET', f'/nodes/{GATEWAY}/peers', node=GATEWAY)
        self.assertEqual((value['peers'][0]['wg_public_key'], value['peers'][0]['wg_next_key'],
                          value['peers'][0]['wg_switch_at']), (third, None, None))

        env = {**os.environ, 'GOIP_DATABASE_URL': self.settings.database_url.get_secret_value()}

        def command(*args):
            result = subprocess.run([sys.executable, '-m', 'goipcontrol', 'node-wg-key-switch', *args], env=env,
                                    capture_output=True, text=True, timeout=20)
            return result.returncode, result.stdout.strip(), result.stderr.strip()

        started = int(time.time())
        code, out, _ = command(str(SIM), '--wg-public-key', following)
        self.assertEqual(code, 0)
        self.assertRegex(out, rf'^Node {SIM} switches to {following.replace("+", "[+]")} at (\d+) \(.*\+00:00\)\.$')
        at = int(out.split(' at ')[1].split()[0])
        self.assertTrue(started + 600 <= at <= int(time.time()) + 600, at)
        self.assertEqual(command(str(SIM), '--cancel'), (0, f'The key switch of node {SIM} is cancelled.', ''))
        self.assertEqual(command(str(SIM), '--cancel'), (1, '', f'Node {SIM} has no pending key switch'))
        code, _, error = command(str(SIM), '--wg-public-key', following, '--switch-at', str(int(time.time()) + 10))
        self.assertEqual((code, error), (1, 'A key switch is 300 s to 30 days ahead'))
        code, _, error = command(str(SIM), '--cancel', '--switch-at', str(int(time.time()) + 900))
        self.assertEqual((code, error), (1, '--switch-at goes with --wg-public-key'))
        code, out, _ = command(str(SIM), '--wg-public-key', following, '--switch-at', str(int(time.time()) + 900))
        self.assertEqual(code, 0, out)
        self.assertEqual(command(str(SIM))[0], 2, 'a key or --cancel')

        # The database holds the rules of a switch.
        with Connection(self.settings) as db:
            for update in ("wg_next_key = NULL",  # a time without a key
                           "wg_switch_at = NULL",  # a key without a time
                           "wg_next_key = wg_public_key",  # the current key
                           "wg_next_key = '\\x0102'::bytea",  # not 32 bytes
                           "wg_public_key = NULL, wg_endpoint = NULL"):  # no key to switch from
                with self.assertRaises(psycopg.errors.CheckViolation, msg=update):
                    with db.write_transaction():
                        db.execute(f'UPDATE node_link_nodes SET {update} WHERE node_id = ?', (SIM,))
            with self.assertRaises(psycopg.errors.UniqueViolation):
                with db.write_transaction():
                    db.execute('UPDATE node_link_nodes SET wg_next_key = (SELECT wg_next_key FROM node_link_nodes '
                               'WHERE node_id = ?), wg_switch_at = clock_timestamp() + interval \'1 hour\' '
                               'WHERE node_id = ?', (SIM, GATEWAY))

    def test_a_binding_through_a_transit_node(self):
        transit = OTHER
        with Connection(self.settings) as db:
            for node, status in ((GATEWAY, 400), (SIM, 400), (UUID(int=98), 404)):
                with self.assertRaises(authority.AuthorityError) as caught:
                    authority.add_binding(db, name='transit-remote', gateway_node=GATEWAY, gateway_wire_id=402,
                                          sim_node=SIM, sim_wire_id=502, transit_nodes=[node])
                self.assertEqual(caught.exception.status, status, node)
            route = authority.add_binding(db, name='transit-remote', gateway_node=GATEWAY, gateway_wire_id=402,
                                          sim_node=SIM, sim_wire_id=502, transit_nodes=[transit])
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

    def heartbeat(self, db, node, channels, now, epoch=5):
        body = {'epoch': epoch, 'channels': [{'node': str(peer), 'rtt_us': rtt} for peer, rtt in channels.items()]}
        return authority.heartbeat(db, node, ADDRESSES[node], body, now)

    def reported(self, node):
        with Connection(self.settings) as db:
            rows = db.execute('SELECT peer_id, rtt_us FROM node_link_channel_rtts WHERE node_id = ?', (node,)).fetchall()
        return {row['peer_id']: row['rtt_us'] for row in rows}

    def test_heartbeats_report_the_channel_rtts(self):
        self.register()
        path = f'/nodes/{GATEWAY}/heartbeat'
        channels = [{'node': str(SIM), 'rtt_us': 1500}, {'node': str(OTHER), 'rtt_us': 0},
                    {'node': str(GATEWAY), 'rtt_us': 7}, {'node': str(UUID(int=99)), 'rtt_us': 8}]
        self.assertEqual(self.call('POST', path, {'epoch': 5, 'channels': channels}), (200, {'epoch': 5}))
        self.assertEqual(self.reported(GATEWAY), {SIM: 1500, OTHER: 0}, 'not the node itself, nor a stranger')
        # Each report replaces the last; a heartbeat without channels reports none.
        self.call('POST', path, {'epoch': 5, 'channels': [{'node': str(OTHER), 'rtt_us': 60_000_000}]})
        self.assertEqual(self.reported(GATEWAY), {OTHER: 60_000_000})
        self.call('POST', path, {'epoch': 5})
        self.assertEqual(self.reported(GATEWAY), {})
        # A registration starts a process without channels.
        self.call('POST', path, {'epoch': 5, 'channels': [{'node': str(SIM), 'rtt_us': 1}]})
        self.register(epoch=6)
        self.assertEqual(self.reported(GATEWAY), {})
        # A full report fits in the body limit.
        many = [{'node': str(UUID(int=index + 1)), 'rtt_us': 60_000_000} for index in range(authority.CHANNEL_REPORTS)]
        self.assertEqual(self.call('POST', path, {'epoch': 6, 'channels': many})[0], 200)
        for channels in ({}, 'none', many + [{'node': str(SIM), 'rtt_us': 1}], [5], [{'node': str(SIM)}],
                         [{'node': str(SIM), 'rtt_us': 1, 'extra': 1}], [{'node': 5, 'rtt_us': 1}],
                         [{'node': str(UUID(int=0)), 'rtt_us': 1}], [{'node': 'not-a-uuid', 'rtt_us': 1}],
                         [{'node': str(SIM), 'rtt_us': -1}], [{'node': str(SIM), 'rtt_us': True}],
                         [{'node': str(SIM), 'rtt_us': 1.5}], [{'node': str(SIM), 'rtt_us': 60_000_001}],
                         [{'node': str(SIM), 'rtt_us': 1}, {'node': str(SIM), 'rtt_us': 2}]):
            with self.subTest(channels=str(channels)[:80]):
                self.assertEqual(self.call('POST', path, {'epoch': 6, 'channels': channels})[0], 400)
        # The database holds the same rules.
        with Connection(self.settings) as db:
            for node, peer, rtt in ((SIM, SIM, 1), (SIM, GATEWAY, -1), (SIM, GATEWAY, 60_000_001)):
                with self.assertRaises(psycopg.errors.CheckViolation):
                    with db.write_transaction():
                        db.execute('INSERT INTO node_link_channel_rtts(node_id, peer_id, rtt_us, reported_at) '
                                   'VALUES (?, ?, ?, clock_timestamp())', (node, peer, rtt))

    def test_the_authority_chooses_the_transit_node_by_the_reported_rtts(self):
        far = OTHER
        ADDRESSES[NEAR] = '127.7.0.6'
        self.addCleanup(ADDRESSES.pop, NEAR)
        with Connection(self.settings) as db:
            authority.enroll(db, NEAR, ADDRESSES[NEAR])
            for transits, status in (('not a list', 400), (str(far), 400), ([far, far], 400), ([far, GATEWAY], 400),
                                     ([UUID(int=index + 1) for index in range(9)], 400), ([far, UUID(int=98)], 404)):
                with self.assertRaises(authority.AuthorityError, msg=transits) as caught:
                    authority.add_binding(db, name='chosen-remote', gateway_node=GATEWAY, gateway_wire_id=402,
                                          sim_node=SIM, sim_wire_id=502, transit_nodes=transits)
                self.assertEqual(caught.exception.status, status, transits)
            authority.release_binding(db, self.route)
            route = authority.add_binding(db, name='chosen-remote', gateway_node=GATEWAY, gateway_wire_id=402,
                                          sim_node=SIM, sim_wire_id=502, transit_nodes=[far, NEAR], rtt_limit_ms=1000)
        # The binding lists its candidates in order and names the first until its first OPEN.
        status, value = self.call('GET', f'/nodes/{GATEWAY}/bindings')
        [item] = value['bindings']
        self.assertEqual((item['transit_node'], item['transit_candidates']), (str(far), [str(far), str(NEAR)]))

        # Each end holds channels to every candidate, and each candidate to both ends.
        def peers(node):
            status, value = self.call('GET', f'/nodes/{node}/peers', node=node)
            self.assertEqual(status, 200, value)
            return sorted(peer['node'] for peer in value['peers'])
        for node in (GATEWAY, SIM):
            self.assertEqual(peers(node), sorted([str(far), str(NEAR)]), node)
        for node in (far, NEAR):
            self.assertEqual(peers(node), sorted([str(GATEWAY), str(SIM)]), node)

        now = time.time()

        def opened(expected, generation):
            status, reply = self.open(route=route)
            self.assertEqual(status, 200, reply)
            self.assertEqual((reply['transit_node'], reply['generation']), (str(expected), generation))
            descriptor = RouteDescriptor(GATEWAY, UUID(item['gateway_line']), 402, SIM, UUID(item['sim_source']), 502,
                                         item['source_kind'], expected)
            grants.verify(bytes.fromhex(reply['grant']), descriptor, route_id=route, generation=generation,
                          keys=self.published(), receiver=SIM, now=time.time())
            return reply

        def refused(reason):
            status, reply = self.open(route=route)
            self.assertEqual(status, 409, reply)
            self.assertIn(reason, reply['error'])

        def measure(far_rtts, near_rtts, at=None):
            with Connection(self.settings) as db:
                for end, epoch, index in ((GATEWAY, 5, 0), (SIM, 1, 1)):
                    channels = {node: rtts[index] for node, rtts in ((far, far_rtts), (NEAR, near_rtts))
                                if rtts[index] is not None}
                    self.heartbeat(db, end, channels, now if at is None else at, epoch)

        # No candidate registered as public: refused, using no generation.
        self.register(port=None)
        self.register(SIM, 1, port=None)
        refused('registered as public')
        # Unmeasured: the first public candidate in the operator's order.
        self.register(NEAR, 3, port=7404)
        opened(NEAR, 1)
        self.register(far, 2, port=7403)
        opened(far, 2)
        # Measured by both ends: the lowest sum of the two channel RTTs, before the order.
        measure((100_000, 100_000), (30_000, 30_000))
        opened(NEAR, 3)
        # A renewal signs the transit node of the generation.
        status, renewed = self.call('POST', f'/bindings/{route}/grant', {'epoch': 5, 'generation': 3})
        self.assertEqual((status, renewed['transit_node']), (200, str(NEAR)), renewed)
        descriptor = RouteDescriptor(GATEWAY, UUID(item['gateway_line']), 402, SIM, UUID(item['sim_source']), 502,
                                     item['source_kind'], NEAR)
        grants.verify(bytes.fromhex(renewed['grant']), descriptor, route_id=route, generation=3,
                      keys=self.published(), receiver=SIM, now=time.time())
        status, value = self.call('GET', f'/nodes/{GATEWAY}/bindings')
        self.assertEqual(value['bindings'][0]['transit_node'], str(NEAR), 'the transit node of the generation')
        # The current transit node stays within 10 ms of the best, and goes beyond it.
        measure((25_000, 25_000), (30_000, 30_000))
        opened(NEAR, 4)
        measure((20_000, 20_000), (30_000, 30_000))
        opened(far, 5)
        # The margin is a tenth of the best estimate when that is more than 10 ms.
        measure((250_000, 250_000), (230_000, 230_000))
        opened(far, 6)
        measure((250_000, 250_000), (220_000, 220_000))
        opened(NEAR, 7)
        # A candidate whose estimate reaches the limit is left out; an unmeasured one is not.
        measure((10_000, None), (500_000, 500_000))
        opened(far, 8)
        measure((500_000, 500_000), (600_000, 600_000))
        refused('under its RTT limit')
        # A report from one end only, or an old one, does not measure a candidate.
        measure((None, 400_000), (1, None))
        opened(far, 9)
        measure((500_000, 500_000), (1, 1), at=now - authority.RTT_REPORT_SECONDS - 1)
        opened(far, 10)
        # A candidate that registered again without a listen port takes no part.
        measure((300_000, 300_000), (1, 1))
        self.register(NEAR, 4, port=None)
        opened(far, 11)
        self.register(NEAR, 5, port=7404)
        opened(NEAR, 12)
        # A candidate's own report of the two ends counts for nothing.
        measure((None, None), (30_000, 30_000))
        with Connection(self.settings) as db:
            self.heartbeat(db, far, {GATEWAY: 1, SIM: 1}, now, 2)
        opened(NEAR, 13)
        # The ends registered again: their reports are gone, and the order decides.
        self.register(epoch=6, port=None)
        self.register(SIM, 2, port=None)
        status, reply = self.call('POST', f'/bindings/{route}/open', {'epoch': 6})
        self.assertEqual((status, reply['transit_node']), (200, str(far)), reply)
        with Connection(self.settings) as db:
            generation = db.execute('SELECT generation FROM node_link_bindings WHERE route_id = ?',
                                    (route,)).fetchone()['generation']
            self.assertEqual(generation, 14, 'every refused OPEN used no generation')
            # The binding's transit node is always one of its candidates.
            with self.assertRaises(psycopg.errors.ForeignKeyViolation):
                with db.write_transaction():
                    db.execute('UPDATE node_link_bindings SET transit_node = ? WHERE route_id = ?', (OTHER, self.route))
            # Without a limit of its own, a binding's limit is the 2000 ms ceiling: the current
            # transit node at exactly 2000 ms is left out, though within the margin of the best.
            with db.write_transaction():
                db.execute('UPDATE node_link_bindings SET rtt_limit_ms = NULL WHERE route_id = ?', (route,))
            for end, epoch in ((GATEWAY, 6), (SIM, 2)):
                self.heartbeat(db, end, {far: 1_000_000, NEAR: 950_000}, now, epoch)
        status, reply = self.call('POST', f'/bindings/{route}/open', {'epoch': 6})
        self.assertEqual((status, reply['transit_node'], reply['generation']), (200, str(NEAR), 15), reply)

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

    def leg(self, generation, role='owner', **fields):
        record = {'role': role, 'epoch': 5, 'route_id': self.route, 'generation': generation,
                  'peer_node': str(SIM if role == 'owner' else GATEWAY), 'delivery': 'reported',
                  'opened_at': self.now - 30, 'live_at': self.now - 29}
        return {**record, **fields}

    def report(self, legs, node=GATEWAY, epoch=5):
        return self.call('POST', f'/nodes/{node}/legs', {'epoch': epoch, 'legs': legs}, node=node)

    def test_the_authority_joins_both_ends_records_of_each_generation(self):
        """NL-27, NL-40: each issued generation is recorded; each end reports its records,
        refused one by one; a record keeps its first close; the join shows what is missing."""
        self.register()
        self.register(SIM, epoch=3)
        _, first = self.open()
        renewed = self.call('POST', f'/bindings/{self.route}/grant', {'epoch': 5, 'generation': 1})[1]
        self.open()
        self.open()
        with Connection(self.settings) as db:
            issued = db.execute('SELECT generation, gateway_epoch, transit_node, issued_at, not_after, renewals '
                                'FROM node_link_generations WHERE route_id = ? ORDER BY generation',
                                (self.route,)).fetchall()
        self.assertEqual([(row['generation'], row['gateway_epoch'], row['transit_node'], row['renewals'])
                          for row in issued], [(1, 5, None, 1), (2, 5, None, 0), (3, 5, None, 0)])
        self.assertEqual(issued[0]['issued_at'], authority.moment(first['issued_at']))
        self.assertEqual(issued[0]['not_after'], authority.moment(renewed['not_after']))

        closed = {'closed_at': self.now - 10, 'closed_by': 'remote', 'close_reason': 'card_lost'}
        path = {'rtt_us': 41000, 'rttvar_us': 9000, 'samples': 6, 'lost': 0}
        status, reply = self.report([
            self.leg(1, **closed, bank_lost=True, exchange_open=True, observed='bank_card_tcp_unacked', path=path),
            self.leg(2),
            self.leg(9),
            self.leg(1, role='card'),
            dict(self.leg(1), role='bank'),
            self.leg(3, epoch=6),
        ])
        self.assertEqual(status, 200, reply)
        self.assertEqual(reply['accepted'], 2)
        self.assertEqual([(item['index'], item['error']) for item in reply['refused']], [
            (2, f'Generation 9 of route {self.route} was not issued'),
            (3, f'This node is not the card end of route {self.route}'),
            (4, '`role` must be owner or card'),
            (5, 'Epoch 6 is newer than the registered epoch')])
        # The card end reports from an earlier epoch too: the restart closed that leg.
        status, reply = self.report([
            self.leg(1, role='card', epoch=3, closed_at=self.now - 11, closed_by='local', close_reason='normal',
                     exchange_open=False),
            self.leg(2, role='card', epoch=2, closed_at=self.now - 5, closed_by='restart',
                     close_reason='node_restarted')], node=SIM, epoch=3)
        self.assertEqual((status, reply), (200, {'accepted': 2, 'refused': []}))
        # A record of the same leg from an earlier epoch: the join shows the latest epoch's.
        self.assertEqual(self.report([self.leg(1, role='card', epoch=2)], node=SIM, epoch=3)[1]['accepted'], 1)
        # A later report of a closed record changes nothing; an open one gets its close.
        self.report([self.leg(1, closed_at=self.now, closed_by='local', close_reason='normal', bank_lost=False,
                              path=None),
                     self.leg(2, closed_at=self.now - 4, closed_by='channel', close_reason='channel_lost',
                              bank_lost=True)])

        with Connection(self.settings) as db:
            joined = authority.route_legs(db, self.route)
            self.assertEqual(authority.route_legs(db, self.route, limit=1)['generations'][0]['generation'], 3)
        self.assertEqual((joined['route_id'], joined['name'], joined['gateway_node'], joined['sim_node'],
                          joined['generation']), (self.route, 'binding-remote', str(GATEWAY), str(SIM), 3))
        third, second, first = joined['generations']
        self.assertEqual((first['owner']['closed_by'], first['owner']['close_reason'], first['owner']['bank_lost'],
                          first['owner']['exchange_open'], first['owner']['observed'], first['owner']['path']),
                         ('remote', 'card_lost', True, True, 'bank_card_tcp_unacked', path))
        self.assertEqual((first['card']['node'], first['card']['epoch'], first['card']['closed_by']),
                         (str(SIM), 3, 'local'))
        self.assertEqual(first['issued']['renewals'], 1)
        self.assertEqual(first['findings'], ['outcome_unknown'])
        self.assertEqual((second['owner']['closed_by'], second['owner']['bank_lost'], second['card']['closed_by']),
                         ('channel', True, 'restart'))
        self.assertEqual(second['findings'], ['outcome_unknown'])
        self.assertEqual((third['owner'], third['card'], third['findings']), (None, None, ['owner_not_reported']))

        # An open owner record whose card end never reported.
        self.report([self.leg(3)])
        with Connection(self.settings) as db:
            third = authority.route_legs(db, self.route)['generations'][0]
        self.assertEqual(third['findings'], ['card_not_reported', 'open'])
        # Without an OPEN_ACK the owner cannot tell whether the card end held the leg.
        self.open()
        self.report([self.leg(4, live_at=None)])
        with Connection(self.settings) as db:
            self.assertEqual(authority.route_legs(db, self.route)['generations'][0]['findings'], ['open'])
            third = authority.route_legs(db, self.route)['generations'][1]

        # The portal's read is for administrators; the CLI prints the same join.
        with Connection(self.settings) as db:
            admin = {'role': 'admin'}
            self.assertEqual(authority.read_route_legs(db, admin, str(self.route), {})['generations'][1], third)
            self.assertEqual(len(authority.read_route_legs(db, admin, str(self.route), {'limit': '2'})['generations']),
                             2)
            for user, route, query, status in (({'role': 'operator'}, str(self.route), {}, 403),
                                               (admin, 'x', {}, 404), (admin, '999999', {}, 404),
                                               (admin, str(self.route), {'limit': '0'}, 422),
                                               (admin, str(self.route), {'limit': '101'}, 422)):
                with self.subTest(user=user, route=route, query=query):
                    with self.assertRaises(Exception) as caught:
                        authority.read_route_legs(db, user, route, query)
                    self.assertEqual(caught.exception.status, status)
        printed = subprocess.run([sys.executable, '-m', 'goipcontrol', 'node-route-legs', str(self.route),
                                  '--limit', '2'], capture_output=True, text=True,
                                 env={**os.environ, 'GOIP_DATABASE_URL': self.settings.database_url.get_secret_value()})
        self.assertEqual(printed.returncode, 0, printed.stderr)
        self.assertEqual(json.loads(printed.stdout)['generations'][1:], [third])

    def test_generations_that_ended_long_ago_leave_the_join_whole(self):
        """NL-40: the daily prune removes a generation 30 days after its last grant ended and its
        ends last reported it closed, on the authority's clock, with both ends' records at once."""
        day = 86400
        old, recent = self.now - 31 * day, self.now - 29 * day
        with Connection(self.settings) as db:
            other = authority.add_binding(db, name='binding-other', gateway_node=GATEWAY, gateway_wire_id=402,
                                          sim_node=SIM, sim_wire_id=502)

            def issued(route, generation, not_after):
                db.execute('INSERT INTO node_link_generations (route_id, generation, gateway_epoch, issued_at, '
                           'not_after) VALUES (?, ?, 1, ?, ?)',
                           (route, generation, authority.moment(not_after - 600), authority.moment(not_after)))

            def reported(generation, role, reported_at, *, closed=True, route=self.route):
                node, peer = (GATEWAY, SIM) if role == 'owner' else (SIM, GATEWAY)
                # The node's own clock is far off: only the authority's times count.
                at = authority.moment(self.now + 300 * day)
                db.execute('INSERT INTO node_link_leg_reports (node_id, role, epoch, route_id, generation, peer_node, '
                           'opened_at, closed_at, closed_by, close_reason, reported_at) '
                           'VALUES (?, ?, 1, ?, ?, ?, ?, ?, ?, ?, ?)',
                           (node, role, route, generation, peer, at, at if closed else None,
                            'local' if closed else None, 'normal' if closed else None,
                            authority.moment(reported_at)))

            for generation in (1, 2, 3, 5):
                issued(self.route, generation, old)
            issued(self.route, 4, recent)
            issued(other, 1, self.now)
            reported(1, 'owner', old)       # 1: ended long ago at both ends: removed
            reported(1, 'card', old)
            reported(2, 'owner', old)       # 2: the card device end still open: kept
            reported(2, 'card', old, closed=False)
            reported(3, 'owner', recent)    # 3: reported closed lately: kept
            reported(4, 'owner', old)       # 4: its grant ended lately: kept
            # 5: issued long ago, never reported: removed
            reported(6, 'owner', old)       # 6: not issued here, ended long ago: removed
            reported(7, 'owner', old)       # 7: not issued here, the card end reported lately: kept
            reported(7, 'card', recent)
            reported(1, 'owner', self.now, route=other)

        def kept():
            with Connection(self.settings) as db:
                return (sorted((row['route_id'] == other, row['generation']) for row in db.execute(
                            'SELECT route_id, generation FROM node_link_generations').fetchall()),
                        sorted((row['route_id'] == other, row['generation'], row['role']) for row in db.execute(
                            'SELECT route_id, generation, role FROM node_link_leg_reports').fetchall()))

        env = {**os.environ, 'GOIP_DATABASE_URL': self.settings.database_url.get_secret_value()}
        result = subprocess.run([sys.executable, '-m', 'goipcontrol', 'prune-device-connections'],
                                env=env, capture_output=True, text=True, timeout=30)
        self.assertEqual((result.returncode, result.stderr), (0, ''))
        self.assertEqual(kept(), ([(False, 2), (False, 3), (False, 4), (True, 1)],
                                  [(False, 2, 'card'), (False, 2, 'owner'), (False, 3, 'owner'), (False, 4, 'owner'),
                                   (False, 7, 'card'), (False, 7, 'owner'), (True, 1, 'owner')]))
        with Connection(self.settings) as db:
            self.assertEqual([item['generation'] for item in authority.route_legs(db, self.route)['generations']],
                             [7, 4, 3, 2])
            # Two days on, all but the open one have ended long enough.
            self.assertEqual(authority.prune(db, self.now + 2 * day), {'generations': 3, 'reports': 4, 'issued': 2})
            self.assertEqual(authority.prune(db, self.now + 2 * day), {'generations': 0, 'reports': 0, 'issued': 0})
        self.assertEqual(kept(), ([(False, 2), (True, 1)], [(False, 2, 'card'), (False, 2, 'owner'), (True, 1, 'owner')]))

    def test_a_new_registration_closes_the_earlier_processs_open_records(self):
        """NL-40: a node's process ends with its legs. Its next registration closes the records
        it left open, the outcome unknown, until the node reports how they really ended."""
        self.register()
        self.register(SIM, epoch=3)
        self.open()
        self.open()
        self.report([self.leg(1), self.leg(2, closed_at=self.now - 3, closed_by='local', close_reason='normal',
                                          bank_lost=False, exchange_open=False)])
        self.report([self.leg(1, role='card', epoch=3)], node=SIM, epoch=3)

        def records():
            with Connection(self.settings) as db:
                return {(row['role'], row['generation']): row for row in db.execute(
                    'SELECT role, generation, closed_at, closed_by, close_reason, exchange_open, bank_lost '
                    'FROM node_link_leg_reports WHERE route_id = ?', (self.route,)).fetchall()}

        def ended(key):
            row = records()[key]
            return (row['closed_by'], row['close_reason'], row['exchange_open'], row['bank_lost'])

        # The same epoch again closes nothing.
        self.assertEqual(self.register()[0], 200)
        self.assertIsNone(records()[('owner', 1)]['closed_at'])
        self.assertEqual(self.register(epoch=6)[0], 200)
        self.assertEqual(ended(('owner', 1)), ('restart', 'node_restarted', None, None))
        presumed = records()[('owner', 1)]['closed_at']
        self.assertIsNotNone(presumed)
        self.assertEqual(ended(('owner', 2)), ('local', 'normal', False, False), 'a closed record keeps its close')
        self.assertIsNone(records()[('card', 1)]['closed_at'], "another node's record stays open")
        with Connection(self.settings) as db:
            self.assertEqual(authority.route_legs(db, self.route)['generations'][1]['findings'],
                             ['open', 'outcome_unknown'])

        # The earlier process's own report of the close replaces the presumed one, once.
        self.report([self.leg(1, closed_at=self.now - 1, closed_by='restart', close_reason='node_restarted')], epoch=6)
        self.assertEqual(records()[('owner', 1)]['closed_at'], presumed, 'one presumed close does not replace another')
        self.report([self.leg(1, closed_at=self.now - 2, closed_by='channel', close_reason='channel_lost',
                              bank_lost=True, exchange_open=True)], epoch=6)
        self.assertEqual(ended(('owner', 1)), ('channel', 'channel_lost', True, True))
        self.report([self.leg(1, closed_at=self.now, closed_by='local', close_reason='normal', bank_lost=False,
                              exchange_open=False)], epoch=6)
        self.assertEqual(ended(('owner', 1)), ('channel', 'channel_lost', True, True))

    def test_leg_reports_that_the_authority_refuses(self):
        self.register()
        self.register(SIM, epoch=3)
        self.open()
        good = self.leg(1)
        self.assertEqual(self.report([good], epoch=4)[0], 409)
        self.assertEqual(self.call('POST', f'/nodes/{SIM}/legs', {'epoch': 5, 'legs': [good]})[0], 403)
        self.assertEqual(self.report([])[0], 400)
        self.assertEqual(self.report([good] * (authority.LEG_REPORTS + 1))[0], 400)
        self.assertEqual(self.call('POST', f'/nodes/{GATEWAY}/legs', {'epoch': 5, 'legs': {}})[0], 400)
        # Records of the wrong form are refused one by one.
        bad = [dict(good, extra=1), {'role': 'owner'}, dict(good, route_id=True), dict(good, route_id=0),
               dict(good, epoch=0), dict(good, generation=2 ** 32), dict(good, peer_node=7),
               dict(good, peer_node='not a node'), dict(good, opened_at='now'), dict(good, opened_at=None),
               dict(good, live_at=self.now + 500 * 86400), dict(good, delivery='maybe'),
               dict(good, closed_at=self.now), dict(good, closed_by='local', close_reason='normal'),
               dict(good, closed_at=self.now, closed_by='local', close_reason='no spaces'),
               dict(good, closed_at=self.now, closed_by='later', close_reason='normal'),
               dict(good, closed_at=self.now, closed_by='local', close_reason='x' * 65),
               dict(good, observed='x' * 257), dict(good, observed='line\nbreak'), dict(good, bank_lost='yes'),
               dict(good, exchange_open=1),
               dict(good, path={'rtt_us': 1}),
               dict(good, path={'rtt_us': -1, 'rttvar_us': 0, 'samples': 1, 'lost': 0}),
               dict(good, path={'rtt_us': 1, 'rttvar_us': 0, 'samples': 2 ** 31, 'lost': 0}), 'leg']
        for start in range(0, len(bad), authority.LEG_REPORTS):
            batch = bad[start:start + authority.LEG_REPORTS]
            status, reply = self.report(batch)
            self.assertEqual(status, 200, reply)
            self.assertEqual((reply['accepted'], [item['index'] for item in reply['refused']]),
                             (0, list(range(len(batch)))), [item['error'] for item in reply['refused']])
        # Only the owner end reports a bank loss or a path, from the node that is the card end too.
        card = self.leg(1, role='card', epoch=3)
        status, reply = self.report([dict(card, bank_lost=False),
                                     dict(card, path={'rtt_us': 1, 'rttvar_us': 0, 'samples': 1, 'lost': 0})],
                                    node=SIM, epoch=3)
        self.assertEqual((status, [(item['index'], item['error']) for item in reply['refused']]),
                         (200, [(0, 'Only the owner end reports `bank_lost`'),
                                (1, 'Only the owner end reports a path, with at most 2^31 samples')]))
        with Connection(self.settings) as db:
            count = db.execute('SELECT count(*) AS n FROM node_link_leg_reports').fetchone()['n']
        self.assertEqual(count, 0)
        self.assertEqual(self.report([good]), (200, {'accepted': 1, 'refused': []}))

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
        self.assertEqual(self.call('POST', path, raw=b'{' + b' ' * authority.MAX_BODY + b'}')[0], 413)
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


class TransitSelectionMigrationTests(PostgresCase):
    def test_a_named_transit_node_becomes_the_first_candidate(self):
        migrate(self.settings, target=48)
        with Connection(self.settings) as db, db.write_transaction():
            for node, address in ADDRESSES.items():
                db.execute('INSERT INTO node_link_nodes(node_id, tunnel_address) VALUES (?, ?)', (node, address))
            through = db.execute(
                'INSERT INTO node_link_bindings(name, gateway_node, gateway_wire_id, sim_node, sim_wire_id, '
                'transit_node) VALUES (?, ?, ?, ?, ?, ?) RETURNING route_id',
                ('through', GATEWAY, 401, SIM, 501, OTHER)).fetchone()['route_id']
            db.execute('INSERT INTO node_link_bindings(name, gateway_node, gateway_wire_id, sim_node, sim_wire_id) '
                       'VALUES (?, ?, ?, ?, ?)', ('direct', GATEWAY, 402, SIM, 502))
        migrate(self.settings)
        with Connection(self.settings) as db:
            rows = db.execute('SELECT route_id, node_id, rank FROM node_link_binding_transits').fetchall()
            self.assertEqual([(row['route_id'], row['node_id'], row['rank']) for row in rows], [(through, OTHER, 0)])
            self.assertEqual(authority.bindings(db, GATEWAY, ADDRESSES[GATEWAY])['bindings'][0]['transit_candidates'],
                             [str(OTHER)])
