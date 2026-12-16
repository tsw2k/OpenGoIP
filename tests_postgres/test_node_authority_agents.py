"""The Node Link authority with site agent processes (NL-10, NL-17, NL-22, NL-27).

The authority runs as in production: PostgreSQL, uvicorn on its tunnel address, no
proxy headers. A gateway agent and a SIM agent, built from ``agent/``, call it from
their own loopback addresses. The binding exists only at the authority. Set
``GOIP_AGENT_BINARY`` to the agent binary to run this module; without it the tests skip.
"""

import base64
import json
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import threading
import time
import unittest
from unittest import mock
from uuid import UUID

import uvicorn

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from goipcontrol import node_authority as authority
from goipcontrol.database import Connection, migrate
from goipcontrol.settings import Settings

from test_foundation import PostgresCase


ROOT = Path(__file__).resolve().parents[1]
AGENT = os.environ.get('GOIP_AGENT_BINARY')
# The root helper of `agent/wireguard`, built beside the agent by `cargo build --workspace`.
WG = None if AGENT is None else str(Path(AGENT).with_name('opengoip-wg'))
GATEWAY = UUID('11111111-1111-1111-1111-111111111111')
SIM = UUID('22222222-2222-2222-2222-222222222222')
TRANSIT = UUID('33333333-3333-3333-3333-333333333333')
SECOND = UUID('44444444-4444-4444-4444-444444444444')
GATEWAY_IP, SIM_IP, TRANSIT_IP, AUTHORITY_IP = '127.9.0.1', '127.9.0.2', '127.9.0.3', '127.9.0.9'
SECOND_IP = '127.9.0.4'
SCENARIO = 'startup_select_get_response_tcp_rc4'


def public_key(private):
    """The WireGuard public key of `private`, as `wg pubkey` prints it."""
    return base64.b64encode(X25519PrivateKey.from_private_bytes(private).public_key().public_bytes_raw()).decode()


def stack():
    document = json.loads((ROOT / 'agent' / 'vectors' / 'stack.json').read_text(encoding='utf-8'))
    scenario = next(item for item in document['scenarios'] if item['name'] == SCENARIO)
    registrations = {item['name']: bytes.fromhex(item['chunks'][0][1]) for item in scenario['connections']}
    return document, registrations


def endpoints(document, role):
    text = ''
    for entry in document['endpoints']:
        if entry['role'] != role or not entry['readable']:
            continue
        text += (f"[endpoint]\ngeneration = {entry['generation']}\ndevice_id = {entry['device_id']}\n"
                 f"ordinal = {entry['ordinal']}\nrole = {'line' if role == 2 else 'bank'}\n"
                 f"wire_id = {entry['wire_id']}\ntransport = {entry['transport']}\npassword = {entry['password']}\n")
        if entry['cipher']:
            text += f"key = {entry['cipher']}\n"
        if entry['source_ip'] is not None:
            text += 'source_ip = 127.0.0.1\n'
    return text


class Agent:
    def __init__(self, directory, name, config):
        path = Path(directory) / f'{name}.conf'
        path.write_text(config, encoding='utf-8')
        self.process = subprocess.Popen([AGENT, '--config', str(path)], stdout=subprocess.DEVNULL,
                                        stderr=subprocess.PIPE, text=True)
        self.lines = []
        self.reader = threading.Thread(target=self.read, daemon=True)
        self.reader.start()

    def read(self):
        for line in self.process.stderr:
            self.lines.append(line.rstrip('\n'))

    def wait_for(self, prefix, count=1, seconds=15.0):
        deadline = time.monotonic() + seconds
        while sum(line.startswith(prefix) for line in list(self.lines)) < count:
            if time.monotonic() > deadline:
                raise AssertionError(f'no {count} x {prefix!r} in {self.lines}')
            time.sleep(0.02)

    def with_prefix(self, prefix):
        return [line for line in list(self.lines) if line.startswith(prefix)]

    def stop(self):
        self.process.terminate()
        code = self.process.wait(10)
        self.reader.join(5)
        self.process.stderr.close()
        return code

    def kill(self):
        if self.process.poll() is None:
            self.process.kill()
            self.process.wait(10)
        self.reader.join(5)
        self.process.stderr.close()


class AuthorityCase(PostgresCase):
    """The authority on PostgreSQL and uvicorn with a direct binding of GATEWAY and SIM."""

    def setUp(self):
        super().setUp()
        migrate(self.settings)
        self.settings = Settings(database_url=self.settings.database_url.get_secret_value(),
                                 node_authority_wrapping_key='ef' * 32)
        now = int(time.time())
        with Connection(self.settings) as db:
            authority.enroll(db, GATEWAY, GATEWAY_IP)
            authority.enroll(db, SIM, SIM_IP)
            authority.add_key(db, self.settings, not_before=now - 60, not_after=now + 3600)
            self.route = authority.add_binding(db, name='binding-remote', gateway_node=GATEWAY, gateway_wire_id=401,
                                               sim_node=SIM, sim_wire_id=501, ghsfvt_long=True)
        with socket.socket() as probe:
            probe.bind((AUTHORITY_IP, 0))
            self.port = probe.getsockname()[1]
        server = uvicorn.Server(uvicorn.Config(authority.application(self.settings), host=AUTHORITY_IP,
                                               port=self.port, proxy_headers=False, access_log=False,
                                               log_level='warning'))
        thread = threading.Thread(target=server.run, daemon=True)
        thread.start()
        while not server.started:
            time.sleep(0.02)

        def stop():
            server.should_exit = True
            thread.join(10)
        self.addCleanup(stop)
        self.directory = tempfile.mkdtemp(prefix='goip-agents-')

    def config(self, node, address, extra, document, role):
        # No [peer]: the peers come from the authority, as the bindings do.
        return (f'node = {node}\nepoch_file = {self.directory}/{node}.epoch\ndevice_networks = 127.0.0.1\n'
                f'device_host = {address}\ntransports = tcp_rc4:56300\ntunnel_address = {address}\n'
                f'ping_interval = 1\nredial = 0.2\nauthority = {AUTHORITY_IP}:{self.port}\nauthority_interval = 1\n'
                f'{extra}' + endpoints(document, role))

    def agent(self, name, config):
        agent = Agent(self.directory, name, config)
        self.addCleanup(agent.kill)
        return agent

    def joined(self):
        """The authority's join of the route's generations with both ends' leg records (NL-40),
        oldest first."""
        with Connection(self.settings) as db:
            return authority.route_legs(db, self.route)['generations'][::-1]

    def ends(self, item):
        return tuple((end['closed_by'], end['close_reason']) for end in (item['owner'], item['card']))

    def generation(self):
        with Connection(self.settings) as db:
            return db.execute('SELECT generation FROM node_link_bindings WHERE route_id = ?',
                              (self.route,)).fetchone()['generation']


@unittest.skipUnless(AGENT, 'Set GOIP_AGENT_BINARY to the opengoip-agent binary')
class AuthorityWithAgentsTests(AuthorityCase):
    def test_agents_open_the_binding_with_grants_of_the_authority(self):
        document, registrations = stack()
        gateway_config = self.config(GATEWAY, GATEWAY_IP, 'listen = 7400\n', document, 2)
        sim_config = self.config(SIM, SIM_IP, '', document, 1)
        sim = self.agent('sim', sim_config)
        sim.wait_for('grant_keys')
        # Before the gateway registered, the SIM site knows it with no listen port.
        sim.wait_for(f'peer_added peer={GATEWAY} address={GATEWAY_IP} port=-')
        bank = socket.create_connection((SIM_IP, 56300))
        self.addCleanup(bank.close)
        bank.sendall(registrations['bank'])
        for round in (1, 2):
            gateway = self.agent('gateway', gateway_config)
            gateway.wait_for(f'binding_added binding=binding-remote route={self.route}')
            # The peers come from the authority: the SIM site is NAT and dials the gateway
            # once the gateway registered its listen port.
            gateway.wait_for(f'peer_added peer={SIM} address={SIM_IP} port=-')
            sim.wait_for(f'peer_changed peer={GATEWAY} address={GATEWAY_IP} port=7400')
            gateway.wait_for('channel_up')
            sim.wait_for('channel_up', round)
            line = socket.create_connection((GATEWAY_IP, 56300))
            line.sendall(registrations['line'])
            sim.wait_for('leg_opened', round)
            self.assertTrue(sim.with_prefix('leg_opened')[-1].startswith(
                f'leg_opened route={self.route} generation={round} '), sim.lines)
            self.assertEqual(self.generation(), round)
            if round == 1:
                self.assertEqual(gateway.stop(), 0, gateway.lines)
                sim.wait_for('channel_down', round)
                line.close()
        with Connection(self.settings) as db:
            nodes = {row['node_id']: row for row in db.execute(
                'SELECT node_id, epoch, listen_port FROM node_link_nodes').fetchall()}
        self.assertEqual((nodes[GATEWAY]['epoch'], nodes[GATEWAY]['listen_port']), (2, 7400))
        self.assertEqual((nodes[SIM]['epoch'], nodes[SIM]['listen_port']), (1, None))

        # Released at the authority: the gateway drops the binding and closes the route.
        with Connection(self.settings) as db:
            authority.release_binding(db, self.route)
        gateway.wait_for(f'binding_released binding=binding-remote route={self.route}')
        gateway.wait_for('route_closed')
        # No live binding is left between the two sites: neither keeps the other as a peer.
        gateway.wait_for(f'peer_removed peer={SIM} address={SIM_IP} port=-')
        sim.wait_for(f'peer_removed peer={GATEWAY} address={GATEWAY_IP} port=7400')
        sim.wait_for('channel_down', 2)
        gateway.wait_for('channel_down')
        downs = gateway.with_prefix('channel_down') + sim.with_prefix('channel_down')
        self.assertTrue(any(line.endswith('reason=peer_removed') for line in downs), downs)
        self.assertEqual(self.generation(), 3, 'the release raised the generation')
        time.sleep(2)
        self.assertEqual(self.generation(), 3, 'no OPEN after the release')
        self.assertEqual(gateway.stop(), 0, gateway.lines)
        self.assertEqual(sim.stop(), 0, sim.lines)
        line.close()

        # Each agent reported its end of each leg, the last records as it stopped (NL-40).
        # The first gateway process stopped with its leg open: its next registration closed
        # that record, the outcome unknown; the SIM site saw the channel go.
        first, second = self.joined()
        self.assertEqual((first['owner']['epoch'], first['card']['epoch'], second['owner']['epoch']), (1, 1, 2))
        self.assertEqual(self.ends(first), (('restart', 'node_restarted'), ('channel', 'channel_lost')))
        self.assertEqual(first['findings'], ['outcome_unknown'])
        # The release ends the second leg by the gateway's own check or by the channel the SIM
        # site drops, whichever comes first.
        self.assertIn(second['owner']['closed_by'], ('local', 'channel'))
        self.assertNotIn('open', second['findings'])
        self.assertNotIn('card_not_reported', second['findings'])
        for agent in (gateway, sim):
            self.assertEqual(agent.with_prefix('leg_report_'), [])

    def test_each_site_and_the_authority_host_write_their_wireguard_peers(self):
        keys = {GATEWAY: base64.b64encode(bytes([0x61]) * 32).decode(), SIM: public_key(bytes([9]) * 32)}
        with Connection(self.settings) as db:
            authority.enroll(db, GATEWAY, GATEWAY_IP, wg_public_key=keys[GATEWAY], wg_endpoint='198.51.100.1:51820')
            authority.enroll(db, SIM, SIM_IP, wg_public_key=keys[SIM])
        document, _ = stack()
        files = {node: f'{self.directory}/{node}-wg.conf' for node in (GATEWAY, SIM)}
        gateway = self.agent('gateway', self.config(GATEWAY, GATEWAY_IP, f'listen = 7400\nwireguard_peers = '
                                                    f'{files[GATEWAY]}\n', document, 2))
        sim = self.agent('sim', self.config(SIM, SIM_IP, f'wireguard_peers = {files[SIM]}\n', document, 1))
        gateway.wait_for(f'wireguard_peers path={files[GATEWAY]} peers=1')
        sim.wait_for(f'wireguard_peers path={files[SIM]} peers=1')
        with open(files[GATEWAY]) as file:
            self.assertTrue(file.read().endswith(
                f'[Peer]\n# node {SIM}\nPublicKey = {keys[SIM]}\nAllowedIPs = {SIM_IP}/32\n'))
        with open(files[SIM]) as file:
            self.assertTrue(file.read().endswith(
                f'[Peer]\n# node {GATEWAY}\nPublicKey = {keys[GATEWAY]}\nAllowedIPs = {GATEWAY_IP}/32\n'
                'Endpoint = 198.51.100.1:51820\nPersistentKeepalive = 25\n'), 'the NAT site keeps it alive')

        # The authority host's peers pass the same root helper as a site's.
        with Connection(self.settings) as db:
            text, count = authority.wireguard_peers(db, time.time())
        self.assertEqual(count, 2)
        directory = Path(self.directory)
        (directory / 'authority-wg.conf').write_text(text)
        (directory / 'base.conf').write_text(
            f'[Interface]\nAddress = {AUTHORITY_IP}/32\nPrivateKey = {base64.b64encode(bytes([9]) * 32).decode()}\n'
            'ListenPort = 51820\n')
        wg = directory / 'wg'
        wg.write_text(f'#!/bin/sh\ncp "$3" {directory}/wg-seen\n')
        wg.chmod(0o755)
        for peers, applied in (('authority-wg.conf', 2), (f'{SIM}-wg.conf', 1)):
            result = subprocess.run([WG, 'apply', '--interface', 'wg-ogip', '--network', '127.9.0.0/16',
                                     '--base', str(directory / 'base.conf'), '--peers', str(directory / peers),
                                     '--merged', str(directory / 'merged.conf'), '--wg', str(wg)],
                                    capture_output=True, text=True, timeout=20)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertTrue(result.stderr.startswith(f'wireguard_applied interface=wg-ogip peers={applied}'),
                            result.stderr)
        self.assertIn(f'AllowedIPs = {GATEWAY_IP}/32\nEndpoint = 198.51.100.1:51820\n',
                      (directory / 'wg-seen').read_text())

        # Released: no live binding, no peer.
        with Connection(self.settings) as db:
            authority.release_binding(db, self.route)
        gateway.wait_for(f'wireguard_peers path={files[GATEWAY]} peers=0')
        sim.wait_for(f'wireguard_peers path={files[SIM]} peers=0')
        self.assertEqual(gateway.stop(), 0, gateway.lines)
        self.assertEqual(sim.stop(), 0, sim.lines)

    def test_the_sites_and_the_authority_host_switch_to_the_next_key_at_its_time(self):
        base_private, next_private = bytes([0x41]) * 32, bytes([0x42]) * 32
        current, following = public_key(base_private), public_key(next_private)
        gateway_key = base64.b64encode(bytes([0x61]) * 32).decode()
        with Connection(self.settings) as db:
            authority.enroll(db, GATEWAY, GATEWAY_IP, wg_public_key=gateway_key, wg_endpoint='198.51.100.1:51820')
            authority.enroll(db, SIM, SIM_IP, wg_public_key=current)
            # Scheduled as the operator does, with the clock moved back by all but 6 s of the
            # notice, so that the switch comes during the test.
            switch_at = int(time.time()) + 6
            authority.schedule_key_switch(db, SIM, following, switch_at,
                                          switch_at - authority.KEY_SWITCH_NOTICE_SECONDS)
        document, _ = stack()
        files = {node: f'{self.directory}/{node}-wg.conf' for node in (GATEWAY, SIM)}
        gateway = self.agent('gateway', self.config(GATEWAY, GATEWAY_IP, f'listen = 7400\nwireguard_peers = '
                                                    f'{files[GATEWAY]}\n', document, 2))
        sim = self.agent('sim', self.config(SIM, SIM_IP, f'wireguard_peers = {files[SIM]}\n', document, 1))
        gateway.wait_for(f'wireguard_peers path={files[GATEWAY]} peers=1')
        sim.wait_for(f'wireguard_interface_key key={current}')
        self.assertLess(time.time(), switch_at - 1, 'the test machine is too slow for this test')
        peer = lambda key: f'[Peer]\n# node {SIM}\nPublicKey = {key}\nAllowedIPs = {SIM_IP}/32\n'
        self.assertIn(peer(current), Path(files[GATEWAY]).read_text())
        with Connection(self.settings) as db:
            self.assertIn(f'PublicKey = {current}\n', authority.wireguard_peers(db, time.time())[0])

        directory = Path(self.directory)
        (directory / 'base.conf').write_text(
            f'[Interface]\nAddress = {SIM_IP}/32\nPrivateKey = {base64.b64encode(base_private).decode()}\n\n'
            f'[Peer]\nPublicKey = {base64.b64encode(bytes([0x64]) * 32).decode()}\nAllowedIPs = {AUTHORITY_IP}/32\n')
        next_key = directory / 'wg-ogip.next.key'
        next_key.write_text(base64.b64encode(next_private).decode() + '\n')
        next_key.chmod(0o600)
        wg = directory / 'wg'
        wg.write_text(f'#!/bin/sh\ncp "$3" {directory}/wg-seen\n')
        wg.chmod(0o755)

        def apply():
            result = subprocess.run([WG, 'apply', '--interface', 'wg-ogip', '--network', '127.9.0.0/16',
                                     '--base', str(directory / 'base.conf'), '--peers', files[SIM],
                                     '--merged', str(directory / 'merged.conf'), '--wg', str(wg),
                                     '--next-key', str(next_key)], capture_output=True, text=True, timeout=20)
            self.assertEqual(result.returncode, 0, result.stderr)
            return result.stderr.strip()

        self.assertEqual(apply(), 'wireguard_applied interface=wg-ogip peers=1 key=base')

        # From the switch time: the gateway's peer, the SIM site's interface and the
        # authority host's peer all hold the next key, and the authority took it as the node's.
        gateway.wait_for(f'wireguard_peers path={files[GATEWAY]} peers=1', 2, seconds=15)
        sim.wait_for(f'wireguard_interface_key key={following}', seconds=15)
        self.assertGreaterEqual(time.time(), switch_at)
        self.assertIn(peer(following), Path(files[GATEWAY]).read_text())
        self.assertEqual(apply(), 'wireguard_applied interface=wg-ogip peers=1 key=next')
        self.assertIn(f'PrivateKey = {base64.b64encode(next_private).decode()}\n', (directory / 'wg-seen').read_text())
        with Connection(self.settings) as db:
            self.assertIn(f'PublicKey = {following}\n', authority.wireguard_peers(db, time.time())[0])
            row = db.execute('SELECT wg_public_key, wg_next_key FROM node_link_nodes WHERE node_id = ?',
                             (SIM,)).fetchone()
        self.assertEqual((authority.encoded_key(row['wg_public_key']), row['wg_next_key']), (following, None))
        # The authority's later lists carry the new key with no switch; nothing is written again.
        time.sleep(2.5)
        self.assertEqual(len(gateway.with_prefix(f'wireguard_peers path={files[GATEWAY]}')), 2)
        self.assertEqual(len(sim.with_prefix('wireguard_interface_key')), 2)
        self.assertEqual(gateway.stop(), 0, gateway.lines)
        self.assertEqual(sim.stop(), 0, sim.lines)

    def test_the_gateway_measures_the_route_under_the_bindings_rtt_limit(self):
        with Connection(self.settings) as db:
            with self.assertRaises(Exception) as caught:
                db.execute('UPDATE node_link_bindings SET rtt_limit_ms = 2001 WHERE route_id = ?', (self.route,))
            self.assertIn('node_link_bindings_rtt_limit_check', str(caught.exception))
        with Connection(self.settings) as db:
            db.execute('UPDATE node_link_bindings SET rtt_limit_ms = 1500 WHERE route_id = ?', (self.route,))
        document, registrations = stack()
        sim = self.agent('sim', self.config(SIM, SIM_IP, '', document, 1))
        sim.wait_for('grant_keys')
        bank = socket.create_connection((SIM_IP, 56300))
        self.addCleanup(bank.close)
        bank.sendall(registrations['bank'])
        gateway = self.agent('gateway', self.config(GATEWAY, GATEWAY_IP, 'listen = 7400\n', document, 2))
        gateway.wait_for('ready')
        line = socket.create_connection((GATEWAY_IP, 56300))
        self.addCleanup(line.close)
        line.sendall(registrations['line'])
        sim.wait_for(f'leg_opened route={self.route} generation=1 ')
        # Three route PINGs, one a second, under the authority's limit for this binding (NL-23).
        gateway.wait_for(f'route_path route={self.route} generation=1 ')
        [measured] = gateway.with_prefix('route_path')
        self.assertIn(' samples=3 lost=0 limit_ms=1500.0', measured)
        self.assertEqual(gateway.with_prefix('route_degraded'), [])
        self.assertEqual(gateway.stop(), 0, gateway.lines)
        self.assertEqual(sim.stop(), 0, sim.lines)

    def test_grant_keys_rotate_while_the_sites_run(self):
        document, registrations = stack()
        with Connection(self.settings) as db:
            first = bytes(db.execute('SELECT key_id FROM node_link_grant_keys').fetchone()['key_id'])
        sim = self.agent('sim', self.config(SIM, SIM_IP, '', document, 1))
        sim.wait_for('grant_keys')
        bank = socket.create_connection((SIM_IP, 56300))
        self.addCleanup(bank.close)
        bank.sendall(registrations['bank'])
        # A second key signs from now on; the SIM site learns of it at its next refresh.
        now = int(time.time())
        with Connection(self.settings) as db:
            second = authority.add_key(db, self.settings, not_before=now - 1, not_after=now + 3600)
        sim.wait_for('grant_keys', 2)
        self.assertIn(f'keys={first.hex()},{second.hex()}', sim.with_prefix('grant_keys')[-1])
        gateway_config = self.config(GATEWAY, GATEWAY_IP, 'listen = 7400\n', document, 2)
        gateway = self.agent('gateway', gateway_config)
        gateway.wait_for('binding_added')
        sim.wait_for('channel_up')
        line = socket.create_connection((GATEWAY_IP, 56300))
        line.sendall(registrations['line'])
        sim.wait_for('leg_opened')
        self.assertEqual(gateway.stop(), 0, gateway.lines)
        sim.wait_for('channel_down')
        line.close()
        # The second key is revoked: the SIM site drops it, the authority signs with the first again.
        with Connection(self.settings) as db:
            authority.revoke_key(db, second)
        sim.wait_for('grant_keys', 3)
        self.assertTrue(sim.with_prefix('grant_keys')[-1].endswith(f'keys={first.hex()}'))
        gateway = self.agent('gateway', gateway_config)
        gateway.wait_for('binding_added')
        line = socket.create_connection((GATEWAY_IP, 56300))
        self.addCleanup(line.close)
        line.sendall(registrations['line'])
        sim.wait_for('leg_opened', 2)
        self.assertTrue(sim.with_prefix('leg_opened')[-1].startswith(f'leg_opened route={self.route} generation=2 '))
        self.assertEqual(gateway.stop(), 0, gateway.lines)
        self.assertEqual(sim.stop(), 0, sim.lines)

    def test_live_legs_are_renewed_and_end_with_their_key(self):
        document, registrations = stack()
        with Connection(self.settings) as db:
            first = bytes(db.execute('SELECT key_id FROM node_link_grant_keys').fetchone()['key_id'])
        # Short grants, so that renewals come every five seconds.
        patch = mock.patch.object(authority, 'GRANT_SECONDS', 10)
        patch.start()
        self.addCleanup(patch.stop)
        sim = self.agent('sim', self.config(SIM, SIM_IP, '', document, 1))
        sim.wait_for('grant_keys')
        bank = socket.create_connection((SIM_IP, 56300))
        self.addCleanup(bank.close)
        bank.sendall(registrations['bank'])
        gateway = self.agent('gateway', self.config(GATEWAY, GATEWAY_IP, 'listen = 7400\n', document, 2))
        gateway.wait_for('binding_added')
        sim.wait_for('channel_up')
        line = socket.create_connection((GATEWAY_IP, 56300))
        self.addCleanup(line.close)
        line.sendall(registrations['line'])
        sim.wait_for(f'leg_opened route={self.route} generation=1 ')
        gateway.wait_for(f'grant_renewal route={self.route} generation=1 ', 2, 20.0)
        sim.wait_for(f'grant_renewed route={self.route} generation=1', 2, 5.0)
        self.assertEqual(sim.with_prefix('leg_ended'), [])
        self.assertEqual(self.generation(), 1, 'a renewal keeps the generation')

        # The only key is revoked: the SIM site closes the leg, and no OPEN can be granted.
        with Connection(self.settings) as db:
            authority.revoke_key(db, first)
        sim.wait_for(f'leg_ended route={self.route} generation=1 reason=grant_revoked')
        gateway.wait_for('route_closed binding=binding-remote bank_lost=true')
        gateway.wait_for(f'route_open_refused binding=binding-remote route={self.route}')
        # A new key: the gateway opens again, with the next generation.
        now = int(time.time())
        with Connection(self.settings) as db:
            authority.add_key(db, self.settings, not_before=now - 1, not_after=now + 3600)
        sim.wait_for(f'leg_opened route={self.route} generation=2 ', 1, 30.0)
        self.assertEqual(self.generation(), 2, 'a refused OPEN did not raise the generation')
        self.assertEqual(gateway.stop(), 0, gateway.lines)
        self.assertEqual(sim.stop(), 0, sim.lines)

        # The SIM site's check ended the first leg; the second was live when both stopped.
        first, second = self.joined()
        self.assertEqual(self.ends(first), (('remote', 'grant_revoked'), ('local', 'grant_revoked')))
        self.assertEqual((first['owner']['bank_lost'], first['findings']), (True, []))
        self.assertEqual(second['findings'], ['open'])

    def test_two_nat_sites_open_the_binding_through_the_transit_node(self):
        document, registrations = stack()
        with Connection(self.settings) as db:
            authority.release_binding(db, self.route)
            authority.enroll(db, TRANSIT, TRANSIT_IP)
            self.route = authority.add_binding(db, name='binding-remote', gateway_node=GATEWAY, gateway_wire_id=401,
                                               sim_node=SIM, sim_wire_id=501, ghsfvt_long=True, transit_nodes=[TRANSIT])
        # Both sites are NAT; the transit node listens and has no devices.
        gateway = self.agent('gateway', self.config(GATEWAY, GATEWAY_IP, '', document, 2))
        sim = self.agent('sim', self.config(SIM, SIM_IP, '', document, 1))
        gateway.wait_for('ready')
        line = socket.create_connection((GATEWAY_IP, 56300))
        self.addCleanup(line.close)
        line.sendall(registrations['line'])
        sim.wait_for('ready')
        bank = socket.create_connection((SIM_IP, 56300))
        self.addCleanup(bank.close)
        bank.sendall(registrations['bank'])
        # Without the transit node the gateway has no channel for the route and opens nothing.
        gateway.wait_for(f'peer_added peer={TRANSIT} address={TRANSIT_IP} port=-')
        time.sleep(1.5)
        self.assertEqual(self.generation(), 0)
        transit = self.agent('transit', self.config(TRANSIT, TRANSIT_IP, 'listen = 7400\n', document, 0))
        transit.wait_for('channel_up', 2)
        for site in (gateway, sim):
            site.wait_for(f'peer_changed peer={TRANSIT} address={TRANSIT_IP} port=7400')
            self.assertTrue(all(str(TRANSIT) in line for line in site.with_prefix('peer_')), site.lines)
        # The transit node checks the authority's grant, and the SIM site takes the leg from it.
        transit.wait_for(f'transit_opened route={self.route} generation=1')
        sim.wait_for(f'leg_opened route={self.route} generation=1 ')
        self.assertEqual(self.generation(), 1)
        self.assertEqual(transit.with_prefix('transit_refused'), [])

        # Released at the authority: the gateway closes the route and the sites drop the
        # transit node as a peer. The transit node drops its entry when the route's CLOSE
        # passes or its channel closes, whichever comes first.
        with Connection(self.settings) as db:
            authority.release_binding(db, self.route)
        gateway.wait_for('route_closed')
        transit.wait_for(f'transit_closed route={self.route} generation=1 ')
        [closed] = transit.with_prefix('transit_closed')
        self.assertTrue(closed.endswith(('reason=closed', 'reason=channel_lost')), closed)
        for agent in (gateway, sim, transit):
            agent.wait_for('peer_removed')
        for agent in (gateway, sim, transit):
            self.assertEqual(agent.stop(), 0, agent.lines)

    def test_the_authority_moves_the_route_to_another_transit_node_by_the_reports(self):
        document, registrations = stack()
        with Connection(self.settings) as db:
            authority.release_binding(db, self.route)
            authority.enroll(db, TRANSIT, TRANSIT_IP)
            authority.enroll(db, SECOND, SECOND_IP)
            self.route = authority.add_binding(db, name='binding-remote', gateway_node=GATEWAY, gateway_wire_id=401,
                                               sim_node=SIM, sim_wire_id=501, ghsfvt_long=True,
                                               transit_nodes=[TRANSIT, SECOND])
        transits = {node: self.agent(f'transit-{index}', self.config(node, address, 'listen = 7400\n', document, 0))
                    for index, (node, address) in enumerate(((TRANSIT, TRANSIT_IP), (SECOND, SECOND_IP)))}
        gateway = self.agent('gateway', self.config(GATEWAY, GATEWAY_IP, '', document, 2))
        sim = self.agent('sim', self.config(SIM, SIM_IP, '', document, 1))
        for agent in transits.values():
            agent.wait_for('channel_up', 2)

        # Both sites report a channel RTT to both candidates with their heartbeats.
        deadline = time.monotonic() + 20
        while True:
            with Connection(self.settings) as db:
                rows = db.execute('SELECT node_id, peer_id, rtt_us FROM node_link_channel_rtts').fetchall()
            reported = {(row['node_id'], row['peer_id']): row['rtt_us'] for row in rows}
            if all((end, node) in reported for end in (GATEWAY, SIM) for node in transits):
                break
            self.assertLess(time.monotonic(), deadline, reported)
            time.sleep(0.2)
        self.assertTrue(all(rtt < 1_000_000 for rtt in reported.values()), reported)

        # The route opens through the candidate the authority names.
        line = socket.create_connection((GATEWAY_IP, 56300))
        self.addCleanup(line.close)
        line.sendall(registrations['line'])
        bank = socket.create_connection((SIM_IP, 56300))
        self.addCleanup(bank.close)
        bank.sendall(registrations['bank'])
        sim.wait_for(f'leg_opened route={self.route} generation=1 ')
        [opened] = gateway.with_prefix(f'route_opened binding=binding-remote route={self.route} generation=1 ')
        first = UUID(opened.split('transit=')[1])
        other = next(node for node in transits if node != first)
        transits[first].wait_for(f'transit_opened route={self.route} generation=1')

        # That candidate stops. The sites' next reports leave it out, and the route's next
        # generation runs through the other one, without a release of the binding.
        self.assertEqual(transits[first].stop(), 0, transits[first].lines)
        sim.wait_for(f'leg_opened route={self.route} ', 2, 30.0)
        generation = self.generation()
        transits[other].wait_for(f'transit_opened route={self.route} generation={generation}')
        gateway.wait_for(f'route_opened binding=binding-remote route={self.route} generation={generation} '
                         f'transit={other}')
        with Connection(self.settings) as db:
            row = db.execute('SELECT transit_node FROM node_link_bindings WHERE route_id = ?',
                             (self.route,)).fetchone()
        self.assertEqual(row['transit_node'], other)
        self.assertEqual(gateway.with_prefix('binding_released'), [])
        for agent in (gateway, sim, transits[other]):
            self.assertEqual(agent.stop(), 0, agent.lines)
