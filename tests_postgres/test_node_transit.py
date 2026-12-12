"""The Python Node Link node with site agent processes (NL-08, NL-10, NL-38, NL-T19).

A Python channel service and an agent built from ``agent/`` hold one channel and keep the
same one of two. Then the Python transit node (``python -m goipcontrol node-transit``)
carries a card exchange between two NAT agents for the authority on PostgreSQL, byte for
byte, closes the route at both ends when it loses one, and writes its WireGuard peers for
``opengoip-wg apply``. Set ``GOIP_AGENT_BINARY`` to the agent binary, with ``opengoip-wg``
beside it, to run this module; without it the tests skip.
"""

import asyncio
import base64
from ipaddress import IPv4Address
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from uuid import UUID

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from goipcore import node_link as nl
from goipcore import node_wireguard
from goipcontrol import node_authority as authority
from goipcontrol.database import Connection
from goipcontrol.node_identity import node_id
from goipcontrol.node_link_channel import ChannelService, Peer, Settings

from test_node_authority_agents import (AGENT, AUTHORITY_IP, GATEWAY, GATEWAY_IP, SCENARIO, SIM, SIM_IP, TRANSIT_IP, WG,
                                        Agent, AuthorityCase, stack)


ROOT = Path(__file__).resolve().parents[1]
LOW = UUID('10000000-0000-0000-0000-000000000001')
HIGH = UUID('20000000-0000-0000-0000-000000000002')
PYTHON_IP, AGENT_IP = '127.36.0.1', '127.36.0.2'


class Routes:
    def __init__(self):
        self.received = []
        self.lost = []

    def receive(self, peer, envelope):
        self.received.append((peer, envelope))

    def channel_lost(self, peer):
        self.lost.append(peer)


async def until(predicate, timeout=10.0):
    async with asyncio.timeout(timeout):
        while not predicate():
            await asyncio.sleep(0.02)


def lines(agent, prefix):
    return [line for line in list(agent.lines) if line.startswith(prefix)]


@unittest.skipUnless(AGENT, 'Set GOIP_AGENT_BINARY to the opengoip-agent binary')
class ChannelWithAgentTests(unittest.IsolatedAsyncioTestCase):
    """A Python channel service and an agent process on the same channel rules."""

    def setUp(self):
        self.directory = tempfile.mkdtemp(prefix='goip-channel-')

    def start_agent(self, node, python_node):
        config = (f'node = {node}\nepoch_file = {self.directory}/{node}.epoch\ndevice_networks = 127.0.0.1\n'
                  f'device_host = {AGENT_IP}\ntransports = tcp_rc4:56300\ntunnel_address = {AGENT_IP}\n'
                  f'listen = 7400\nping_interval = 0.2\nsilence_limit = 2\nredial = 0.2\n'
                  f'[peer]\nnode = {python_node}\naddress = {PYTHON_IP}\nport = 7400\n')
        agent = Agent(self.directory, f'agent-{node}', config)
        self.addCleanup(agent.kill)
        return agent

    async def test_both_keep_the_channel_dialled_by_the_lower_node_and_carry_envelopes(self):
        for python_node, agent_node in ((LOW, HIGH), (HIGH, LOW)):
            with self.subTest(python=python_node):
                routes = Routes()
                # The Python node lists the agent without a port, so only the agent dials.
                settings = Settings(python_node, PYTHON_IP, 7400, [Peer(agent_node, AGENT_IP)], ping_interval=0.2,
                                    silence_limit=2.0, hello_timeout=2.0, redial=0.2)
                service = ChannelService(settings, routes)
                await service.start()
                agent = self.start_agent(agent_node, python_node)
                try:
                    await until(lambda: service.connected(agent_node))
                    await until(lambda: lines(agent, f'channel_up peer={python_node}'))
                    [first] = service.channels()
                    self.assertFalse(first.outbound)
                    # Now the Python node dials too: two channels, and both sides keep the
                    # one the lower node dialled.
                    dial = asyncio.create_task(service.connect(Peer(agent_node, AGENT_IP, 7400)))
                    await until(lambda: len(service.closed) == 1 and len(service.open) == 1)
                    [kept] = service.channels()
                    self.assertEqual(kept.outbound, python_node < agent_node)
                    self.assertTrue(kept.up and kept.active)
                    self.assertEqual((service.closed[0].reason, service.closed[0].lost), ('duplicate_channel', False))
                    # The agent answers a route envelope of a route it does not know.
                    delivered = nl.Envelope(nl.Type.DELIVERED, 77, 1, 5, 0, nl.Direction.LINE, 0,
                                            nl.DELIVERED.pack(1, 0))
                    self.assertTrue(service.submit(agent_node, delivered))
                    await until(lambda: routes.received)
                    [(peer, error)] = routes.received
                    self.assertEqual((peer, error.type, error.route_id, error.generation, error.direction),
                                     (agent_node, nl.Type.ERROR, 77, 1, nl.Direction.CARD))
                    self.assertEqual(nl.read_reason(error)[0], nl.ErrorCode.UNKNOWN_ROUTE)
                    # Each side answers the other's PING: the channel outlives both silence limits.
                    await asyncio.sleep(2.5)
                    self.assertTrue(service.connected(agent_node))
                    self.assertIsNotNone(service.rtt(agent_node))
                    self.assertEqual(lines(agent, 'channel_down'), [])
                    self.assertEqual(routes.lost, [])
                    self.assertEqual(await asyncio.to_thread(agent.stop), 0, agent.lines)
                    await until(lambda: routes.lost)
                    self.assertEqual(routes.lost, [agent_node])
                    await dial
                finally:
                    await service.stop()
                    agent.kill()


class Transit(Agent):
    """The Python transit node as a process, with the lines it wrote to standard error."""

    def __init__(self, settings, address, authority_port, wireguard_peers=None, interval=1):
        env = dict(os.environ, GOIP_DATABASE_URL=settings.database_url.get_secret_value(),
                   PYTHONPATH=str(ROOT), PYTHONDONTWRITEBYTECODE='1')
        command = [sys.executable, '-m', 'goipcontrol', 'node-transit', '--address', address, '--listen', '7400',
                   '--authority', f'{AUTHORITY_IP}:{authority_port}', '--interval', str(interval), '--ping-interval', '1',
                   '--redial', '0.2'] + ([] if wireguard_peers is None else ['--wireguard-peers', wireguard_peers])
        self.process = subprocess.Popen(command, cwd=ROOT, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
                                        text=True)
        self.lines = []
        self.reader = threading.Thread(target=self.read, daemon=True)
        self.reader.start()


def play(scenario, line_host, bank_host, sim, bank_port=56300, line_port=56300):
    """Play the scenario's line and bank devices against the device listeners, timed from
    the card leg's attach at `sim`; what each device received that the scenario did not expect."""
    open_at = scenario['timers'][0][0]
    attached = threading.Event()
    start = {}
    results = {}

    def device(connection):
        name = connection['name']
        host, port = (line_host, line_port) if name.startswith('line') else (bank_host, bank_port)
        stream = socket.create_connection((host, port))
        stream.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        received, ended = bytearray(), []

        def receive():
            while True:
                try:
                    data = stream.recv(4096)
                except OSError:
                    data = b''
                if not data:
                    ended.append(time.monotonic())
                    return
                received.extend(data)
        reader = threading.Thread(target=receive, daemon=True)
        reader.start()

        def begin():
            attached.wait(30)
            return start['at'] - open_at

        def sleep_until(moment):
            time.sleep(max(0.0, moment - time.monotonic()))

        for at, chunk in connection['chunks']:
            if at >= open_at:
                sleep_until(begin() + at)
            try:
                stream.sendall(bytes.fromhex(chunk))
            except OSError:
                break
        eof = float(connection['eof'])
        origin = begin()
        sleep_until(origin + eof)
        try:
            stream.shutdown(socket.SHUT_WR)
        except OSError:
            pass
        reader.join(30)
        stream.close()
        results[name] = (bytes(received), bool(ended) and ended[0] < origin + eof - 0.03)

    threads = [threading.Thread(target=device, args=(connection,)) for connection in scenario['connections']]
    for thread in threads:
        thread.start()
    sim.wait_for('leg_opened', seconds=20)
    start['at'] = time.monotonic()
    attached.set()
    for thread in threads:
        thread.join(60)
    differences = []
    expected = scenario['expect']
    for connection in scenario['connections']:
        name = connection['name']
        received, closed = results[name]
        wanted = b''.join(bytes.fromhex(entry[3]) for entry in expected if entry[0] == 'write' and entry[2] == name)
        if received != wanted:
            differences.append(f'{name} received {len(received)} bytes, expected {len(wanted)}')
        server_closed = any(entry[0] in ('close', 'abort') and entry[2] == name
                            and entry[1] < float(connection['eof']) - 0.03 for entry in expected)
        if closed != server_closed:
            differences.append(f'{name} closed by the server: {closed}')
    return differences


def generations(agent):
    return [int(line.split('generation=')[1].split(' ')[0]) for line in agent.with_prefix('leg_opened')]


@unittest.skipUnless(AGENT, 'Set GOIP_AGENT_BINARY to the opengoip-agent binary')
class PythonTransitTests(AuthorityCase):
    def transit(self, wireguard_peers=None, interval=1):
        transit = Transit(self.settings, TRANSIT_IP, self.port, wireguard_peers, interval)
        self.addCleanup(transit.kill)
        return transit

    def test_the_python_transit_node_writes_its_wireguard_peers_and_opengoip_wg_applies_them(self):
        private = X25519PrivateKey.generate()
        own = private.public_key().public_bytes_raw()
        keys = {GATEWAY: bytes([0x21]) * 32, SIM: bytes([0x22]) * 32}
        text = lambda key: base64.b64encode(key).decode()  # noqa: E731
        with Connection(self.settings) as db:
            authority.release_binding(db, self.route)
            node = node_id(db)
            authority.enroll(db, node, TRANSIT_IP, wg_public_key=text(own), wg_endpoint='transit.example.net:51820')
            authority.enroll(db, GATEWAY, GATEWAY_IP, wg_public_key=text(keys[GATEWAY]),
                             wg_endpoint='198.51.100.1:51820')
            authority.enroll(db, SIM, SIM_IP)
            self.route = authority.add_binding(db, name='binding-remote', gateway_node=GATEWAY, gateway_wire_id=401,
                                               sim_node=SIM, sim_wire_id=501, ghsfvt_long=True, transit_nodes=[node])
        directory = Path(self.directory)
        peers = str(directory / 'transit-wg.conf')
        transit = self.transit(peers)
        transit.wait_for(f'wireguard_peers path={peers} peers=1')
        transit.wait_for(f'wireguard_peer_left_out peer={SIM} reason=no_key')
        transit.wait_for(f'wireguard_interface_key key={text(own)}')
        gateway = node_wireguard.Peer(GATEWAY, IPv4Address(GATEWAY_IP), keys[GATEWAY], '198.51.100.1:51820')
        self.assertEqual(Path(peers).read_text(), node_wireguard.render(own, [gateway], nat=False))

        # The same root helper as on a site: the base holds the interface, its private key and
        # the authority's peer.
        (directory / 'base.conf').write_text(
            f'[Interface]\nAddress = {TRANSIT_IP}/32\nListenPort = 51820\n'
            f'PrivateKey = {text(private.private_bytes_raw())}\n\n'
            f'[Peer]\nPublicKey = {text(bytes([0x64]) * 32)}\nAllowedIPs = {AUTHORITY_IP}/32\n')
        wg = directory / 'wg'
        wg.write_text(f'#!/bin/sh\ncp "$3" {directory}/wg-seen\n')
        wg.chmod(0o755)

        def apply():
            result = subprocess.run([WG, 'apply', '--interface', 'wg-ogip', '--network', '127.0.0.0/8',
                                     '--base', str(directory / 'base.conf'), '--peers', peers,
                                     '--merged', str(directory / 'merged.conf'), '--wg', str(wg)],
                                    capture_output=True, text=True, timeout=20)
            self.assertEqual(result.returncode, 0, result.stderr)
            return result.stderr.strip()

        self.assertEqual(apply(), 'wireguard_applied interface=wg-ogip peers=1 key=base')
        self.assertIn(f'PublicKey = {text(keys[GATEWAY])}\nAllowedIPs = {GATEWAY_IP}/32\n'
                      'Endpoint = 198.51.100.1:51820\n', (directory / 'wg-seen').read_text())

        # The SIM site gets a key: the next peer list carries it, and the file follows.
        with Connection(self.settings) as db:
            authority.enroll(db, SIM, SIM_IP, wg_public_key=text(keys[SIM]))
        transit.wait_for(f'wireguard_peers path={peers} peers=2')
        self.assertEqual(apply(), 'wireguard_applied interface=wg-ogip peers=2 key=base')

        # Released: no peer is listed, and the file loses its peers.
        with Connection(self.settings) as db:
            authority.release_binding(db, self.route)
        transit.wait_for(f'wireguard_peers path={peers} peers=0')
        self.assertEqual(apply(), 'wireguard_applied interface=wg-ogip peers=0 key=base')
        self.assertEqual(transit.stop(), 0, transit.lines)
        self.assertEqual(transit.with_prefix('wireguard_failed'), [])

    def test_the_python_transit_node_switches_a_peer_key_by_its_own_clock(self):
        text = lambda key: base64.b64encode(key).decode()  # noqa: E731
        current, following = bytes([0x21]) * 32, bytes([0x31]) * 32
        with Connection(self.settings) as db:
            authority.release_binding(db, self.route)
            node = node_id(db)
            authority.enroll(db, node, TRANSIT_IP)
            authority.enroll(db, GATEWAY, GATEWAY_IP, wg_public_key=text(current), wg_endpoint='198.51.100.1:51820')
            self.route = authority.add_binding(db, name='binding-remote', gateway_node=GATEWAY, gateway_wire_id=401,
                                               sim_node=SIM, sim_wire_id=501, ghsfvt_long=True, transit_nodes=[node])
            # Scheduled as the operator does, with the clock moved back by all but 8 s of the
            # notice, so that the switch comes during the test.
            switch_at = int(time.time()) + 8
            authority.schedule_key_switch(db, GATEWAY, text(following), switch_at,
                                          switch_at - authority.KEY_SWITCH_NOTICE_SECONDS)
        peers = f'{self.directory}/transit-wg.conf'
        # One peer list only: the next refresh is a minute away, so the switch must come from
        # the node's own clock.
        transit = self.transit(peers, interval=60)
        transit.wait_for(f'wireguard_peers path={peers} peers=1')
        self.assertLess(time.time(), switch_at - 1, 'the test machine is too slow for this test')
        self.assertIn(f'PublicKey = {text(current)}\n', Path(peers).read_text())
        transit.wait_for(f'wireguard_peers path={peers} peers=1', 2, seconds=15)
        self.assertGreaterEqual(time.time(), switch_at)
        self.assertIn(f'PublicKey = {text(following)}\nAllowedIPs = {GATEWAY_IP}/32\n', Path(peers).read_text())
        self.assertEqual(len(transit.with_prefix('peer_added')), 2)
        self.assertEqual(transit.stop(), 0, transit.lines)

    def test_a_route_between_two_nat_agents_runs_through_the_python_transit_node(self):
        document, registrations = stack()
        scenario = next(item for item in document['scenarios'] if item['name'] == SCENARIO)
        with Connection(self.settings) as db:
            authority.release_binding(db, self.route)
            # The Python transit node is this database's node.
            node = node_id(db)
            authority.enroll(db, node, TRANSIT_IP)
            self.route = authority.add_binding(db, name='binding-remote', gateway_node=GATEWAY, gateway_wire_id=401,
                                               sim_node=SIM, sim_wire_id=501, ghsfvt_long=True, transit_nodes=[node])
        transit = self.transit()
        transit.wait_for('authority_registered epoch=')
        gateway = self.agent('gateway', self.config(GATEWAY, GATEWAY_IP, '', document, 2))
        sim = self.agent('sim', self.config(SIM, SIM_IP, '', document, 1))
        for site in (gateway, sim):
            site.wait_for(f'peer_added peer={node} address={TRANSIT_IP} port=7400')
        transit.wait_for(f'peer_added peer={GATEWAY} address={GATEWAY_IP} port=-')
        transit.wait_for(f'peer_added peer={SIM} address={SIM_IP} port=-')
        transit.wait_for('channel_up', 2)
        transit.wait_for('grant_keys keys=')

        # A whole card exchange crosses the Python transit node byte for byte.
        self.assertEqual(play(scenario, GATEWAY_IP, SIM_IP, sim), [])
        transit.wait_for(f'transit_opened route={self.route} generation=1')
        self.assertEqual(transit.with_prefix('transit_refused'), [])
        # Its heartbeats report its channels to the authority.
        deadline = time.monotonic() + 10
        while True:
            with Connection(self.settings) as db:
                reported = {row['peer_id'] for row in db.execute(
                    'SELECT peer_id FROM node_link_channel_rtts WHERE node_id = ?', (node,)).fetchall()}
            if reported == {GATEWAY, SIM} or time.monotonic() > deadline:
                break
            time.sleep(0.1)
        self.assertEqual(reported, {GATEWAY, SIM})

        # New devices open the next generation through it. Then the SIM site goes away: the
        # transit node closes the route at the gateway, whose channel to it stays up.
        line = socket.create_connection((GATEWAY_IP, 56300))
        self.addCleanup(line.close)
        line.sendall(registrations['line'])
        bank = socket.create_connection((SIM_IP, 56300))
        bank.sendall(registrations['bank'])
        sim.wait_for('leg_opened', 2, seconds=20)
        self.assertEqual(generations(sim), [1, 2])
        transit.wait_for(f'transit_opened route={self.route} generation=2')
        self.assertEqual(sim.stop(), 0, sim.lines)
        transit.wait_for(f'transit_closed route={self.route} generation=2 reason=channel_lost')
        gateway.wait_for('route_closed binding=binding-remote bank_lost=true')
        self.assertEqual(gateway.with_prefix('channel_down'), [])
        # Meanwhile the gateway's OPENs find no way onward and are refused at the transit node.
        transit.wait_for(f'transit_refused route={self.route} ', seconds=20)
        self.assertTrue(transit.with_prefix('transit_refused')[0].endswith('reason=unreachable'))
        bank.close()

        # The SIM site comes back with a new epoch, and its bank slot gets the next leg.
        sim = self.agent('sim-again', self.config(SIM, SIM_IP, '', document, 1))
        sim.wait_for('ready')
        bank = socket.create_connection((SIM_IP, 56300))
        self.addCleanup(bank.close)
        bank.sendall(registrations['bank'])
        sim.wait_for(f'leg_opened route={self.route} ', seconds=30)
        third = generations(sim)[0]
        self.assertGreater(third, 2)
        transit.wait_for(f'transit_opened route={self.route} generation={third}')

        # The gateway site goes away: the SIM site hears it from the transit node and keeps
        # its bank slot connected, free for the next OPEN.
        self.assertEqual(gateway.stop(), 0, gateway.lines)
        transit.wait_for(f'transit_closed route={self.route} generation={third} reason=channel_lost')
        gateway = self.agent('gateway-again', self.config(GATEWAY, GATEWAY_IP, '', document, 2))
        gateway.wait_for('ready')
        line = socket.create_connection((GATEWAY_IP, 56300))
        self.addCleanup(line.close)
        line.sendall(registrations['line'])
        sim.wait_for(f'leg_opened route={self.route} ', 2, seconds=30)
        self.assertGreater(generations(sim)[1], third)
        self.assertEqual(sim.with_prefix('session_closed'), [])
        self.assertEqual(sim.with_prefix('channel_down'), [], 'the SIM site never had a channel to the gateway site')

        # Released at the authority: the sites drop the transit node, and it drops them.
        with Connection(self.settings) as db:
            authority.release_binding(db, self.route)
        for agent in (gateway, sim):
            agent.wait_for(f'peer_removed peer={node}')
        transit.wait_for('peer_removed', 2)
        for agent in (gateway, sim):
            self.assertEqual(agent.stop(), 0, agent.lines)
        self.assertEqual(transit.stop(), 0, transit.lines)
        self.assertEqual(transit.lines[-1], 'stopped')

    def test_the_sites_lose_the_route_with_the_python_transit_node_and_regain_it_after_its_restart(self):
        document, registrations = stack()
        with Connection(self.settings) as db:
            authority.release_binding(db, self.route)
            node = node_id(db)
            authority.enroll(db, node, TRANSIT_IP)
            self.route = authority.add_binding(db, name='binding-remote', gateway_node=GATEWAY, gateway_wire_id=401,
                                               sim_node=SIM, sim_wire_id=501, ghsfvt_long=True, transit_nodes=[node])
        transit = self.transit()
        transit.wait_for('authority_registered epoch=')
        [first] = transit.with_prefix('authority_registered')
        gateway = self.agent('gateway', self.config(GATEWAY, GATEWAY_IP, '', document, 2))
        sim = self.agent('sim', self.config(SIM, SIM_IP, '', document, 1))
        gateway.wait_for('ready')
        sim.wait_for('ready')
        line = socket.create_connection((GATEWAY_IP, 56300))
        self.addCleanup(line.close)
        line.sendall(registrations['line'])
        bank = socket.create_connection((SIM_IP, 56300))
        self.addCleanup(bank.close)
        bank.sendall(registrations['bank'])
        sim.wait_for(f'leg_opened route={self.route} generation=1 ', seconds=20)
        transit.wait_for(f'transit_opened route={self.route} generation=1')

        # The transit node stops: both sites lose their channel to it and so the route.
        self.assertEqual(transit.stop(), 0, transit.lines)
        self.assertEqual(transit.lines[-1], 'stopped')
        for site in (gateway, sim):
            site.wait_for(f'channel_down peer={node}')
        gateway.wait_for('route_closed binding=binding-remote bank_lost=true')

        # Restarted, it commits a higher epoch before its channels (NL-19) and registers
        # with it; the route runs through it again with the devices still connected.
        transit = self.transit()
        transit.wait_for('authority_registered epoch=')
        [second] = transit.with_prefix('authority_registered')
        self.assertGreater(int(second.split('=')[1]), int(first.split('=')[1]))
        sim.wait_for(f'leg_opened route={self.route} ', 2, seconds=30)
        self.assertGreater(generations(sim)[1], 1)
        transit.wait_for(f'transit_opened route={self.route} generation={generations(sim)[1]}')
        self.assertEqual(sim.with_prefix('session_closed'), [])
        for agent in (gateway, sim, transit):
            self.assertEqual(agent.stop(), 0, agent.lines)

if __name__ == '__main__':
    unittest.main()
