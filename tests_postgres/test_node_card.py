"""The Python node as card device end of a site agent's route (NL-30, NL-34 to NL-37, NL-T21).

A gateway agent built from ``agent/`` holds the GoIP line and owns the route (placement (c)
of NL-31). The bank slot registers with this server's Remote SIM listener, which runs the
Python node (``python -m goipcontrol remote-sim-listen --node-address ...``) for the
authority on PostgreSQL. The card exchange of the stack scenario crosses the card leg byte
for byte; the leg closes as NL-37 states when the bank slot goes, is replaced or the owner's
channel ends. Set ``GOIP_AGENT_BINARY`` to the agent binary to run this module; without it
the tests skip.
"""

import os
from pathlib import Path
import socket
import subprocess
import sys
import threading
import time
import unittest

from goipcontrol import gateway_registration, node_authority as authority
from goipcontrol.database import Connection
from goipcontrol.node_identity import node_id
from goipcontrol.remote_sim_registration import TRANSPORTS
from goipcontrol.settings import Settings
from portal.api import dispatch

from test_node_authority_agents import AGENT, AUTHORITY_IP, GATEWAY, GATEWAY_IP, SCENARIO, Agent, AuthorityCase, stack
from test_node_transit import play


ROOT = Path(__file__).resolve().parents[1]
NODE_IP = '127.9.0.5'
BANK_PORT = TRANSPORTS['tcp_rc4']
WRAPPING_KEY = '4a' * 32


class Listener(Agent):
    """The Remote SIM listener with its Node Link node, as a process."""

    def __init__(self, settings, authority_port):
        env = dict(os.environ, GOIP_DATABASE_URL=settings.database_url.get_secret_value(),
                   GOIP_GATEWAY_WRAPPING_KEY=WRAPPING_KEY, PYTHONPATH=str(ROOT), PYTHONDONTWRITEBYTECODE='1')
        command = [sys.executable, '-m', 'goipcontrol', 'remote-sim-listen', '--host', NODE_IP,
                   '--allow-network', '127.0.0.1/32', '--node-address', NODE_IP, '--node-authority',
                   f'{AUTHORITY_IP}:{authority_port}', '--node-interval', '1', '--node-ping-interval', '1',
                   '--node-redial', '0.2']
        self.process = subprocess.Popen(command, cwd=ROOT, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
                                        text=True)
        self.lines = []
        self.reader = threading.Thread(target=self.read, daemon=True)
        self.reader.start()


def generations(listener):
    return [int(line.split('generation=')[1].split(' ')[0]) for line in listener.with_prefix('leg_opened')]


@unittest.skipUnless(AGENT, 'Set GOIP_AGENT_BINARY to the opengoip-agent binary')
class PythonCardEndTests(AuthorityCase):
    def setUp(self):
        super().setUp()
        self.settings = Settings(database_url=self.settings.database_url.get_secret_value(),
                                 node_authority_wrapping_key='ef' * 32, gateway_wrapping_key=WRAPPING_KEY)
        document, self.registrations = stack()
        self.document = document
        bank = next(item for item in document['endpoints'] if item['wire_id'] == 501)
        admin = self.seed_user()
        user = {'id': admin, 'role': 'admin', 'username': 'admin'}
        with Connection(self.settings) as db:
            authority.release_binding(db, self.route)
            # The SIM side is this database's node, the server of the Remote SIM listener.
            self.node = node_id(db)
            authority.enroll(db, self.node, NODE_IP)
            self.route = authority.add_binding(db, name='binding-remote', gateway_node=GATEWAY, gateway_wire_id=401,
                                               sim_node=self.node, sim_wire_id=501, ghsfvt_long=True)
            device = dispatch(db, user, 'POST', '/api/v1/devices',
                              {'name': 'Bank at the server', 'kind': 'simbank', 'capacity': 1}, idem='bank')['id']
            # Wire id 501: base 5, slot 1, with the scenario's password and RC4 key.
            gateway_registration.write(db, self.settings, user, device, 'POST', {
                'protocol': 'sim', 'line': 0, 'source_ip': '127.0.0.1', 'base_id': 5, 'transport': 'tcp_rc4',
                'secret': bank['password'], 'encryption_key': bank['cipher'], 'data_format': '',
            }, 'bank-sim', True)
        self.device = device

    def listener(self):
        listener = Listener(self.settings, self.port)
        self.addCleanup(listener.kill)
        return listener

    def gateway(self, name='gateway'):
        return self.agent(name, self.config(GATEWAY, GATEWAY_IP, '', self.document, 2))

    def connect(self, name):
        host, port = (GATEWAY_IP, 56300) if name == 'line' else (NODE_IP, BANK_PORT)
        stream = socket.create_connection((host, port))
        self.addCleanup(stream.close)
        stream.sendall(self.registrations[name])
        return stream

    def events(self, reason):
        with Connection(self.settings) as db:
            return db.execute('SELECT result, native_command FROM device_connections WHERE device_id = ? AND reason = ?',
                              (self.device, reason)).fetchall()

    def legs(self):
        with Connection(self.settings) as db:
            return db.execute("SELECT * FROM node_link_legs WHERE role = 'card' ORDER BY generation").fetchall()

    def reported(self, count, total, seconds=30):
        """The authority's join of the route once each end reported `total` records, `count`
        of them closed: this node the card device end's, the gateway agents the owner's
        (NL-40); this database is both the node's and the authority's."""
        deadline = time.monotonic() + seconds
        while True:
            with Connection(self.settings) as db:
                rows = {row['role']: (row['closed'], row['total']) for row in db.execute(
                    'SELECT role, count(*) FILTER (WHERE closed_at IS NOT NULL) AS closed, count(*) AS total '
                    'FROM node_link_leg_reports WHERE route_id = ? GROUP BY role', (self.route,)).fetchall()}
                if all(rows.get(role, (0, 0))[0] >= count and rows.get(role, (0, 0))[1] >= total
                       for role in ('owner', 'card')):
                    return authority.route_legs(db, self.route)
            self.assertLess(time.monotonic(), deadline, f'{rows} records reported')
            time.sleep(0.5)

    def wait_for_event(self, reason, seconds=10.0):
        deadline = time.monotonic() + seconds
        while not (rows := self.events(reason)):
            if time.monotonic() > deadline:
                raise AssertionError(f'no {reason} event of the bank')
            time.sleep(0.1)
        return rows

    def test_a_bank_slot_of_the_python_node_carries_a_site_agents_route(self):
        scenario = next(item for item in self.document['scenarios'] if item['name'] == SCENARIO)
        listener = self.listener()
        listener.wait_for('authority_registered epoch=')
        gateway = self.gateway()
        gateway.wait_for(f'peer_added peer={self.node} address={NODE_IP} port=7400')
        listener.wait_for(f'peer_added peer={GATEWAY} address={GATEWAY_IP} port=-')
        listener.wait_for('channel_up')
        listener.wait_for('grant_keys keys=')

        # The whole card exchange crosses the leg byte for byte: the owner's resets and
        # commands reach the bank, its ATR and responses reach the GoIP line.
        self.assertEqual(play(scenario, GATEWAY_IP, NODE_IP, listener, bank_port=BANK_PORT), [])
        self.assertTrue(listener.with_prefix('leg_opened')[0].startswith(
            f'leg_opened route={self.route} generation=1 '), listener.lines)
        self.assertEqual(listener.with_prefix('leg_refused'), [])
        self.wait_for_event('card_leg_opened')
        # The leg's card frames take no database round trip, as a local route's do.
        with Connection(self.settings) as db:
            self.assertEqual(db.execute(
                "SELECT count(*) AS n FROM device_connections WHERE device_id = ? AND result = 'accepted' "
                'AND native_command IN (0, 50, 200, 201)', (self.device,)).fetchone()['n'], 0)
        # The scenario's line leaves first: the owner closes the route without a bank loss.
        gateway.wait_for('route_closed binding=binding-remote bank_lost=false')

        # New devices open the next generation. When the bank slot disconnects, the owner hears
        # of the lost bank slot (NL-37).
        line = self.connect('line')
        bank = self.connect('bank')
        listener.wait_for('leg_opened', 2, seconds=20)
        bank.close()
        gateway.wait_for('route_closed binding=binding-remote bank_lost=true', seconds=20)
        self.wait_for_event('bank_slot_disconnected')
        # The slot registers again, and the next leg takes it. A new registration of the same
        # slot replaces the connection: that leg closes without a loss, and one more opens.
        self.connect('bank')
        listener.wait_for('leg_opened', 3, seconds=20)
        self.connect('bank')
        gateway.wait_for('route_closed binding=binding-remote bank_lost=false', 2, seconds=20)
        listener.wait_for('leg_opened', 4, seconds=20)
        self.assertEqual(generations(listener), sorted(set(generations(listener))))

        # A revoked grant key ends the leg by the Python node's own check (NL-18), and the
        # owner opens the next one under the authority's other key.
        with Connection(self.settings) as db:
            first = db.execute('SELECT key_id FROM node_link_grant_keys').fetchone()['key_id']
            now = int(time.time())
            authority.add_key(db, self.settings, not_before=now - 60, not_after=now + 3600)
            authority.revoke_key(db, first)
        listener.wait_for(f'leg_ended route={self.route} ', seconds=20)
        self.assertTrue(listener.with_prefix('leg_ended')[0].endswith('reason=grant_revoked'), listener.lines)
        listener.wait_for('leg_opened', 5, seconds=30)

        # The owner's site goes away: the leg ends at the Python node, and the bank slot stays
        # registered, free for the next OPEN.
        self.assertEqual(gateway.stop(), 0, gateway.lines)
        line.close()
        listener.wait_for('channel_down')
        gateway = self.gateway('gateway-again')
        gateway.wait_for('ready')
        line = self.connect('line')
        listener.wait_for('leg_opened', 6, seconds=30)
        self.assertGreater(generations(listener)[5], generations(listener)[4])
        with Connection(self.settings) as db:
            connected = db.execute('SELECT count(*) AS n FROM simbank_native_slots WHERE connection_id IS NOT NULL'
                                   ).fetchone()['n']
        self.assertEqual(connected, 1, 'the bank slot outlived the owner channel')

        # Both ends report: this node its card records, each gateway agent process its owner
        # records. The authority joins them with the generations it issued (NL-40).
        joined = self.reported(5, 6)
        newest = {item['generation']: item for item in joined['generations']}
        numbers = generations(listener)
        for number in numbers:
            item = newest[number]
            self.assertIsNotNone(item['issued'], item)
            self.assertEqual((item['card']['node'], item['card']['peer_node']), (str(self.node), str(GATEWAY)))
            self.assertEqual((item['owner']['node'], item['owner']['peer_node']), (str(GATEWAY), str(self.node)))
            self.assertNotIn('owner_not_reported', item['findings'])
            self.assertNotIn('card_not_reported', item['findings'])
        self.assertEqual([newest[number]['card']['close_reason'] for number in numbers[:5]],
                         ['normal', 'card_lost', 'normal', 'grant_revoked', 'channel_lost'])
        self.assertEqual([(newest[number]['owner']['closed_by'], newest[number]['owner']['close_reason'],
                           newest[number]['owner']['bank_lost']) for number in numbers[:4]],
                         [('local', 'normal', False), ('remote', 'card_lost', True), ('remote', 'normal', False),
                          ('remote', 'grant_revoked', True)])
        # The first gateway process stopped with the fifth leg open; its next registration
        # closed that record at the authority, the outcome unknown.
        fifth = newest[numbers[4]]
        self.assertEqual((fifth['owner']['closed_by'], fifth['owner']['close_reason']), ('restart', 'node_restarted'))
        self.assertEqual(fifth['findings'], ['outcome_unknown'])
        self.assertEqual(newest[numbers[5]]['findings'], ['open'])
        self.assertEqual(listener.with_prefix('leg_report_refused'), [])
        self.assertEqual(gateway.with_prefix('leg_report_'), [])

        self.assertEqual(gateway.stop(), 0, gateway.lines)
        self.assertEqual(listener.stop(), 0, listener.lines)
        self.assertIn('stopped', listener.lines)

        # The node recorded each leg, with who ended it and why (NL-39).
        legs = self.legs()
        self.assertEqual([(row['closed_by'], row['close_reason']) for row in legs[:5]],
                         [('remote', 'normal'), ('local', 'card_lost'), ('local', 'normal'),
                          ('local', 'grant_revoked'), ('channel', 'channel_lost')])
        self.assertEqual(len(legs), 6)
        self.assertEqual([row['generation'] for row in legs], generations(listener))
        for row in legs:
            self.assertEqual((row['route_id'], row['peer_node'], row['gateway_node'], row['sim_node'], row['device_id'],
                              row['endpoint'], row['binding'], row['bank_lost'], row['delivery']),
                             (self.route, GATEWAY, GATEWAY, self.node, self.device, 1, None, None, 'reported'))
            self.assertIsNotNone(row['live_at'])
        self.assertEqual(legs[0]['exchange_open'], False)


if __name__ == '__main__':
    unittest.main()
