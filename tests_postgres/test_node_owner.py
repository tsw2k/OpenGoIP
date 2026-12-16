"""The Python node as owner end of a route to a site agent's bank slot (NL-21 to NL-23,
NL-30, NL-34 to NL-37, NL-T22).

The GoIP line registers with this server's Remote SIM listener, which runs the Python node
(``python -m goipcontrol remote-sim-listen --node-address ...``) for the authority on
PostgreSQL. The bank slot registers with a SIM agent built from ``agent/``, the card device
end (placement (b) of NL-31). The card exchange of the stack scenario crosses the leg byte
for byte; the owner measures the path, renews the grant and ends the route as NL-37 states
when the bank slot goes, the binding is released or the channel ends. Set
``GOIP_AGENT_BINARY`` to the agent binary to run this module; without it the tests skip.
"""

import socket
import time
import unittest
from unittest import mock

from goipcontrol import gateway_registration, node_authority as authority
from goipcontrol.database import Connection
from goipcontrol.node_identity import node_id
from goipcontrol.settings import Settings
from portal.api import dispatch

from test_node_authority_agents import AGENT, SCENARIO, SIM, SIM_IP, AuthorityCase, stack
from test_node_card import BANK_PORT as LINE_PORT, NODE_IP, WRAPPING_KEY, Listener
from test_node_transit import play


@unittest.skipUnless(AGENT, 'Set GOIP_AGENT_BINARY to the opengoip-agent binary')
class PythonOwnerEndTests(AuthorityCase):
    def setUp(self):
        super().setUp()
        self.settings = Settings(database_url=self.settings.database_url.get_secret_value(),
                                 node_authority_wrapping_key='ef' * 32, gateway_wrapping_key=WRAPPING_KEY)
        self.document, self.registrations = stack()
        line = next(item for item in self.document['endpoints'] if item['wire_id'] == 401)
        admin = self.seed_user()
        user = {'id': admin, 'role': 'admin', 'username': 'admin'}
        with Connection(self.settings) as db:
            authority.release_binding(db, self.route)
            # The gateway side is this database's node, the server of the Remote SIM listener.
            self.node = node_id(db)
            authority.enroll(db, self.node, NODE_IP)
            self.route = authority.add_binding(db, name='binding-remote', gateway_node=self.node,
                                               gateway_wire_id=401, sim_node=SIM, sim_wire_id=501, ghsfvt_long=True)
            device = dispatch(db, user, 'POST', '/api/v1/devices',
                              {'name': 'Gateway at the server', 'kind': 'gateway', 'capacity': 1},
                              idem='gateway')['id']
            # Wire id 401: base 4, line 1, with the scenario's password and RC4 key.
            gateway_registration.write(db, self.settings, user, device, 'POST', {
                'protocol': 'sim', 'line': 0, 'source_ip': '127.0.0.1', 'base_id': 4, 'transport': 'tcp_rc4',
                'secret': line['password'], 'encryption_key': line['cipher'], 'data_format': 'long',
            }, 'gateway-sim', True)
        self.device = device

    def listener(self):
        listener = Listener(self.settings, self.port)
        self.addCleanup(listener.kill)
        return listener

    def sim(self, name='sim'):
        return self.agent(name, self.config(SIM, SIM_IP, '', self.document, 1))

    def connect(self, name):
        host, port = (NODE_IP, LINE_PORT) if name == 'line' else (SIM_IP, 56300)
        stream = socket.create_connection((host, port))
        self.addCleanup(stream.close)
        stream.sendall(self.registrations[name])
        return stream

    def legs(self):
        with Connection(self.settings) as db:
            return db.execute("SELECT * FROM node_link_legs WHERE role = 'owner' ORDER BY generation").fetchall()

    def reported(self, count, seconds=30):
        """The authority's join of the route once this node reported `count` closed owner records
        and the SIM agent as many card records (NL-40); this database is both the node's and the
        authority's."""
        deadline = time.monotonic() + seconds
        while True:
            with Connection(self.settings) as db:
                closed = {row['role']: row['n'] for row in db.execute(
                    'SELECT role, count(*) AS n FROM node_link_leg_reports WHERE route_id = ? '
                    'AND closed_at IS NOT NULL GROUP BY role', (self.route,)).fetchall()}
                if min(closed.get('owner', 0), closed.get('card', 0)) >= count:
                    return authority.route_legs(db, self.route)
            self.assertLess(time.monotonic(), deadline, f'{closed} of {count} records of each end reported')
            time.sleep(0.5)

    def start(self):
        listener = self.listener()
        listener.wait_for('authority_registered epoch=')
        sim = self.sim()
        sim.wait_for(f'peer_added peer={self.node} address={NODE_IP} port=7400')
        listener.wait_for(f'binding_added binding=binding-remote route={self.route}')
        listener.wait_for('channel_up')
        sim.wait_for('grant_keys')
        return listener, sim

    def test_a_line_of_the_python_node_uses_a_site_agents_bank_slot(self):
        scenario = next(item for item in self.document['scenarios'] if item['name'] == SCENARIO)
        listener, sim = self.start()

        # The whole card exchange crosses the leg byte for byte: the line's resets and commands
        # reach the bank slot at the SIM site, its ATR and responses reach the line.
        self.assertEqual(play(scenario, NODE_IP, SIM_IP, sim, line_port=LINE_PORT), [])
        self.assertTrue(sim.with_prefix('leg_opened')[0].startswith(f'leg_opened route={self.route} generation=1 '),
                        sim.lines)
        listener.wait_for(f'route_opened binding=binding-remote route={self.route} generation=1 transit=-')
        listener.wait_for(f'leg_live route={self.route} generation=1 ')
        # The scenario's line leaves first: the owner closes the route without a bank loss.
        listener.wait_for(f'route_closed binding=binding-remote route={self.route} generation=1 bank_lost=False')

        # New devices open the next generation. When the bank slot disconnects, the card end
        # tells the owner of the lost bank slot (NL-37).
        line = self.connect('line')
        bank = self.connect('bank')
        sim.wait_for('leg_opened', 2, seconds=20)
        listener.wait_for('leg_live', 2, seconds=20)
        bank.close()
        listener.wait_for('route_closed binding=binding-remote', 2, seconds=20)
        self.assertIn('bank_lost=True', listener.with_prefix('route_closed')[1])
        # The slot registers again and the next leg takes it. A new registration of the same
        # slot replaces the connection: that leg closes without a loss, and one more opens.
        self.connect('bank')
        sim.wait_for('leg_opened', 3, seconds=20)
        listener.wait_for('leg_live', 3, seconds=20)
        self.connect('bank')
        listener.wait_for('route_closed binding=binding-remote', 3, seconds=20)
        self.assertIn('bank_lost=False', listener.with_prefix('route_closed')[2])
        sim.wait_for('leg_opened', 4, seconds=20)
        self.assertEqual(listener.with_prefix('leg_unanswered'), [])

        # Released at the authority: the route closes, by the owner's own check or by the SIM
        # site dropping the channel of its last binding, whichever comes first; no OPEN follows.
        with Connection(self.settings) as db:
            authority.release_binding(db, self.route)
        listener.wait_for(f'binding_released binding=binding-remote route={self.route}', seconds=20)
        listener.wait_for('route_closed binding=binding-remote', 4, seconds=20)
        opened = len(sim.with_prefix('leg_opened'))
        time.sleep(2)
        self.assertEqual(len(sim.with_prefix('leg_opened')), opened, 'no OPEN after the release')
        line.close()

        # Both ends report their records: this node the owner's, the SIM agent the card
        # device end's. The authority joins them with the generations it issued (NL-40).
        joined = self.reported(4)
        self.assertEqual([item['generation'] for item in joined['generations']], [4, 3, 2, 1])
        for item in joined['generations']:
            self.assertEqual((item['issued']['transit_node'], item['owner']['node'], item['owner']['peer_node']),
                             (None, str(self.node), str(SIM)), item)
            self.assertEqual((item['card']['node'], item['card']['peer_node'], item['card']['bank_lost']),
                             (str(SIM), str(self.node), None), item)
            self.assertIsNotNone(item['card']['live_at'], item)
            for finding in ('owner_not_reported', 'card_not_reported', 'open'):
                self.assertNotIn(finding, item['findings'])
        self.assertEqual([(item['owner']['closed_by'], item['owner']['close_reason'], item['owner']['bank_lost'])
                          for item in joined['generations'][1:]],
                         [('remote', 'normal', False), ('remote', 'card_lost', True), ('local', 'normal', False)])
        # Each card device end tells its own side: the slot replaced and the slot lost are
        # local, the line leaving came in the owner's CLOSE.
        self.assertEqual([(item['card']['closed_by'], item['card']['close_reason'])
                          for item in joined['generations'][1:]],
                         [('local', 'normal'), ('local', 'card_lost'), ('remote', 'normal')])
        self.assertEqual(listener.with_prefix('leg_report_refused'), [])
        self.assertEqual(sim.with_prefix('leg_report_'), [])

        self.assertEqual(sim.stop(), 0, sim.lines)
        self.assertEqual(listener.stop(), 0, listener.lines)
        self.assertIn('stopped', listener.lines)

        # The node recorded each leg (NL-39): the line leaving, the lost slot, the replaced
        # slot, and the release, which either end may close first.
        legs = self.legs()
        self.assertEqual([(row['generation'], row['closed_by'], row['close_reason'], row['bank_lost'])
                          for row in legs[:3]],
                         [(1, 'local', 'normal', False), (2, 'remote', 'card_lost', True),
                          (3, 'remote', 'normal', False)])
        self.assertEqual(len(legs), 4)
        self.assertIsNotNone(legs[3]['closed_at'])
        for row in legs:
            self.assertEqual((row['route_id'], row['binding'], row['peer_node'], row['gateway_node'], row['sim_node'],
                              row['sim_wire_id'], row['device_id'], row['delivery']),
                             (self.route, 'binding-remote', SIM, self.node, SIM, 501, self.device, 'reported'))
            self.assertIsNotNone(row['live_at'])
        # The relay's events of the peer session: no device here, the SIM site's tunnel address.
        with Connection(self.settings) as db:
            events = db.execute("SELECT device_id, host(peer_ip) AS peer_ip, wire_id, reason FROM device_connections "
                                "WHERE transport = 'node_link'").fetchall()
        self.assertTrue(events)
        self.assertEqual({(row['device_id'], row['peer_ip'], row['wire_id']) for row in events}, {(None, SIM_IP, 501)})
        self.assertIn('bank_reset_response_relay', {row['reason'] for row in events})

    def test_the_owner_measures_renews_and_ends_the_leg_with_its_channel(self):
        with Connection(self.settings) as db:
            db.execute('UPDATE node_link_bindings SET rtt_limit_ms = 1500 WHERE route_id = ?', (self.route,))
        # Short grants, so that renewals come every five seconds.
        patch = mock.patch.object(authority, 'GRANT_SECONDS', 10)
        patch.start()
        self.addCleanup(patch.stop)
        listener, sim = self.start()
        self.connect('bank')
        line = self.connect('line')
        sim.wait_for(f'leg_opened route={self.route} generation=1 ', seconds=20)
        # Three route PINGs, one a second, under the authority's limit for this binding (NL-23).
        listener.wait_for(f'path_measured route={self.route} generation=1 ', seconds=10)
        measured = listener.with_prefix('path_measured')[0]
        self.assertIn(' samples=3 lost=0 limit_us=1500000', measured)
        self.assertEqual(listener.with_prefix('path_degraded'), [])
        # The grant is renewed at half its life, the generation stays (NL-22).
        listener.wait_for(f'grant_renewal route={self.route} generation=1 ', 2, seconds=20)
        sim.wait_for(f'grant_renewed route={self.route} generation=1', 2, seconds=5)
        self.assertEqual(sim.with_prefix('leg_ended'), [])
        self.assertEqual(self.generation(), 1, 'a renewal keeps the generation')

        # The SIM site goes away: the owner loses the channel and with it the bank slot.
        self.assertEqual(sim.stop(), 0, sim.lines)
        listener.wait_for('channel_down', seconds=20)
        listener.wait_for('route_closed binding=binding-remote', seconds=20)
        self.assertIn('bank_lost=True', listener.with_prefix('route_closed')[0])
        # It comes back: the owner opens the next generation for the line that stayed.
        sim = self.sim('sim-again')
        sim.wait_for('ready')
        self.connect('bank')
        sim.wait_for(f'leg_opened route={self.route} generation=2 ', seconds=30)
        listener.wait_for('leg_live', 2, seconds=20)
        line.close()
        listener.wait_for('route_closed binding=binding-remote', 2, seconds=20)
        self.assertIn('bank_lost=False', listener.with_prefix('route_closed')[1])
        # The authority recorded each generation and the renewals of the first; the node's
        # report carries the path estimate (NL-40).
        joined = self.reported(2)
        second_issued, first_issued = (item['issued'] for item in joined['generations'])
        self.assertGreaterEqual(first_issued['renewals'], 2)
        self.assertEqual(second_issued['renewals'], 0)
        self.assertGreater(first_issued['not_after'], first_issued['issued_at'])
        owner = joined['generations'][1]['owner']
        self.assertEqual((owner['closed_by'], owner['close_reason']), ('channel', 'channel_lost'))
        self.assertGreaterEqual(owner['path']['samples'], 3)

        self.assertEqual(sim.stop(), 0, sim.lines)
        self.assertEqual(listener.stop(), 0, listener.lines)
        first, second = self.legs()
        self.assertEqual((first['closed_by'], first['close_reason'], first['bank_lost']), ('channel', 'channel_lost', True))
        self.assertGreaterEqual(first['path_samples'], 3)
        self.assertGreater(first['path_rtt_us'], 0)
        self.assertEqual((second['closed_by'], second['close_reason'], second['bank_lost']), ('local', 'normal', False))


    def test_a_stopping_node_reports_the_legs_its_stop_ended(self):
        listener, sim = self.start()
        self.connect('bank')
        self.connect('line')
        listener.wait_for(f'leg_live route={self.route} generation=1 ', seconds=20)
        # The authority has the open record before the stop, from the node's usual report.
        deadline = time.monotonic() + 15
        while not (owner := self.owner_report()):
            self.assertLess(time.monotonic(), deadline, 'the open record was not reported')
            time.sleep(0.5)
        self.assertIsNone(owner['closed_at'])

        # The stop closes the channel and with it the leg; the node writes that close and
        # reports it before it exits (NL-40), so the authority need not wait for a restart.
        self.assertEqual(listener.stop(), 0, listener.lines)
        self.assertIn('stopped', listener.lines)
        self.assertEqual(listener.with_prefix('leg_report_') + listener.with_prefix('legs_unsettled'), [])
        owner = self.owner_report()
        self.assertEqual((owner['closed_by'], owner['close_reason'], owner['bank_lost']),
                         ('channel', 'channel_lost', True))
        [row] = self.legs()
        self.assertEqual((row['closed_by'], row['close_reason']), ('channel', 'channel_lost'))
        self.assertGreaterEqual(row['reported_revision'], row['revision'])
        self.assertEqual(sim.stop(), 0, sim.lines)

    def owner_report(self):
        with Connection(self.settings) as db:
            return db.execute("SELECT * FROM node_link_leg_reports WHERE route_id = ? AND role = 'owner' "
                              'AND generation = 1', (self.route,)).fetchone()

if __name__ == '__main__':
    unittest.main()
