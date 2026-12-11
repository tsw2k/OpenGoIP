"""Node Link leg records on PostgreSQL (schema 51, `goipcontrol/node_legs.py`, NL-39).

The writer's statements run against the migrated schema: a leg's row from its open to its
end, the first close kept, a device that this node does not know, the close of an earlier
epoch's legs at a restart, the administrators' API with its filters, and the retention.
"""

from datetime import datetime, timedelta, timezone
from uuid import UUID

import psycopg

from goipcontrol import node_legs
from goipcontrol.database import Connection, migrate
from goipcore.node_link import CloseReason, ErrorCode, RouteDescriptor, SourceKind

from test_foundation import PostgresCase


GATEWAY, SIM, TRANSIT = UUID(int=1), UUID(int=2), UUID(int=3)
ITEM = RouteDescriptor(GATEWAY, UUID(int=11), 401, SIM, UUID(int=12), 501, SourceKind.BANK, TRANSIT)
START = datetime(2026, 12, 11, 10, 0, tzinfo=timezone.utc)


class Clock:
    def __init__(self):
        self.at = START

    def __call__(self):
        self.at += timedelta(seconds=1)
        return self.at


class NodeLegTests(PostgresCase):
    def setUp(self):
        super().setUp()
        migrate(self.settings)
        with Connection(self.settings) as db:
            db.execute("INSERT INTO devices(id,name,kind,capacity,created_at) VALUES('gw','Gateway','gateway',4,'old')")

    def records(self, epoch=7):
        return node_legs.LegRecords(self.settings, epoch, clock=Clock())

    def rows(self):
        with Connection(self.settings) as db:
            return db.execute('SELECT * FROM node_link_legs ORDER BY id').fetchall()

    def test_a_leg_row_follows_the_leg_and_keeps_its_first_close(self):
        records = self.records()
        records.opened('owner', 9, 1, ITEM, TRANSIT, binding='gw-line', device_id='gw', endpoint=2)
        records.live('owner', 9, 1, 'reported')
        records.closed('owner', 9, 1, 'remote', CloseReason.CARD_LOST, bank_lost=True, exchange_open=True,
                       observed=('bank_card_tcp_unacked',),
                       path={'rtt_us': 41000, 'rttvar_us': 9000, 'samples': 4, 'lost': 1, 'limit_us': 1500000})
        records.closed('owner', 9, 1, 'local', 'normal', bank_lost=False)
        # A second OPEN of the same generation and a late OPEN_ACK change nothing.
        records.opened('owner', 9, 1, ITEM, SIM, binding='other')
        records.live('owner', 9, 1, 'unknown')
        self.assertEqual(records.flush(), 6)
        row, = self.rows()
        self.assertEqual({name: row[name] for name in (
            'role', 'epoch', 'route_id', 'generation', 'binding', 'peer_node', 'gateway_node', 'sim_node',
            'transit_node', 'gateway_wire_id', 'sim_wire_id', 'device_id', 'endpoint', 'delivery', 'closed_by',
            'close_reason', 'bank_lost', 'exchange_open', 'observed', 'path_rtt_us', 'path_rttvar_us',
            'path_samples', 'path_lost')},
            {'role': 'owner', 'epoch': 7, 'route_id': 9, 'generation': 1, 'binding': 'gw-line', 'peer_node': TRANSIT,
             'gateway_node': GATEWAY, 'sim_node': SIM, 'transit_node': TRANSIT, 'gateway_wire_id': 401,
             'sim_wire_id': 501, 'device_id': 'gw', 'endpoint': 2, 'delivery': 'reported', 'closed_by': 'remote',
             'close_reason': 'card_lost', 'bank_lost': True, 'exchange_open': True,
             'observed': 'bank_card_tcp_unacked', 'path_rtt_us': 41000, 'path_rttvar_us': 9000, 'path_samples': 4,
             'path_lost': 1})
        self.assertEqual((row['opened_at'], row['live_at'], row['closed_at']),
                         (START + timedelta(seconds=1), START + timedelta(seconds=2), START + timedelta(seconds=3)))
        # Three changes, none reported yet (schema 52); the ignored ones raise no revision.
        self.assertEqual((row['revision'], row['reported_revision']), (3, 0))

    def test_rows_wait_for_the_authority_until_it_had_their_latest_revision(self):
        """NL-40: the node reports a row again after each change the authority has not had."""
        old = self.records(epoch=6)
        old.opened('card', 9, 1, ITEM, TRANSIT, device_id='gw', endpoint=1, delivery='reported')
        old.flush()
        records = self.records()
        for generation in range(2, node_legs.REPORT_ROWS + 4):
            records.opened('owner', 9, generation, ITEM, TRANSIT, binding='gw-line', device_id='gw')
        records.flush()
        batch = records.unreported()
        self.assertEqual(len(batch), node_legs.REPORT_ROWS)
        self.assertEqual((batch[0]['role'], batch[0]['epoch'], batch[0]['generation']), ('card', 6, 1))
        item = node_legs.report_item(batch[1])
        self.assertEqual((item['role'], item['epoch'], item['generation'], item['peer_node'], item['opened_at'],
                          item['closed_at'], item['path']),
                         ('owner', 7, 2, str(TRANSIT), (START + timedelta(seconds=1)).timestamp(), None, None))
        records.mark_reported(batch)
        self.assertEqual([row['generation'] for row in records.unreported()], [node_legs.REPORT_ROWS + 1,
                                                                                node_legs.REPORT_ROWS + 2,
                                                                                node_legs.REPORT_ROWS + 3])
        records.mark_reported(records.unreported())
        self.assertEqual(records.unreported(), [])
        # A row that changed after its batch was read keeps waiting: the revision sent is older.
        records.closed('owner', 9, 2, 'local', 'normal', bank_lost=False)
        records.flush()
        records.mark_reported([dict(batch[1], revision=1)])
        self.assertEqual([(row['generation'], row['revision']) for row in records.unreported()], [(2, 2)])
        # Marks that arrive out of order keep the newest revision.
        newest = records.unreported()
        records.mark_reported(newest)
        records.mark_reported([dict(newest[0], revision=1)])
        self.assertEqual(records.unreported(), [])
        # The restart's close of the earlier epoch's row is a change to report too.
        self.assertEqual(records.close_previous(), 1)
        row, = records.unreported()
        self.assertEqual((row['epoch'], row['closed_by'], row['revision']), (6, 'restart', 2))
        self.assertEqual(node_legs.report_item(row)['close_reason'], 'node_restarted')

    def test_a_card_leg_of_an_unknown_device_and_both_roles_of_one_generation(self):
        records = self.records()
        records.opened('card', 9, 1, ITEM, TRANSIT, device_id='gone', endpoint=1, delivery='unknown')
        records.closed('card', 9, 1, 'channel', ErrorCode.UNKNOWN_ROUTE, exchange_open=False)
        records.opened('owner', 9, 1, ITEM, TRANSIT, binding='gw-line', device_id='gw')
        records.flush()
        card, owner = self.rows()
        self.assertEqual((card['role'], card['device_id'], card['binding'], card['close_reason'], card['bank_lost']),
                         ('card', None, None, 'error_unknown_route', None))
        self.assertEqual((owner['role'], owner['closed_at']), ('owner', None))

    def test_the_schema_refuses_rows_that_break_its_rules(self):
        insert = ('INSERT INTO node_link_legs (role,epoch,route_id,generation,binding,bank_lost,peer_node,gateway_node,'
                  'sim_node,gateway_wire_id,sim_wire_id,opened_at,closed_at,closed_by,close_reason) '
                  "VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,401,501,now(),%s,%s,%s)")
        good = ['owner', 7, 9, 1, 'gw-line', None, SIM, GATEWAY, SIM, None, None, None]
        bad = {0: 'transit', 1: 0, 2: 0, 3: 0, 4: '', 9: START}
        for index, value in bad.items():
            with self.subTest(column=index), psycopg.connect(self.url, autocommit=True,
                                                               options=f'-c search_path={self.schema}') as db:
                values = list(good)
                values[index] = value
                with self.assertRaises(psycopg.errors.CheckViolation):
                    db.execute(insert, values)
        with psycopg.connect(self.url, autocommit=True, options=f'-c search_path={self.schema}') as db:
            for values in (['card', 7, 9, 1, 'gw-line', None], ['card', 7, 9, 1, None, True]):
                with self.assertRaises(psycopg.errors.CheckViolation):
                    db.execute(insert, [*values, SIM, GATEWAY, SIM, None, None, None])
            with self.assertRaises(psycopg.errors.CheckViolation):
                db.execute(insert, [*good[:9], START, 'restart', 'x' * 65])
            db.execute(insert, good)
            with self.assertRaises(psycopg.errors.UniqueViolation):
                db.execute(insert, good)

    def test_a_restart_closes_the_open_legs_of_earlier_epochs_with_an_unknown_outcome(self):
        earlier = self.records(epoch=6)
        earlier.opened('owner', 9, 1, ITEM, TRANSIT, binding='gw-line', device_id='gw')
        earlier.opened('card', 10, 1, ITEM, TRANSIT)
        earlier.closed('card', 10, 1, 'local', 'normal', exchange_open=False)
        earlier.opened('card', 11, 1, ITEM, TRANSIT)
        earlier.flush()
        current = self.records(epoch=7)
        current.opened('owner', 9, 2, ITEM, TRANSIT, binding='gw-line', device_id='gw')
        current.flush()
        self.assertEqual(current.close_previous(), 2)
        rows = {(row['epoch'], row['route_id']): row for row in self.rows()}
        for key in ((6, 9), (6, 11)):
            row = rows[key]
            self.assertEqual((row['closed_by'], row['close_reason'], row['exchange_open']),
                             ('restart', 'node_restarted', None))
            self.assertIsNotNone(row['closed_at'])
        self.assertEqual(rows[(6, 10)]['close_reason'], 'normal')
        self.assertIsNone(rows[(7, 9)]['closed_at'])
        self.assertEqual(current.close_previous(), 0)

    def test_administrators_read_the_newest_legs_with_filters(self):
        self.seed_user()
        self.seed_user('viewer', 'viewer')
        records = self.records()
        records.opened('owner', 9, 1, ITEM, TRANSIT, binding='gw-line', device_id='gw', endpoint=2)
        records.closed('owner', 9, 1, 'channel', 'channel_lost', bank_lost=True)
        records.opened('owner', 9, 2, ITEM, TRANSIT, binding='gw-line', device_id='gw', endpoint=2)
        records.opened('card', 12, 1, ITEM, GATEWAY)
        records.flush()
        with self.client() as admin, self.client() as viewer:
            self.login(admin)
            self.login(viewer, 'viewer')
            self.assertEqual(viewer.get('/api/v1/node-link-legs').status_code, 403)
            items = admin.get('/api/v1/node-link-legs').json()['items']
            self.assertEqual([(item['role'], item['route_id'], item['generation']) for item in items],
                             [('card', 12, 1), ('owner', 9, 2), ('owner', 9, 1)])
            first = items[2]
            self.assertEqual((first['device_name'], first['peer_node'], first['transit_node'], first['closed_by'],
                              first['bank_lost']), ('Gateway', str(TRANSIT), str(TRANSIT), 'channel', True))
            for query, expected in (('role=owner', [2, 1]), ('route_id=9&open=1', [2]),
                                    ('closed_by=channel', [1]), ('route_id=12', [1])):
                with self.subTest(query=query):
                    found = admin.get('/api/v1/node-link-legs?' + query).json()['items']
                    self.assertEqual([item['generation'] for item in found], expected)
            for query in ('role=transit', 'closed_by=peer', 'route_id=-1', 'route_id=0', 'route_id=x',
                          'route_id=99999999999999999999'):
                with self.subTest(query=query):
                    self.assertEqual(admin.get('/api/v1/node-link-legs?' + query).status_code, 422)

    def test_administrators_read_the_authoritys_join_of_a_route(self):
        """NL-40 at the authority's host: the portal serves the join of one route."""
        from goipcontrol import node_authority as authority

        self.seed_user()
        self.seed_user('viewer', 'viewer')
        with Connection(self.settings) as db:
            authority.enroll(db, GATEWAY, '127.7.1.1')
            authority.enroll(db, SIM, '127.7.1.2')
            route = authority.add_binding(db, name='binding-remote', gateway_node=GATEWAY, gateway_wire_id=401,
                                          sim_node=SIM, sim_wire_id=501)
        with self.client() as admin, self.client() as viewer:
            self.login(admin)
            self.login(viewer, 'viewer')
            self.assertEqual(viewer.get(f'/api/v1/node-link-routes/{route}').status_code, 403)
            joined = admin.get(f'/api/v1/node-link-routes/{route}?limit=5').json()
            self.assertEqual((joined['route_id'], joined['name'], joined['sim_node'], joined['generations']),
                             (route, 'binding-remote', str(SIM), []))
            for path, status in ((f'{route + 1}', 404), ('x', 404), (f'{route}?limit=0', 422)):
                with self.subTest(path=path):
                    self.assertEqual(admin.get('/api/v1/node-link-routes/' + path).status_code, status)

    def test_records_of_legs_that_ended_long_ago_are_pruned(self):
        records = self.records()
        for route in (9, 10, 11):
            records.opened('card', route, 1, ITEM, GATEWAY)
        records.closed('card', 9, 1, 'local', 'normal')
        records.closed('card', 10, 1, 'local', 'normal')
        records.flush()
        with Connection(self.settings) as db:
            db.execute("UPDATE node_link_legs SET closed_at=clock_timestamp()-interval '31 days' WHERE route_id=9")
            db.execute("UPDATE node_link_legs SET opened_at=clock_timestamp()-interval '40 days' WHERE route_id=11")
        node_legs.prune(self.settings)
        self.assertEqual([row['route_id'] for row in self.rows()], [10, 11])
