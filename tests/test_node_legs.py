"""Leg records of a Node Link node (`goipcontrol/node_legs.py`, NL-39), without PostgreSQL.

A recording connection stands in for the database: the tests check what is queued, what one
flush writes and in which order, what stays queued when the database fails, and the close of
an earlier epoch's legs. `tests_postgres/test_node_legs.py` runs the statements on PostgreSQL.
"""

import asyncio
from datetime import datetime, timezone
import unittest
from unittest import mock
from uuid import UUID

from goipcore.node_link import CloseReason, ErrorCode, RouteDescriptor, SourceKind
from goipcontrol import node_legs, node_transit


GATEWAY, SIM = UUID(int=1), UUID(int=2)
AT = datetime(2026, 12, 11, tzinfo=timezone.utc)
ITEM = RouteDescriptor(GATEWAY, UUID(int=11), 401, SIM, UUID(int=12), 501, SourceKind.BANK)


class Result:
    rowcount = 2


class Database:
    def __init__(self, log, fail=False):
        self.log = log
        self.broken = fail

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def write_transaction(self):
        self.log.append('transaction')
        return self

    def execute(self, statement, parameters=()):
        if self.broken:
            raise OSError('database unavailable')
        self.log.append((statement.split()[0], statement.split()[2], parameters))
        return Result()


class Records(unittest.TestCase):
    def setUp(self):
        self.log = []
        self.broken = False
        self.logged = []
        patcher = mock.patch.object(node_legs, 'log', lambda event, **fields: self.logged.append((event, fields)))
        patcher.start()
        self.addCleanup(patcher.stop)
        self.records = node_legs.LegRecords('settings', 7, connect=self.connect, clock=lambda: AT)

    def connect(self, settings):
        self.assertEqual(settings, 'settings')
        return Database(self.log, self.broken)

    def test_reason_names_keep_close_reasons_and_error_codes_apart(self):
        # The two enumerations share values; the type decides the name.
        self.assertEqual(ErrorCode.UNKNOWN_ROUTE, CloseReason.NORMAL)
        self.assertEqual(node_legs.reason_name(CloseReason.NORMAL), 'normal')
        self.assertEqual(node_legs.reason_name(ErrorCode.UNKNOWN_ROUTE), 'error_unknown_route')
        self.assertEqual(node_legs.reason_name(CloseReason.PATH_DEGRADED), 'path_degraded')
        self.assertEqual(node_legs.reason_name('line_left'), 'line_left')

    def test_a_flush_writes_the_queue_in_order_in_one_transaction(self):
        self.records.opened('owner', 9, 1, ITEM, SIM, binding='gw-line', device_id='gw', endpoint=2)
        self.records.live('owner', 9, 1, 'reported')
        self.records.closed('owner', 9, 1, 'remote', CloseReason.CARD_LOST, bank_lost=True, exchange_open=True,
                            observed=('bank_card_tcp_unacked',),
                            path={'rtt_us': 10, 'rttvar_us': 5, 'samples': 3, 'lost': 1, 'limit_us': 2})
        self.assertEqual(self.records.flush(), 3)
        transaction, *writes = self.log
        self.assertEqual(transaction, 'transaction')
        self.assertEqual([item[:2] for item in writes],
                         [('INSERT', 'node_link_legs'), ('UPDATE', 'SET'), ('UPDATE', 'SET')])
        insert, live, closed = (item[2] for item in writes)
        self.assertEqual(insert, ('owner', 7, 9, 1, 'gw-line', SIM, GATEWAY, SIM, None, 401, 501, 'gw', 2, None, AT))
        self.assertEqual(live, (AT, 'reported', 'owner', 7, 9, 1))
        self.assertEqual(closed, (AT, 'remote', 'card_lost', True, True, 'bank_card_tcp_unacked', 10, 5, 3, 1,
                                  'owner', 7, 9, 1))
        self.assertEqual(len(self.records.pending), 0)
        self.assertEqual(self.records.flush(), 0)

    def test_a_card_record_has_no_binding_and_a_close_without_a_path(self):
        self.records.opened('card', 9, 1, ITEM, GATEWAY, device_id='', delivery='unknown')
        self.records.closed('card', 9, 1, 'channel', 'channel_lost', exchange_open=False)
        self.records.flush()
        insert, closed = (item[2] for item in self.log[1:])
        self.assertEqual(insert[4:6], (None, GATEWAY))
        self.assertEqual(insert[11:14], (None, 0, 'unknown'))
        self.assertEqual(closed[1:10], ('channel', 'channel_lost', None, False, '', None, None, None, None))

    def test_records_stay_queued_while_the_database_fails(self):
        self.records.live('owner', 9, 1, 'reported')
        self.broken = True
        with self.assertRaises(OSError):
            self.records.flush()
        self.assertEqual(len(self.records.pending), 1)
        self.broken = False
        self.records.live('owner', 9, 2, 'reported')
        self.assertEqual(self.records.flush(), 2)
        self.assertEqual(len(self.records.pending), 0)

    def test_a_record_queued_during_a_flush_stays_for_the_next(self):
        self.records.live('owner', 9, 1, 'reported')
        connect = self.connect

        def late(settings):
            self.records.live('owner', 9, 2, 'reported')
            return connect(settings)

        self.records.connect = late
        self.assertEqual(self.records.flush(), 1)
        self.assertEqual([item[4] for item in self.records.pending], [2])

    def test_the_oldest_records_give_way_at_the_limit_and_the_loss_is_logged(self):
        with mock.patch.object(node_legs, 'PENDING_LIMIT', 3):
            for generation in range(1, 6):
                self.records.live('owner', 9, generation, 'reported')
        self.assertEqual([item[4] for item in self.records.pending], [3, 4, 5])
        self.records.flush()
        self.assertEqual(self.logged, [('leg_records_dropped', {'count': 2})])
        self.logged.clear()
        self.records.flush()
        self.assertEqual(self.logged, [])

    def test_without_settings_records_only_queue(self):
        records = node_legs.LegRecords(None, 7, connect=mock.Mock(side_effect=AssertionError))
        records.live('card', 9, 1, 'reported')
        self.assertEqual(records.flush(), 0)
        self.assertEqual(records.close_previous(), 0)
        self.assertEqual(len(records.pending), 1)

    def test_records_are_checked(self):
        with self.assertRaises(ValueError):
            self.records.live('transit', 9, 1, 'reported')
        with self.assertRaises(ValueError):
            self.records.closed('owner', 9, 1, 'restart', 'node_restarted')
        self.records.closed('owner', 9, 1, 'local', 'normal', observed=['x' * 200, 'y' * 200])
        self.assertEqual(len(self.records.pending[0][6]['observed']), node_legs.OBSERVED_LIMIT)

    def test_an_earlier_epochs_open_legs_close_as_restarted(self):
        self.assertEqual(self.records.close_previous(), 2)
        _, (verb, _, parameters) = self.log
        self.assertEqual((verb, parameters), ('UPDATE', (7,)))
        self.assertEqual(self.logged, [('leg_records_restarted', {'count': 2})])

    def test_run_closes_the_earlier_epoch_then_writes_until_stopped_and_once_more(self):
        async def scenario():
            stop = asyncio.Event()
            task = asyncio.create_task(self.records.run(stop))
            await asyncio.sleep(0.05)
            self.records.live('owner', 9, 1, 'reported')
            stop.set()
            await task

        with mock.patch.object(node_legs, 'FLUSH_SECONDS', 10):
            asyncio.run(scenario())
        self.assertEqual([item[0] for item in self.log if item != 'transaction'], ['UPDATE', 'UPDATE'])
        self.assertEqual(self.log[-1][2][2:], ('owner', 7, 9, 1))
        self.assertEqual(len(self.records.pending), 0)

    def test_run_goes_on_when_the_database_fails(self):
        async def scenario():
            stop = asyncio.Event()
            self.broken = True
            self.records.live('owner', 9, 1, 'reported')
            with self.assertLogs(node_legs.LOG, 'ERROR') as logs:
                task = asyncio.create_task(self.records.run(stop))
                await asyncio.sleep(0.05)
                stop.set()
                await task
            return logs.output

        with mock.patch.object(node_legs, 'FLUSH_SECONDS', 0.01):
            output = asyncio.run(scenario())
        self.assertIn('earlier epoch', output[0])
        self.assertTrue(all('could not be written' in line for line in output[1:]))
        self.assertEqual(len(self.records.pending), 1)


class Client:
    def __init__(self, refuse=(), failure=None):
        self.reports = []
        self.refuse = refuse
        self.failure = failure

    async def report_legs(self, epoch, legs):
        if self.failure is not None:
            raise self.failure
        self.reports.append((epoch, legs))
        refused = [{'index': index, 'error': 'not this end'} for index in self.refuse if index < len(legs)]
        return {'accepted': len(legs) - len(refused), 'refused': refused}


def row(number, revision=1, **fields):
    base = {'id': number, 'revision': revision, 'role': 'owner', 'epoch': 7, 'route_id': 9, 'generation': number,
            'peer_node': SIM, 'delivery': 'reported', 'opened_at': AT, 'live_at': None, 'closed_at': None,
            'closed_by': None, 'close_reason': None, 'bank_lost': None, 'exchange_open': None, 'observed': '',
            'path_rtt_us': None, 'path_rttvar_us': None, 'path_samples': None, 'path_lost': None}
    return {**base, **fields}


class Reporting(unittest.TestCase):
    def setUp(self):
        self.logged = []
        patcher = mock.patch.object(node_legs, 'log', lambda event, **fields: self.logged.append((event, fields)))
        patcher.start()
        self.addCleanup(patcher.stop)
        self.rows = []
        self.marked = []
        self.records = node_legs.LegRecords('settings', 8)
        self.records.unreported = lambda: self.rows[:node_legs.REPORT_ROWS]
        self.records.mark_reported = self.mark

    def mark(self, rows):
        self.marked.append([item['id'] for item in rows])
        self.rows = [item for item in self.rows if item not in rows]

    def test_a_row_is_reported_as_the_authority_takes_it(self):
        closed = row(1, 3, live_at=AT, closed_at=AT, closed_by='remote', close_reason='card_lost', bank_lost=True,
                     exchange_open=True, observed='bank_card_tcp_unacked', path_rtt_us=41000, path_rttvar_us=9000,
                     path_samples=4, path_lost=1)
        self.assertEqual(node_legs.report_item(closed), {
            'role': 'owner', 'epoch': 7, 'route_id': 9, 'generation': 1, 'peer_node': str(SIM),
            'delivery': 'reported', 'opened_at': AT.timestamp(), 'live_at': AT.timestamp(),
            'closed_at': AT.timestamp(), 'closed_by': 'remote', 'close_reason': 'card_lost', 'bank_lost': True,
            'exchange_open': True, 'observed': 'bank_card_tcp_unacked',
            'path': {'rtt_us': 41000, 'rttvar_us': 9000, 'samples': 4, 'lost': 1}})
        opened = node_legs.report_item(row(2, role='card'))
        self.assertEqual((opened['live_at'], opened['closed_at'], opened['path']), (None, None, None))

    def test_reports_go_in_batches_and_refusals_are_logged_and_not_sent_again(self):
        client = self.records.client = Client(refuse=(1,))
        self.rows = [row(number) for number in range(1, node_legs.REPORT_ROWS + 3)]

        async def scenario():
            self.assertTrue(await self.records.report())
            self.assertFalse(await self.records.report())
            self.assertFalse(await self.records.report())

        asyncio.run(scenario())
        self.assertEqual([len(legs) for _, legs in client.reports], [node_legs.REPORT_ROWS, 2])
        self.assertEqual({epoch for epoch, _ in client.reports}, {8})
        self.assertEqual(self.marked, [list(range(1, node_legs.REPORT_ROWS + 1)),
                                       [node_legs.REPORT_ROWS + 1, node_legs.REPORT_ROWS + 2]])
        self.assertEqual([fields for event, fields in self.logged if event == 'leg_report_refused'],
                         [{'route': 9, 'generation': 2, 'role': 'owner', 'error': 'not this end'},
                          {'route': 9, 'generation': node_legs.REPORT_ROWS + 2, 'role': 'owner',
                           'error': 'not this end'}])

    def test_nothing_is_reported_without_a_client_or_settings_and_a_failure_keeps_the_rows(self):
        self.rows = [row(1)]
        self.assertFalse(asyncio.run(self.records.report()))
        self.records.client = Client(failure=node_transit.Unreachable('down'))
        with self.assertRaises(node_transit.Unreachable):
            asyncio.run(self.records.report())
        self.assertEqual((self.marked, len(self.rows)), ([], 1))
        records = node_legs.LegRecords(None, 8)
        records.client = Client()
        self.assertFalse(asyncio.run(records.report()))
        self.assertEqual(records.client.reports, [])

    def test_run_reports_every_few_seconds_and_logs_a_failed_report(self):
        self.records.flush = lambda: 0
        self.records.close_previous = lambda: 0
        client = self.records.client = Client(failure=node_transit.Refused(409, 'Epoch 3 is not the registered epoch'))
        self.rows = [row(1)]

        async def scenario():
            stop = asyncio.Event()
            task = asyncio.create_task(self.records.run(stop))
            await asyncio.sleep(0.05)
            client.failure = None
            await asyncio.sleep(0.1)
            self.assertEqual(client.reports, [], 'not before the report interval')
            await asyncio.sleep(0.25)
            stop.set()
            await task

        with mock.patch.object(node_legs, 'FLUSH_SECONDS', 0.01), mock.patch.object(node_legs, 'REPORT_SECONDS', 0.3):
            asyncio.run(scenario())
        failed = [fields['error'] for event, fields in self.logged if event == 'leg_report_failed']
        self.assertEqual([(error.status, error.message) for error in failed],
                         [(409, 'Epoch 3 is not the registered epoch')])
        self.assertEqual(len(client.reports), 1)


    def test_a_stopping_node_writes_and_reports_everything_still_unanswered(self):
        client = self.records.client = Client(refuse=(0,))
        self.rows = [row(number) for number in range(1, node_legs.REPORT_ROWS + 3)]
        flushed = []
        self.records.flush = lambda: flushed.append(len(self.rows)) or 0
        asyncio.run(self.records.finish())
        # Written first, so that the legs that ended with the channels go too; then every batch.
        self.assertEqual(flushed, [node_legs.REPORT_ROWS + 2])
        self.assertEqual([len(legs) for _, legs in client.reports], [node_legs.REPORT_ROWS, 2])
        self.assertEqual(self.rows, [])
        self.assertEqual([event for event, _ in self.logged], ['leg_report_refused', 'leg_report_refused'])

    def test_a_stopping_node_gives_up_on_an_authority_that_fails_or_does_not_answer(self):
        self.records.flush = lambda: 0
        self.rows = [row(1)]
        self.records.client = Client(failure=node_transit.Unreachable('down'))
        asyncio.run(self.records.finish())
        self.assertEqual([(event, str(fields['error'])) for event, fields in self.logged],
                         [('leg_report_failed', 'unreachable: down')])
        self.assertEqual(len(self.rows), 1)

        class Silent:
            async def report_legs(self, epoch, legs):
                await asyncio.sleep(60)

        self.logged.clear()
        self.records.client = Silent()

        async def scenario():
            started = asyncio.get_running_loop().time()
            await self.records.finish(limit=0.1)
            return asyncio.get_running_loop().time() - started

        self.assertLess(asyncio.run(scenario()), 1.0)
        self.assertEqual(self.logged, [('leg_report_unfinished', {'seconds': 0.1})])
        self.assertEqual((self.marked, len(self.rows)), ([], 1))

    def test_a_stopping_node_does_not_report_what_it_could_not_write(self):
        client = self.records.client = Client()
        self.rows = [row(1)]

        def broken():
            raise RuntimeError('database down')

        self.records.flush = broken
        with self.assertLogs(node_legs.LOG, 'ERROR'):
            asyncio.run(self.records.finish())
        self.assertEqual(client.reports, [])

if __name__ == '__main__':
    unittest.main()
