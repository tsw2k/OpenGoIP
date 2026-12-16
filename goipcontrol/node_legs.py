"""Leg records of a Node Link node (NL-37, NL-39).

A Python node keeps one `node_link_legs` row for each leg it holds, as owner end
(`node_owner`) or as card device end (`node_card`): the descriptor's ends, the channel peer,
the local device, and when the leg opened, began to carry frames and ended, with who ended
it and why. The owner end adds whether the route ended as a lost bank slot, what the bank
had acknowledged and the path's last estimate; either end notes whether a card exchange was
open when the leg ended, so that its outcome stays unknown and is not taken as delivered.

Both ends of a leg know its `route_id` and generation, so their rows join on them. Records
are queued on the event loop and written once a second from a thread: a leg's frames cause
no database work. When the node starts, rows of an earlier epoch still open are closed as
`restart`, with the outcome of their last exchange unknown.

Every change of a row raises its revision. Every few seconds the node reports the rows
whose latest revision the authority has not seen (`POST /nodes/{node}/legs`, NL-27); the
authority joins both ends' records with the generation it issued (NL-40). A row the
authority refuses is logged and not sent again until it changes.
"""

import asyncio
from collections import deque
from datetime import datetime, timezone
import logging
from threading import Lock

from goipcore.node_link import CloseReason, ErrorCode

from .database import Connection
from .node_transit import log


LOG = logging.getLogger(__name__)
ROLES = ('owner', 'card')
CLOSED_BY = ('local', 'remote', 'channel', 'restart')
FLUSH_SECONDS = 1.0
# Records waiting for the database; the oldest give way when it stays away this long.
PENDING_LIMIT = 4096
RETENTION_DAYS = 30
READ_LIMIT = 100
OBSERVED_LIMIT = 256
REPORT_SECONDS = 5.0
# Rows in one report; the authority takes at most this many (`node_authority.LEG_REPORTS`).
REPORT_ROWS = 32
# At a stop the last report waits this long at most for the authority (NL-40).
FINAL_REPORT_SECONDS = 10.0


def reason_name(reason):
    """The name of a `CLOSE` reason, or of an `ERROR` code with an `error_` prefix. The two
    enumerations share values, so the type decides."""
    if isinstance(reason, ErrorCode):
        return 'error_' + reason.name.lower()
    if isinstance(reason, CloseReason):
        return reason.name.lower()
    return str(reason)


def now():
    return datetime.now(timezone.utc)


class LegRecords:
    """The leg records of one node epoch, written by `run` or `flush`. With no `settings`
    nothing is written and the records only queue (offline tests)."""

    def __init__(self, settings, epoch, *, connect=Connection, clock=now):
        self.settings = settings
        self.epoch = epoch
        self.connect = connect
        self.clock = clock
        self.pending = deque()
        self.lock = Lock()
        self.sequence = 0
        self.dropped = 0
        # The authority client (`node_transit.AuthorityClient`), once the node runs.
        self.client = None

    def add(self, kind, role, route_id, generation, **fields):
        if role not in ROLES:
            raise ValueError('A leg record has the role owner or card')
        with self.lock:
            if len(self.pending) >= PENDING_LIMIT:
                self.pending.popleft()
                self.dropped += 1
            self.sequence += 1
            self.pending.append((self.sequence, kind, role, route_id, generation, self.clock(), fields))

    def opened(self, role, route_id, generation, descriptor, peer, *, binding=None, device_id=None, endpoint=0,
               delivery=None):
        """The leg exists: the owner sent its `OPEN`, or the card device end accepted one."""
        self.add('opened', role, route_id, generation, binding=binding, peer=peer, descriptor=descriptor,
                 device_id=device_id or None, endpoint=endpoint, delivery=delivery)

    def live(self, role, route_id, generation, delivery):
        """The leg carries frames: `OPEN_ACK` at the owner end."""
        self.add('live', role, route_id, generation, delivery=delivery)

    def closed(self, role, route_id, generation, by, reason, *, bank_lost=None, exchange_open=None, observed=(),
               path=None):
        """The leg ended; only the first close of a leg is kept."""
        if by not in CLOSED_BY[:3]:
            raise ValueError('A leg closes locally, remotely or with its channel')
        self.add('closed', role, route_id, generation, by=by, reason=reason_name(reason), bank_lost=bank_lost,
                 exchange_open=exchange_open, observed=','.join(observed)[:OBSERVED_LIMIT], path=path)

    # Writing.

    def flush(self):
        """Write the queued records in one transaction; they stay queued if it fails."""
        with self.lock:
            batch = list(self.pending)
            dropped, self.dropped = self.dropped, 0
        if dropped:
            log('leg_records_dropped', count=dropped)
        if not batch or self.settings is None:
            return 0
        with self.connect(self.settings) as db, db.write_transaction():
            for record in batch:
                write(db, self.epoch, record)
        last = batch[-1][0]
        with self.lock:
            while self.pending and self.pending[0][0] <= last:
                self.pending.popleft()
        return len(batch)

    def close_previous(self):
        """Close the rows that an earlier epoch of this node left open."""
        if self.settings is None:
            return 0
        with self.connect(self.settings) as db, db.write_transaction():
            closed = db.execute(
                "UPDATE node_link_legs SET closed_at=clock_timestamp(),closed_by='restart',"
                "close_reason='node_restarted',exchange_open=NULL,revision=revision+1 "
                "WHERE closed_at IS NULL AND epoch<>?",
                (self.epoch,),
            ).rowcount
        if closed:
            log('leg_records_restarted', count=closed)
        return closed

    # Reporting to the authority.

    def unreported(self):
        """The oldest rows whose latest revision the authority has not had."""
        with self.connect(self.settings) as db:
            return db.execute(
                'SELECT id,revision,role,epoch,route_id,generation,peer_node,delivery,opened_at,live_at,closed_at,'
                'closed_by,close_reason,bank_lost,exchange_open,observed,path_rtt_us,path_rttvar_us,path_samples,'
                f'path_lost FROM node_link_legs WHERE reported_revision<revision ORDER BY id LIMIT {REPORT_ROWS}',
            ).fetchall()

    def mark_reported(self, rows):
        with self.connect(self.settings) as db, db.write_transaction():
            for row in rows:
                db.execute('UPDATE node_link_legs SET reported_revision=GREATEST(reported_revision,?) WHERE id=?',
                           (row['revision'], row['id']))

    async def report(self):
        """Send the unreported rows to the authority; True when a full batch went, so that
        more may wait. A failed call leaves them for the next pass."""
        if self.settings is None or self.client is None:
            return False
        rows = await asyncio.to_thread(self.unreported)
        if not rows:
            return False
        reply = await self.client.report_legs(self.epoch, [report_item(row) for row in rows])
        for item in reply['refused']:
            row = rows[item['index']]
            log('leg_report_refused', route=row['route_id'], generation=row['generation'], role=row['role'],
                error=item['error'])
        await asyncio.to_thread(self.mark_reported, rows)
        return len(rows) == REPORT_ROWS

    async def run(self, stop):
        """Close an earlier epoch's open rows, then write the queue once a second until `stop`
        is set, and once more after; report to the authority every `REPORT_SECONDS`. The last
        report is `finish`, once the node's channels are closed."""
        from .node_transit import AuthorityError

        try:
            await asyncio.to_thread(self.close_previous)
        except Exception:
            LOG.exception('Node Link leg records of an earlier epoch could not be closed')
        reported = None
        while True:
            stopping = stop.is_set()
            try:
                await asyncio.to_thread(self.flush)
            except Exception:
                LOG.exception('Node Link leg records could not be written')
            now = asyncio.get_running_loop().time()
            if not stopping and (reported is None or now - reported >= REPORT_SECONDS):
                reported = now
                try:
                    while await self.report():
                        pass
                except AuthorityError as error:
                    log('leg_report_failed', error=error)
                except Exception:
                    LOG.exception('Node Link leg records could not be reported')
            if stopping:
                return
            try:
                async with asyncio.timeout(FLUSH_SECONDS):
                    await stop.wait()
            except TimeoutError:
                pass


    async def finish(self, limit=FINAL_REPORT_SECONDS):
        """At a stop, after the node's channels closed and its legs ended: write what their
        ends queued and report every row the authority has not answered, for `limit` seconds at
        most (NL-40). What is left the next start reports, after its registration closed the
        records as `restart`."""
        from .node_transit import AuthorityError

        try:
            await asyncio.to_thread(self.flush)
        except Exception:
            LOG.exception('Node Link leg records could not be written')
            return
        try:
            async with asyncio.timeout(limit):
                while await self.report():
                    pass
        except TimeoutError:
            log('leg_report_unfinished', seconds=limit)
        except AuthorityError as error:
            log('leg_report_failed', error=error)
        except Exception:
            LOG.exception('Node Link leg records could not be reported')

def write(db, epoch, record):
    _, kind, role, route_id, generation, at, fields = record
    key = (role, epoch, route_id, generation)
    if kind == 'opened':
        descriptor = fields['descriptor']
        db.execute(
            'INSERT INTO node_link_legs (role,epoch,route_id,generation,binding,peer_node,gateway_node,sim_node,'
            'transit_node,gateway_wire_id,sim_wire_id,device_id,endpoint,delivery,opened_at) '
            'SELECT ?,?,?,?,?,?,?,?,?,?,?,(SELECT id FROM devices WHERE id=?),?,?,? '
            'ON CONFLICT ON CONSTRAINT node_link_legs_leg_key DO NOTHING',
            (*key, fields['binding'], fields['peer'], descriptor.gateway_node, descriptor.sim_node,
             descriptor.transit_node, descriptor.gateway_wire_id, descriptor.sim_wire_id, fields['device_id'],
             fields['endpoint'], fields['delivery'], at),
        )
    elif kind == 'live':
        db.execute(
            'UPDATE node_link_legs SET live_at=?,delivery=?,revision=revision+1 '
            'WHERE role=? AND epoch=? AND route_id=? AND generation=? AND live_at IS NULL AND closed_at IS NULL',
            (at, fields['delivery'], *key),
        )
    else:
        path = fields['path'] or {}
        db.execute(
            'UPDATE node_link_legs SET closed_at=?,closed_by=?,close_reason=?,bank_lost=?,exchange_open=?,observed=?,'
            'path_rtt_us=?,path_rttvar_us=?,path_samples=?,path_lost=?,revision=revision+1 '
            'WHERE role=? AND epoch=? AND route_id=? AND generation=? AND closed_at IS NULL',
            (at, fields['by'], fields['reason'], fields['bank_lost'], fields['exchange_open'], fields['observed'],
             path.get('rtt_us'), path.get('rttvar_us'), path.get('samples'), path.get('lost'), *key),
        )


def seconds(value):
    return None if value is None else value.timestamp()


def report_item(row):
    """A row as the authority takes it (NL-27): times in Unix seconds."""
    path = None if row['path_samples'] is None else {
        'rtt_us': row['path_rtt_us'], 'rttvar_us': row['path_rttvar_us'], 'samples': row['path_samples'],
        'lost': row['path_lost']}
    return {'role': row['role'], 'epoch': row['epoch'], 'route_id': row['route_id'], 'generation': row['generation'],
            'peer_node': str(row['peer_node']), 'delivery': row['delivery'], 'opened_at': seconds(row['opened_at']),
            'live_at': seconds(row['live_at']), 'closed_at': seconds(row['closed_at']), 'closed_by': row['closed_by'],
            'close_reason': row['close_reason'], 'bank_lost': row['bank_lost'], 'exchange_open': row['exchange_open'],
            'observed': row['observed'], 'path': path}


# The portal and the operator.

FILTERS = {'role': ROLES, 'closed_by': CLOSED_BY}


def read(db, user, query):
    """The newest leg records, for administrators: `role`, `closed_by`, `route_id` and
    `open=1` (legs not ended) narrow them; `limit` (1 to `READ_LIMIT`) and `offset` page them.
    `reported` says whether the authority answered the record's latest revision, taking or
    refusing it (NL-40); a refusal is logged as `leg_report_refused`."""
    from portal.resources import APIError

    if user['role'] != 'admin':
        raise APIError(403, 'Administrator permissions are required')
    conditions, parameters = [], []
    for name, choices in FILTERS.items():
        value = query.get(name)
        if not value:
            continue
        if value not in choices:
            raise APIError(422, 'Select a leg role or how the leg closed')
        conditions.append(f'g.{name}=?')
        parameters.append(value)
    if route_id := query.get('route_id'):
        if not route_id.isascii() or not route_id.isdigit() or not 1 <= int(route_id) <= 2 ** 63 - 1:
            raise APIError(422, 'A route id is a positive integer')
        conditions.append('g.route_id=?')
        parameters.append(int(route_id))
    if query.get('open') in ('1', 'true'):
        conditions.append('g.closed_at IS NULL')
    where = 'WHERE ' + ' AND '.join(conditions) if conditions else ''

    def number(name, default, low, high):
        value = query.get(name, str(default))
        if not value.isascii() or not value.isdigit() or not low <= int(value) <= high:
            raise APIError(422, f'`{name}` is {low} to {high}')
        return int(value)

    limit, offset = number('limit', READ_LIMIT, 1, READ_LIMIT), number('offset', 0, 0, 2 ** 31 - 1)
    total = db.execute(f'SELECT count(*) AS total FROM node_link_legs g {where}', parameters).fetchone()['total']
    rows = db.execute(
        'SELECT g.id,g.role,g.epoch,g.route_id,g.generation,g.binding,g.peer_node::text AS peer_node,'
        'g.gateway_node::text AS gateway_node,g.sim_node::text AS sim_node,g.transit_node::text AS transit_node,'
        'g.gateway_wire_id,g.sim_wire_id,g.device_id,d.name AS device_name,g.endpoint,g.delivery,'
        'g.opened_at,g.live_at,g.closed_at,'
        'g.closed_by,g.close_reason,g.bank_lost,g.exchange_open,g.observed,g.path_rtt_us,g.path_rttvar_us,'
        'g.path_samples,g.path_lost,g.reported_revision>=g.revision AS reported '
        f'FROM node_link_legs g LEFT JOIN devices d ON d.id=g.device_id {where} '
        'ORDER BY g.opened_at DESC,g.id DESC LIMIT ? OFFSET ?', (*parameters, limit, offset),
    ).fetchall()
    items = [{**row, **{key: None if row[key] is None else row[key].isoformat()
                        for key in ('opened_at', 'live_at', 'closed_at')}} for row in rows]
    return {'items': items, 'total': total, 'limit': limit, 'offset': offset}


def prune(settings):
    """Remove the records of legs that ended more than `RETENTION_DAYS` ago."""
    with Connection(settings) as db:
        db.execute('DELETE FROM node_link_legs WHERE closed_at < clock_timestamp() - ? * interval \'1 day\'',
                   (RETENTION_DAYS,))
