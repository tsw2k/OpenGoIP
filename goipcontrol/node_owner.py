"""The owner end of a Python node (NL-21 to NL-23, NL-30, NL-34 to NL-37).

A GoIP line registered with this node's Remote SIM listener can use a bank slot at another
node: a SIM site agent, or another Python node (placement (a) of NL-31 with a remote bank).
The authority lists the node's bindings as gateway node. For each, when the line is
registered and free and a channel to a next hop is up, the node asks the authority for the
next generation and its grant, and sends `OPEN` to the SIM node, or to the transit node that
the grant names. When `OPEN_ACK` comes, the leg joins the relay as the bank side of a route
(`node_link_session.RelayPeerSession`). The relay's physical route logic runs unchanged on
it, and the bank's frames arrive over the leg:

- The route stays authorized while the authority lists its binding (NL-27).
- The card device end answers the bank's keepalives and keeps startup ATRs; here a
  keepalive only shows the bank alive (NL-34, NL-35).
- The bank's TCP acknowledgement comes as `DELIVERED` (NL-21).
- A `CLOSE(normal)` from the card device end ends the route; any other close ends it as a
  lost bank slot, and the line hears so. A bank that stays silent past the relay's limit
  ends the leg with `CLOSE(card_lost)`, which closes the slot at the other end (NL-37).
- The grant is renewed once half of its life has passed, and sent as `GRANT` (NL-22).
- Each live leg sends a route `PING` every second. A path whose RTT and variation reach the
  binding's limit closes with `CLOSE(path_degraded)`, and the next `OPEN` waits (NL-23).
- A lost channel ends its legs as lost bank slots (NL-28).
- Each leg has a record from its `OPEN` to its end (`node_legs`, NL-39), and the relay's
  events of its peer session name the channel peer's tunnel address.

The same rules run in the site agent (`agent/src/local.rs` and `agent/src/relay.rs`).
"""

import asyncio
from collections import deque
from dataclasses import dataclass, field, replace
import logging
import time

from goipcore import sim_transport as wire
from goipcore.node_link import CloseReason, NodeLinkError, RouteTable, Type

from . import native_sim_relay as relay_module
from .node_legs import LegRecords
from .node_link_session import LinkWriter, RelayPeerSession
from .node_transit import AuthorityError, Refused, log


LOG = logging.getLogger(__name__)
OPEN_INTERVAL_SECONDS = 1.0
OPEN_BACKOFF_SECONDS = 60.0
AUTHORITY_RETRY_SECONDS = 5.0
# A leg whose OPEN got no answer in this time is given up, as the relay gives up a handshake.
OPEN_ANSWER_SECONDS = relay_module.ROUTE_HANDSHAKE_WAIT_SECONDS
ROUTE_PING_INTERVAL_SECONDS = 1.0
# A path slower than the owner's tightest repeat timer could not carry a normal response.
PATH_RTT_CEILING_SECONDS = relay_module.GET_RESPONSE_REPEAT_GAP_SECONDS
PATH_MIN_SAMPLES = 3
# One channel PING interval, so that the channel to the next hop has measured its RTT again.
PATH_HOLD_SECONDS = 10.0
# At a stop, how long the relay may take to close the routes of the legs that ended.
SETTLE_SECONDS = 5.0
PATH_OUTSTANDING_LIMIT = 16
PROBE_SECONDS = 0.25
# Bank reports after which the next card frame checks the route again, as the listener does.
BANK_REPORTS = (11, 93, 76, 77)
DELIVERY_NAMES = (('reset_tcp_acknowledged', 'bank_reset_tcp'), ('card_tcp_acknowledged', 'bank_card_tcp'),
                  ('card_repeat_tcp_acknowledged', 'bank_card_repeat_tcp'))


def path_limit(rtt_limit_ms):
    """The RTT limit of a binding in seconds: its own, at most the ceiling."""
    if rtt_limit_ms is None:
        return PATH_RTT_CEILING_SECONDS
    return min(rtt_limit_ms / 1000, PATH_RTT_CEILING_SECONDS)


def renewal_time(not_after, now):
    """When to renew a grant that ends at `not_after`: once half of what is left has passed."""
    return now + max(not_after - now, 0) // 2


def same_binding(first, second):
    """The transit node may change with each generation; nothing else of a binding may."""
    def fixed(binding):
        return replace(binding, descriptor=replace(binding.descriptor, transit_node=None))
    return fixed(first) == fixed(second)


def observations(session):
    """What the bank had acknowledged when its leg ended, as the relay records it locally."""
    names = []
    for attribute, name in DELIVERY_NAMES:
        value = getattr(session, attribute)
        if value is not None:
            names.append(f'{name}_{"acked" if value else "unacked"}')
    return names


class Path:
    """A leg's measured path on the relay's monotonic clock, smoothed as RFC 6298 smooths
    TCP's (NL-23)."""

    def __init__(self, limit):
        self.limit = limit
        # PINGs without a PONG: the sent time in nanoseconds, and whether it counted as lost.
        self.sent = deque()
        self.next_ping = 0.0
        self.srtt = self.rttvar = 0.0
        self.samples = self.lost = 0
        self.measured = False

    def sample(self, rtt):
        if self.samples == 0:
            self.srtt, self.rttvar = rtt, rtt / 2
        else:
            self.rttvar = 0.75 * self.rttvar + 0.25 * abs(self.srtt - rtt)
            self.srtt = 0.875 * self.srtt + 0.125 * rtt
        self.samples += 1

    def ping_sent(self, stamp):
        self.sent.append([stamp, False])
        if len(self.sent) > PATH_OUTSTANDING_LIMIT:
            self.sent.popleft()

    def answered(self, stamp, now):
        """A PONG echoed `stamp`: True when that gave a sample. Earlier PINGs still unanswered
        never will be on an ordered channel, and count as lost."""
        position = next((index for index, (sent, _) in enumerate(self.sent) if sent == stamp), None)
        if position is None:
            return False
        for _ in range(position):
            _, counted = self.sent.popleft()
            self.lost += not counted
        _, counted = self.sent.popleft()
        if counted:
            return False
        self.sample(max(now - stamp / 1e9, 0.0))
        return True

    def overdue(self, now):
        """PINGs unanswered for the limit count as lost, each as a sample of its age."""
        ages = []
        for item in self.sent:
            if not item[1] and now - item[0] / 1e9 >= self.limit:
                item[1] = True
                ages.append(now - item[0] / 1e9)
        self.lost += len(ages)
        for age in ages:
            self.sample(age)
        return bool(ages)

    def degraded(self):
        return self.samples >= PATH_MIN_SAMPLES and self.srtt + 4 * self.rttvar >= self.limit

    def estimate(self):
        return {'rtt_us': round(self.srtt * 1e6), 'rttvar_us': round(self.rttvar * 1e6), 'samples': self.samples,
                'lost': self.lost, 'limit_us': round(self.limit * 1e6)}


@dataclass
class Attempt:
    """How this node opens the legs of one binding."""
    binding: object
    pending: bool = False
    delay: float = OPEN_INTERVAL_SECONDS
    next: float = 0.0
    # The generation of the last OPEN, and when to renew its grant (Unix seconds).
    lease: tuple | None = None
    # Why the path admission refuses the next OPEN, as last logged.
    refused: str | None = None


class Channel:
    """The channel surface of `node_link_session.LinkWriter` for one peer node. `peername`
    is the peer's tunnel address and listen port, as the relay's events record them."""

    def __init__(self, links, peer):
        self.links = links
        self.peer = peer
        self.peername = links.peername(peer)

    @property
    def closing(self):
        return not self.links.connected(self.peer)

    def submit(self, envelope):
        return self.links.submit(self.peer, envelope)

    def buffered(self):
        return self.links.buffered(self.peer)


class LegWriter(LinkWriter):
    def close(self, reason=CloseReason.CARD_LOST):
        # A frame that could not cross leaves the bank's exchange with an unknown outcome.
        super().close(reason)


@dataclass
class OwnedLeg:
    binding: object
    endpoint: object
    peer: object
    line: object
    descriptor: object
    path: Path
    opened_at: float
    restart_after_peer: bool = False
    authorized: bool = True
    # Who ended the leg and why, as first known: (closed_by, reason) of its record.
    ended: tuple | None = None
    session: RelayPeerSession | None = None
    route: object = None
    queue: asyncio.Queue | None = field(default=None, repr=False)
    task: asyncio.Task | None = field(default=None, repr=False)

    @property
    def route_id(self):
        return self.endpoint.route_id

    @property
    def generation(self):
        return self.endpoint.generation


class OwnerEnd:
    """The legs this node opens for its lines.

    `relay` is the listener's `NativeRelay`. `links` hands envelopes to the channels:
    `submit(node, envelope)`, `connected(node)`, `rtt(node)` in seconds or None,
    `buffered(node)`, `peername(node)`, and `client`, the authority client, None until the
    node runs. `records` keeps the legs' records (`node_legs.LegRecords`).
    """

    def __init__(self, node, epoch, relay, links, *, wall=time.time, records=None):
        self.node = node
        self.epoch = epoch
        self.relay = relay
        self.links = links
        self.wall = wall
        self.records = records if records is not None else LegRecords(None, epoch)
        self.table = RouteTable(epoch)
        self.attempts = {}
        self.owned = {}
        # The legs' carrying tasks; a route's close record is written at the end of its task.
        self.carriers = set()
        # Routes whose path degraded, until their next OPEN may go.
        self.held = {}
        relay.owner = self

    @staticmethod
    def now():
        # The relay's clock, so that a route's timers and its leg's agree.
        return relay_module.monotonic()

    # The authority's bindings.

    def follow_bindings(self, bindings):
        """Take the authority's bindings of this node: add new ones, drop released ones. A
        live route of a released binding fails its next check and closes."""
        wanted = {binding.route_id: binding for binding in bindings}
        for route_id, attempt in list(self.attempts.items()):
            binding = wanted.get(route_id)
            if binding is None or not same_binding(binding, attempt.binding):
                del self.attempts[route_id]
                log('binding_released', binding=attempt.binding.name, route=route_id)
        for binding in bindings:
            if binding.route_id in self.attempts:
                continue
            if any(attempt.binding.name == binding.name for attempt in self.attempts.values()):
                log('binding_conflict', binding=binding.name, route=binding.route_id)
                continue
            log('binding_added', binding=binding.name, route=binding.route_id)
            self.attempts[binding.route_id] = Attempt(binding)

    def holds(self, line):
        """The line is the gateway line of a binding of this node, so no local route takes it."""
        return any(attempt.binding.descriptor.gateway_wire_id == line.wire_id for attempt in self.attempts.values())

    # Opening legs.

    def free(self, line):
        return (line is not None and not line.writer.is_closing()
                and self.relay.sessions.get((wire.MODULE, line.wire_id)) is line
                and line.connection_id not in self.relay.routes
                and not any(leg.line is line for leg in self.owned.values()))

    def live(self, route_id):
        leg = self.owned.get(route_id)
        return leg is not None and leg.endpoint.live

    def path_held(self, route_id, now):
        self.held = {route: until for route, until in self.held.items() if now < until}
        return route_id in self.held

    async def run(self, stop):
        """Look at every binding once a second until `stop` is set."""
        while not stop.is_set():
            try:
                await self.pass_bindings()
            except Exception:
                LOG.exception('Node Link owner pass failed')
            try:
                async with asyncio.timeout(OPEN_INTERVAL_SECONDS):
                    await stop.wait()
            except TimeoutError:
                pass

    async def pass_bindings(self):
        for route_id in list(self.attempts):
            attempt = self.attempts.get(route_id)
            if attempt is not None:
                await self.attempt(attempt)

    async def attempt(self, attempt):
        binding = attempt.binding
        route_id = binding.route_id
        # The nodes the leg's envelopes may go to: the transit candidates, or the SIM node.
        hops = binding.candidates or (binding.descriptor.sim_node,)
        reachable = [hop for hop in hops if self.links.connected(hop)]
        if not reachable:
            return
        if self.live(route_id):
            attempt.pending, attempt.delay = False, OPEN_INTERVAL_SECONDS
            await self.renew(attempt)
            return
        now = self.now()
        if attempt.pending:
            # The last OPEN did not bring the leg up: wait longer before the next one.
            attempt.pending = False
            attempt.delay = min(attempt.delay * 2, OPEN_BACKOFF_SECONDS)
            attempt.next = now + attempt.delay
        if now < attempt.next:
            return
        if not self.free(self.relay.sessions.get((wire.MODULE, binding.descriptor.gateway_wire_id))):
            return
        # Path admission (NL-23): not while the route's last path degraded recently, nor while
        # the channel to every reachable next hop alone is as slow as the binding's limit.
        limit = path_limit(binding.rtt_limit_ms)
        if self.path_held(route_id, now):
            refusal = 'degraded'
        elif all((rtt := self.links.rtt(hop)) is not None and rtt >= limit for hop in reachable):
            refusal = 'channel_rtt'
        else:
            refusal = None
        if refusal != attempt.refused:
            attempt.refused = refusal
            if refusal is None:
                log('route_admitted', binding=binding.name, route=route_id)
            else:
                log('route_refused', binding=binding.name, route=route_id, reason=refusal)
        if refusal is not None or self.links.client is None:
            return
        try:
            opened = await self.links.client.open(route_id, self.epoch)
        except AuthorityError as error:
            log('route_open_refused', binding=binding.name, route=route_id, error=error)
            attempt.pending = True
            return
        # The grant signs the transit node of this generation: a candidate, or none.
        if (opened.transit_node not in binding.candidates) if opened.transit_node is not None else bool(
                binding.candidates):
            log('route_open_refused', binding=binding.name, route=route_id, error='invalid reply: transit_node')
            attempt.pending = True
            return
        attempt.lease = (opened.generation, renewal_time(opened.not_after, int(self.wall())))
        attempt.pending = True
        if self.attempts.get(route_id) is not attempt:
            return
        transit = '-' if opened.transit_node is None else opened.transit_node
        if self.open(binding, opened):
            log('route_opened', binding=binding.name, route=route_id, generation=opened.generation, transit=transit)
        else:
            # The generation is used up although the OPEN found no channel or no free line.
            log('route_open_unsent', binding=binding.name, route=route_id, generation=opened.generation,
                transit=transit)

    def open(self, binding, opened, *, restart_after_peer=False, authorized=True):
        """Send the OPEN of `opened`'s generation for the binding's line; False when the line is
        not free or the OPEN found no channel."""
        line = self.relay.sessions.get((wire.MODULE, binding.descriptor.gateway_wire_id))
        if not self.free(line):
            return False
        descriptor = replace(binding.descriptor, transit_node=opened.transit_node)
        # Through the transit node when the grant names one (NL-10).
        peer = descriptor.transit_node or descriptor.sim_node
        try:
            endpoint, envelopes = self.table.open(binding.route_id, opened.generation, descriptor, opened.grant)
        except NodeLinkError:
            return False
        leg = OwnedLeg(binding, endpoint, peer, line, descriptor, Path(path_limit(binding.rtt_limit_ms)), self.now(),
                       restart_after_peer, authorized)
        # Known before the OPEN goes, so that an answer finds it however soon it comes.
        self.owned[binding.route_id] = leg
        self.records.opened('owner', binding.route_id, opened.generation, descriptor, peer, binding=binding.name,
                            device_id=line.device_id, endpoint=line.ordinal)
        if not all(self.links.submit(peer, envelope) for envelope in envelopes):
            self.ending(leg, 'local', 'unsent')
            self.drop(leg)
            return False
        return True

    async def renew(self, attempt):
        """Renew the grant of the binding's live leg when it is due and send it as `GRANT`. A
        refusal stops the renewals of that generation: the card device end then lets the
        grant expire and closes the leg (NL-22)."""
        if attempt.lease is None or self.links.client is None:
            return
        route_id = attempt.binding.route_id
        generation, renew_at = attempt.lease
        now = int(self.wall())
        if now < renew_at:
            return
        try:
            renewed = await self.links.client.renew(route_id, generation, self.epoch)
        except AuthorityError as error:
            refused = isinstance(error, Refused) and error.status in (403, 404, 409)
            attempt.lease = (generation, 2 ** 63 if refused else now + AUTHORITY_RETRY_SECONDS)
            log('grant_renewal_refused' if refused else 'grant_renewal_failed', route=route_id,
                generation=generation, error=error)
            return
        attempt.lease = (generation, renewal_time(renewed.not_after, now))
        leg = self.owned.get(route_id)
        if leg is not None and leg.endpoint.live and leg.generation == generation:
            if self.links.submit(leg.peer, leg.endpoint.renew(renewed.grant)):
                log('grant_renewal', route=route_id, generation=generation, not_after=renewed.not_after)

    # The leg's envelopes.

    def receive(self, peer, envelope):
        """An envelope of a leg this node owns."""
        leg = self.owned.get(envelope.route_id)
        if leg is None or peer != leg.peer:
            return
        if envelope.type == Type.OPEN_ACK:
            try:
                leg.endpoint.opened(envelope)
            except NodeLinkError:
                self.ending(leg, 'local', 'open_ack_invalid')
                self.close_end(leg, CloseReason.NORMAL)
                self.drop(leg)
                return
            self.attach(leg)
            return
        outcome = leg.endpoint.receive(envelope)
        if outcome.reply is not None:
            self.links.submit(leg.peer, outcome.reply)
        if outcome.action == 'deliver' and leg.route is not None:
            if outcome.frame.command in BANK_REPORTS:
                leg.route.authorized_until = -self.now()
            leg.queue.put_nowait(('frame', outcome.frame))
        elif outcome.action == 'rtt':
            now = self.now()
            if leg.route is not None and leg.path.answered(outcome.value, now):
                self.assess(leg, 'rtt', now)
        elif outcome.action == 'close':
            # A close with a reply is this end's answer to a broken rule of the other end.
            self.ending(leg, 'remote' if outcome.reply is None else 'local', outcome.reason)
            if leg.route is None:
                # The card device end refused the leg before it carried anything.
                self.drop(leg)
            else:
                self.end_owned(leg, outcome.reason is not CloseReason.NORMAL)

    def attach(self, leg):
        """`OPEN_ACK`: the leg becomes the bank side of the line's route."""
        line = leg.line
        if not (line is not None and not line.writer.is_closing()
                and self.relay.sessions.get((wire.MODULE, line.wire_id)) is line
                and line.connection_id not in self.relay.routes):
            self.ending(leg, 'local', 'line_left')
            self.close_end(leg, CloseReason.NORMAL)
            self.drop(leg)
            return
        channel = Channel(self.links, leg.peer)
        # The bank has no device on this node.
        session = RelayPeerSession.for_route(leg.endpoint, channel, leg.descriptor, device_id=None, ordinal=0)
        session.writer = LegWriter(channel, leg.endpoint)
        # The card device end reports startup ATRs itself (NL-35).
        session.bank_reset_dispatched = True
        binding = leg.binding
        now = self.now()
        route = relay_module.Route(
            binding.name, leg.generation, line, session, ghsfvt_long=binding.ghsfvt_long,
            require_bank_atr=binding.require_bank_atr, restart_after_peer=leg.restart_after_peer,
            authorized_until=now + relay_module.ROUTE_AUTHORIZATION_SECONDS if leg.authorized else 0, remote=leg)
        leg.session, leg.route = session, route
        self.relay.routes[line.connection_id] = self.relay.routes[session.connection_id] = route
        line.notify_unbound = False
        leg.queue = asyncio.Queue()
        leg.task = asyncio.get_running_loop().create_task(self.carry(leg))
        self.carriers.add(leg.task)
        leg.task.add_done_callback(self.carriers.discard)
        delivery = leg.endpoint.delivery.name.lower()
        self.records.live('owner', leg.route_id, leg.generation, delivery)
        log('leg_live', route=leg.route_id, generation=leg.generation, delivery=delivery)

    async def carry(self, leg):
        """Give the leg's frames to the relay in order, then its close."""
        while True:
            kind, value = await leg.queue.get()
            if kind == 'stop':
                return
            try:
                if kind == 'frame':
                    await self.relay.handle(leg.session, value, leg.session.writer.get_extra_info('peername'))
                    continue
                notify, observe = value
                if observe:
                    # The bank slot is gone; what it had acknowledged is still known here.
                    self.relay.observe_pending_delivery(leg.session)
                    if observed := observations(leg.session):
                        log('leg_closed', route=leg.route_id, generation=leg.generation, reason='-',
                            observed=','.join(observed))
                await self.relay.close_route(leg.session, notify_bank_loss=notify)
                return
            except Exception:
                LOG.exception('Node Link leg %s failed in the relay', leg.route_id)

    async def settle(self, limit=SETTLE_SECONDS):
        """At a stop, once the channels closed and their legs ended: wait, `limit` seconds at
        most, for the relay to close those legs' routes, which writes their close records."""
        if pending := [task for task in self.carriers if not task.done()]:
            _, pending = await asyncio.wait(pending, timeout=limit)
            if pending:
                log('legs_unsettled', count=len(pending), seconds=limit)

    def end_owned(self, leg, notify_bank_loss):
        """The leg ended at its other end, with its channel or for its path: the route ends, as
        on a bank loss unless the card device end closed it normally."""
        leg.queue.put_nowait(('close', (notify_bank_loss, notify_bank_loss)))

    def close_end(self, leg, reason):
        """Close this node's end of the leg and tell the other end."""
        if leg.endpoint.closed is None:
            self.links.submit(leg.peer, leg.endpoint.close(reason))

    @staticmethod
    def ending(leg, by, reason):
        """Note who ended the leg and why, unless that is already known."""
        if leg.ended is None:
            leg.ended = (by, reason)

    def record_end(self, leg, **fields):
        """The leg's close record: `drop` writes it for a leg that never joined a route,
        `route_closed` for the leg of a route, which the relay closes once."""
        by, reason = leg.ended or ('local', 'normal')
        path = leg.path.estimate() if leg.path.samples else None
        self.records.closed('owner', leg.route_id, leg.generation, by, reason, path=path, **fields)

    def drop(self, leg):
        if leg.route is None:
            # A leg that never joined a route ends here; a route's leg when the route's close
            # is recorded (`route_closed`).
            self.record_end(leg)
        if self.owned.get(leg.route_id) is leg:
            del self.owned[leg.route_id]
        if self.table.routes.get(leg.route_id) is leg.endpoint:
            del self.table.routes[leg.route_id]
        if leg.queue is not None and leg.task is not asyncio.current_task():
            leg.queue.put_nowait(('stop', None))

    def channel_lost(self, peer):
        """The channel to `peer` is gone, so every leg to it ends (NL-28). Nothing is replayed."""
        for leg in [leg for leg in self.owned.values() if leg.peer == peer]:
            accepted = leg.endpoint.peer_epoch is not None and leg.route is not None
            self.ending(leg, 'channel', 'channel_lost')
            if leg.endpoint.closed is None:
                # The CLOSE has no channel to travel on.
                leg.endpoint.close(CloseReason.CARD_LOST)
            if accepted:
                self.end_owned(leg, True)
            else:
                self.drop(leg)

    # Maintenance.

    def probe(self):
        """A route `PING` every second on each live leg, `PING`s unanswered for the limit counted
        as lost (NL-23), and `OPEN`s without an answer given up."""
        now = self.now()
        for leg in list(self.owned.values()):
            if leg.route is None:
                if leg.endpoint.peer_epoch is None and now - leg.opened_at >= OPEN_ANSWER_SECONDS:
                    log('leg_unanswered', route=leg.route_id, generation=leg.generation)
                    self.ending(leg, 'local', 'unanswered')
                    self.close_end(leg, CloseReason.NORMAL)
                    self.drop(leg)
                continue
            if not leg.endpoint.live:
                continue
            if leg.path.overdue(now) and self.assess(leg, 'unanswered', now):
                continue
            if now < leg.path.next_ping:
                continue
            leg.path.next_ping = now + ROUTE_PING_INTERVAL_SECONDS
            stamp = int(now * 1e9)
            if self.links.submit(leg.peer, leg.endpoint.ping(stamp)):
                leg.path.ping_sent(stamp)

    def assess(self, leg, cause, now):
        """After a new sample of the leg's path, record the first measurement, and close a
        degraded leg with `CLOSE(path_degraded)`. True when the leg ended."""
        path = leg.path
        if not path.measured and path.samples >= PATH_MIN_SAMPLES:
            path.measured = True
            log('path_measured', route=leg.route_id, generation=leg.generation, **path.estimate())
        if not path.degraded():
            return False
        log('path_degraded', route=leg.route_id, generation=leg.generation, cause=cause, **path.estimate())
        self.ending(leg, 'local', CloseReason.PATH_DEGRADED)
        self.close_end(leg, CloseReason.PATH_DEGRADED)
        self.held[leg.route_id] = now + PATH_HOLD_SECONDS
        self.end_owned(leg, True)
        return True

    # The relay's side.

    def check(self, route):
        """The route's authorization: its binding is still listed."""
        attempt = self.attempts.get(route.remote.route_id)
        return 'ready' if attempt is not None and attempt.binding is route.remote.binding else None

    def expire(self, route):
        """The bank behind the leg stayed silent past the relay's limit: the leg ends with
        `CLOSE(card_lost)`, which closes the slot at the card device end, and the route ends
        as on a bank loss. Unacknowledged data is not sent again (NL-37)."""
        leg, session = route.remote, route.bank
        self.relay.observe_pending_delivery(session)
        log('leg_closed', route=leg.route_id, generation=leg.generation, reason=session.response_timeout,
            observed=','.join(observations(session)))
        self.ending(leg, 'local', session.response_timeout)
        leg.queue.put_nowait(('close', (True, False)))
        self.close_end(leg, CloseReason.CARD_LOST)

    def route_closed(self, route, notify_bank_loss):
        """`close_db_route` of a route over a leg: there is no route row on this node; the
        leg's record ends, with what the bank had acknowledged and whether a card exchange
        was still open."""
        log('route_closed', binding=route.binding_id, route=route.remote.route_id, generation=route.generation,
            bank_lost=notify_bank_loss, idle=route.bank.idle_binding is not None)
        exchange_open = route.bank_reset_since is not None or route.bank_wait_since is not None
        self.record_end(route.remote, bank_lost=bool(notify_bank_loss), exchange_open=exchange_open,
                        observed=observations(route.bank))
        return notify_bank_loss

    def route_ended(self, route):
        """The relay closed the route: the leg ends normally unless it already ended."""
        leg = route.remote
        self.ending(leg, 'local', 'normal')
        self.close_end(leg, CloseReason.NORMAL)
        self.drop(leg)
