"""The card device end of a Python node (NL-30, NL-34 to NL-37).

A bank slot registered with this node's Remote SIM listener can serve a route whose owner
end runs on another node, such as a site agent next to the GoIP (placement (c) of NL-31).
The owner end opens a card leg with `OPEN`; this node checks the grant under the
authority's published keys, attaches the leg to the free bank slot of the descriptor's
`sim_wire_id`, and then carries the slot's frames:

- `FRAME` and `CONTROL` from the owner reach the bank readdressed to its wire id, and the
  bank's acknowledged prefix goes back as `DELIVERED` (NL-21).
- A bank keepalive is answered here and forwarded (NL-34); a startup ATR stays here (NL-35).
- The reader hints of a plain `tcp` bank stream follow the frames that cross the leg (NL-36).
- The leg closes with `card_lost` when the slot disconnects or expires, with `normal` when a
  new registration replaces it, and a `card_lost` from the owner closes the slot (NL-37).
- A leg's grant is checked again every second; an expired grant lets the open exchange
  finish, then ends the leg (NL-22, NL-28).
- Each leg has a record from its `OPEN` to its end, with whether a card exchange was open
  when it ended (`node_legs`, NL-39).

The same rules run in the site agent (`agent/src/relay.rs`). `NodeRoutes` gives a node every
role: the transit forwarding of `TransitRoutes`, the card legs of its bank slots, and the
legs it opens for its lines as owner end (`node_owner`).
"""

import asyncio
from dataclasses import dataclass, field
import time

from goipcore import node_grant, sim_transport as wire
from goipcore.node_link import (CloseReason, DeliveryTracker, DeliveryMode, ErrorCode, NodeLinkError, RouteTable,
                                Type, read_open)

from . import card_diagnostics
from .native_sim_relay import BANK_RESPONSE_SILENCE_SECONDS
from .node_legs import LegRecords
from .node_link_session import delivery_mode
from .node_owner import PROBE_SECONDS, OwnerEnd
from .node_transit import TransitRoutes, log


# How long an exchange that an expired grant let start may still run (NL-22).
GRANT_DRAIN_SECONDS = BANK_RESPONSE_SILENCE_SECONDS
# `DELIVERED` reports, as often as the site agent sends them.
REPORT_INTERVAL_SECONDS = 0.05
GRANT_CHECK_SECONDS = 1.0
EXCHANGE_PHASES = frozenset({'pps', 'read', 'response', 'write_header', 'write_data'})


@dataclass(frozen=True)
class NodeOptions:
    """The Node Link node of a Remote SIM listener. `authority` is `(host, port)`; `timers`
    are the channel settings of `node_link_channel.Settings`."""

    node: object
    epoch: int
    address: object
    authority: tuple
    listen: int = 7400
    interval: float = 30.0
    wireguard_peers: str | None = None
    timers: dict = field(default_factory=dict)


def get_response_block(command):
    """The size of the bank's reply to a Long Command GET RESPONSE."""
    return (command[4] or 256) + 3


@dataclass
class Hints:
    """The owner's exchange state, kept from the card frames that cross the leg (NL-36)."""

    ghsfvt_long: bool = False
    require_bank_atr: bool = False
    reset_sent: bool = False
    bank_data: bool = False
    pending_get_response: bytes | None = None
    trace: card_diagnostics.Trace = field(default_factory=card_diagnostics.Trace, repr=False)
    # A frame from the owner reached the bank, and no card frame answered it yet.
    awaiting: bool = False
    # The last status was 61xx or 9Fxx: its GET RESPONSE belongs to the same exchange.
    more_data: bool = False

    def delivered(self, frame):
        """A frame from the owner reached the bank."""
        if frame.command in (0, 50):
            self.awaiting, self.more_data = True, False
        if frame.command == 50:
            self.reset_sent = True
            self.bank_data = False
            self.pending_get_response = None
            self.trace.reset()
        elif frame.command == 0 and frame.payload != self.pending_get_response:
            # A repeated GET RESPONSE leaves the exchange where it was.
            self.trace.command(frame.payload)
            self.pending_get_response = None
            if self.trace.phase == 'read' and frame.payload[:4] == b'\xa0\xc0\x00\x00':
                self.pending_get_response = frame.payload
        self.trace.items.clear()

    def forwarded(self, frame):
        """A card frame from the bank goes to the owner."""
        if frame.command != 0:
            return
        self.awaiting = False
        if not self.reset_sent:
            return
        if not self.bank_data:
            if self.require_bank_atr and card_diagnostics.valid_atr(frame.payload) is None:
                return
            self.require_bank_atr = False
            self.bank_data = True
            self.trace.atr(frame.payload, decode_t0=self.ghsfvt_long)
        else:
            status = self.trace.response(frame.payload) == 'status'
            self.more_data = status and len(frame.payload) >= 2 and frame.payload[-2] in (0x61, 0x9F)
            if self.trace.phase != 'read':
                self.pending_get_response = None
        self.trace.items.clear()

    def get_response_size(self):
        if self.ghsfvt_long and self.pending_get_response is not None:
            return get_response_block(self.pending_get_response)
        return None

    def in_exchange(self):
        """A reset awaits its ATR, or a command its procedure bytes, data, status or GET RESPONSE."""
        return self.awaiting or self.more_data or self.trace.phase in EXCHANGE_PHASES

    def starts_exchange(self, frame):
        """Would this frame from the owner start a new card exchange?"""
        return frame.command == 50 or (frame.command == 0 and not self.in_exchange())


@dataclass
class CardLeg:
    endpoint: object
    session: object
    peer: object
    gateway_wire: int
    descriptor: object
    # The grant in force: the OPEN's, or the last valid renewal.
    grant: bytes
    profile: tuple
    hints: Hints
    tracker: DeliveryTracker = field(default_factory=DeliveryTracker)
    # The grant expired during an exchange: the leg ends when it does, or at this time.
    draining: float | None = None

    @property
    def generation(self):
        return self.endpoint.generation


class CardLegs:
    """The card legs of this node's bank slots.

    `relay` is the listener's `NativeRelay`; `submit(node, envelope)` hands an envelope to
    the channel of `node`; `verify(route_id, generation, descriptor, grant)` returns the
    checked `node_grant.Grant` or raises `node_grant.GrantError`; `records` keeps the legs'
    records (`node_legs.LegRecords`).
    """

    def __init__(self, node, epoch, relay, *, submit, verify, clock=time.monotonic, records=None):
        self.node = node
        self.records = records if records is not None else LegRecords(None, epoch)
        self.table = RouteTable(epoch)
        self.relay = relay
        self.submit = submit
        self.verify = verify
        self.clock = clock
        self.legs = {}
        self.by_connection = {}

    def leg_of(self, session):
        route_id = self.by_connection.get(session.connection_id)
        leg = self.legs.get(route_id)
        return leg if leg is not None and leg.session is session else None

    def free(self, session):
        return (session is not None and not session.writer.is_closing()
                and session.connection_id not in self.relay.routes and session.connection_id not in self.by_connection)

    def refuse(self, peer, envelope, code):
        reply = self.table.refusal(envelope, code)
        if reply is not None:
            self.submit(peer, reply)

    def profile(self, route_id, generation, descriptor, grant):
        """The grant's profile, or why it does not attach a card leg here."""
        if descriptor.sim_node != self.node:
            return None, 'not_sim_node'
        try:
            checked = self.verify(route_id, generation, descriptor, grant)
        except node_grant.GrantError as error:
            return None, error.reason
        return (checked.ghsfvt_long, checked.require_bank_atr), None

    def open(self, peer, envelope):
        """An `OPEN` for this node as card device end."""
        try:
            descriptor, grant = read_open(envelope)
        except NodeLinkError:
            return self.refuse(peer, envelope, ErrorCode.MALFORMED)
        route_id, generation = envelope.route_id, envelope.generation

        def refused(reason):
            log('leg_refused', route=route_id, generation=generation, gateway=descriptor.gateway_node,
                bank_wire=descriptor.sim_wire_id, reason=reason)
            self.refuse(peer, envelope, ErrorCode.GRANT_INVALID)

        # Directly from the gateway node, or one hop away from the transit node the grant names.
        path = (descriptor.gateway_node, 0) if descriptor.transit_node is None else (descriptor.transit_node, 1)
        if (peer, envelope.hops) != path:
            return refused('path')
        profile, reason = self.profile(route_id, generation, descriptor, grant)
        if profile is None:
            return refused(reason)
        bank = self.relay.sessions.get((wire.BANK, descriptor.sim_wire_id))
        if not self.free(bank):
            return self.refuse(peer, envelope, ErrorCode.UNKNOWN_ROUTE)
        try:
            endpoint, envelopes = self.table.accept(envelope, delivery_mode(bank))
        except NodeLinkError as error:
            return self.refuse(peer, envelope, error.code)
        # A leg of an earlier generation of the route gives way to this one.
        self.forget(route_id, 'remote', 'superseded')
        for reply in envelopes:
            self.submit(peer, reply)
        ghsfvt_long, require_bank_atr = profile
        self.legs[route_id] = CardLeg(endpoint, bank, peer, descriptor.gateway_wire_id, descriptor, bytes(grant),
                                      profile, Hints(ghsfvt_long=ghsfvt_long, require_bank_atr=require_bank_atr))
        self.by_connection[bank.connection_id] = route_id
        delivery = endpoint.delivery.name.lower()
        self.records.opened('card', route_id, generation, descriptor, peer, device_id=bank.device_id,
                            endpoint=bank.ordinal, delivery=delivery)
        self.records.live('card', route_id, generation, delivery)
        log('leg_opened', route=route_id, generation=generation, connection=bank.connection_id)
        self.relay.note_event(bank, peername(bank), None, None, 'card_leg_opened')

    def receive(self, peer, envelope):
        """An envelope of a card leg of this node."""
        route_id = envelope.route_id
        leg = self.legs[route_id]
        outcome = leg.endpoint.receive(envelope)
        if outcome.reply is not None:
            self.submit(leg.peer, outcome.reply)
        if outcome.action in ('deliver', 'control'):
            if (leg.draining is not None and outcome.action == 'deliver'
                    and leg.hints.starts_exchange(outcome.frame)):
                # The grant expired: no new card exchange starts on the leg (NL-22).
                return self.end(route_id, CloseReason.GRANT_EXPIRED)
            if not self.deliver(leg, outcome):
                self.close_end(leg, CloseReason.CARD_LOST)
                self.forget(route_id, 'local', CloseReason.CARD_LOST)
                return
            self.report_leg(leg)
        elif outcome.action == 'grant':
            self.renewed(leg, envelope, outcome.value)
        elif outcome.action == 'close':
            # A close with a reply is this end's answer to a broken rule of the other end.
            self.forget(route_id, 'remote' if outcome.reply is None else 'local', outcome.reason)
            if outcome.reason is CloseReason.CARD_LOST:
                # The owner gave up on the bank slot's exchange: the slot closes too (NL-37).
                leg.session.disconnect_reason = 'card_leg_aborted'
                leg.session.writer.transport.abort()

    def deliver(self, leg, outcome):
        session = leg.session
        if outcome.action == 'deliver':
            raw = outcome.frame.relay(session.wire_id)
        else:
            raw = wire.ControlFrame(session.wire_id, outcome.frame.command, outcome.frame.aux).encode()
        if not session.send(raw):
            return False
        leg.tracker.delivered(len(raw), session.bytes_written)
        if outcome.action == 'deliver':
            leg.hints.delivered(outcome.frame)
            if outcome.frame.command == 50:
                # A later card frame of this slot is no startup ATR, on any leg (NL-35).
                session.bank_reset_dispatched = True
        return True

    def renewed(self, leg, envelope, grant):
        """A `GRANT` of the leg: a valid renewal replaces the grant in force (NL-22, NL-28)."""
        if leg.draining is not None:
            return
        route_id = leg.endpoint.route_id
        check = self.check(leg, grant)
        if check == 'valid':
            leg.grant = bytes(grant)
            log('grant_renewed', route=route_id, generation=leg.generation)
            return
        code = ErrorCode.GRANT_EXPIRED if check == 'expired' else ErrorCode.GRANT_INVALID
        leg.endpoint.closed = code
        self.refuse(leg.peer, envelope, code)
        self.forget(route_id, 'local', code)
        log('leg_ended', route=route_id, generation=leg.generation,
            reason='grant_expired' if check == 'expired' else 'grant_invalid')

    def check(self, leg, grant):
        """`valid`, `expired`, `revoked` or `invalid`, as the site agent decides (NL-18)."""
        endpoint = leg.endpoint
        profile, reason = self.profile(endpoint.route_id, endpoint.generation, leg.descriptor, grant)
        if profile is not None:
            return 'valid' if profile == leg.profile else 'invalid'
        return {'expired': 'expired', 'unknown_key': 'revoked'}.get(reason, 'invalid')

    def check_grants(self):
        """Check every leg's grant again: a revoked one ends the leg, an expired one drains it."""
        now = self.clock()
        for route_id, leg in list(self.legs.items()):
            check = self.check(leg, leg.grant)
            if check == 'valid' and leg.draining is None:
                continue
            if check in ('revoked', 'invalid'):
                self.end(route_id, CloseReason.GRANT_REVOKED)
                continue
            # Expired; a grant that seems valid again does not undo the draining (NL-28).
            started = leg.draining is None
            if started:
                leg.draining = now + GRANT_DRAIN_SECONDS
            if not leg.hints.in_exchange() or now >= leg.draining:
                self.end(route_id, CloseReason.GRANT_EXPIRED)
            elif started:
                log('leg_draining', route=route_id, generation=leg.generation)

    def end(self, route_id, reason):
        """Close the leg for its grant and let the bank slot go free; an open exchange has an
        unknown outcome and is not replayed."""
        leg = self.legs.get(route_id)
        if leg is None:
            return
        self.close_end(leg, reason)
        self.forget(route_id, 'local', reason)
        log('leg_ended', route=route_id, generation=leg.generation,
            reason='grant_expired' if reason == CloseReason.GRANT_EXPIRED else 'grant_revoked')

    def close_end(self, leg, reason):
        """Close this node's end of the leg and tell the owner end."""
        if leg.endpoint.closed is None:
            self.submit(leg.peer, leg.endpoint.close(reason))

    def forget(self, route_id, by, reason):
        """The leg ended: `by` and `reason` go to its record."""
        leg = self.legs.pop(route_id, None)
        if leg is None:
            return
        self.records.closed('card', route_id, leg.generation, by, reason, exchange_open=leg.hints.in_exchange())
        self.table.routes.pop(route_id, None)
        if self.by_connection.get(leg.session.connection_id) == route_id:
            del self.by_connection[leg.session.connection_id]

    def report_leg(self, leg):
        endpoint = leg.endpoint
        if endpoint.delivery != DeliveryMode.REPORTED or not endpoint.live:
            return
        offset = leg.tracker.advance(leg.session.tcp_acknowledged)
        if offset is not None:
            self.submit(leg.peer, endpoint.delivered(offset))

    def report(self):
        """`DELIVERED` for every leg whose bank acknowledged more (NL-21)."""
        for leg in list(self.legs.values()):
            self.report_leg(leg)

    def channel_lost(self, peer):
        """The channel to the owner end is gone: its legs end here, and the slots stay."""
        for route_id in [route_id for route_id, leg in self.legs.items() if leg.peer == peer]:
            self.forget(route_id, 'channel', 'channel_lost')

    # The relay's side: the bank slot behind a leg.

    def from_bank(self, session, frame):
        """A frame of a bank slot behind a leg, other than a keepalive or a startup ATR, which
        the relay keeps on this node (NL-35)."""
        leg = self.leg_of(session)
        leg.hints.forwarded(frame)
        finished = leg.draining is not None and not leg.hints.in_exchange()
        self.forward(leg, frame)
        if finished and leg.endpoint.route_id in self.legs:
            # The exchange that the expired grant let finish has ended (NL-22).
            self.end(leg.endpoint.route_id, CloseReason.GRANT_EXPIRED)

    def keepalive(self, session, frame):
        """A keepalive that the relay answered: the owner sees the bank alive (NL-34). True when
        the slot is behind a leg."""
        leg = self.leg_of(session)
        if leg is None:
            return False
        self.forward(leg, frame)
        return True

    def forward(self, leg, frame):
        route_id = leg.endpoint.route_id
        try:
            envelopes = leg.endpoint.send(frame.relay(leg.gateway_wire))
        except NodeLinkError:
            envelopes = None
        if envelopes is None or not all(self.submit(leg.peer, envelope) for envelope in envelopes):
            self.close_end(leg, CloseReason.CARD_LOST)
            self.forget(route_id, 'local', CloseReason.CARD_LOST)

    def slot_closed(self, session, *, lost):
        """The bank slot disconnected or expired (`lost`), or a new registration replaced it."""
        leg = self.leg_of(session)
        if leg is None:
            return
        reason = CloseReason.CARD_LOST if lost else CloseReason.NORMAL
        self.close_end(leg, reason)
        self.forget(leg.endpoint.route_id, 'local', reason)

    def expiring(self, session):
        """The slot is about to expire: report what the bank acknowledged, so that the owner
        end records it with the leg's close (NL-37)."""
        leg = self.leg_of(session)
        if leg is not None:
            self.report_leg(leg)


def peername(session):
    peer = session.writer.get_extra_info('peername')
    return peer[:2] if peer else None


class NodeRoutes(TransitRoutes):
    """A node with a Remote SIM listener: transit forwarding, the card legs of its bank slots
    and the legs of its lines, on one set of channels."""

    def __init__(self, node, epoch, relay, *, clock=time.time):
        super().__init__(node, epoch, clock=clock)
        # Written to the listener's database (NL-39).
        self.records = LegRecords(relay.settings, epoch, connect=relay.connect)
        self.legs = CardLegs(self.table.node, epoch, relay, submit=self.submit, verify=self.verify,
                             records=self.records)
        relay.legs = self.legs
        self.owner = OwnerEnd(self.table.node, epoch, relay, self, wall=clock, records=self.records)

    def submit(self, peer, envelope):
        return self.service.submit(peer, envelope)

    def connected(self, peer):
        return self.service.connected(peer)

    def rtt(self, peer):
        return self.service.rtt(peer)

    def buffered(self, peer):
        return self.service.buffered(peer)

    def peername(self, peer):
        return self.service.peername(peer)

    def follow_bindings(self, bindings):
        self.owner.follow_bindings(bindings)

    def verify(self, route_id, generation, descriptor, grant):
        if self.keys is None:
            raise node_grant.GrantError('no_authority')
        return node_grant.verify(grant, descriptor, route_id=route_id, generation=generation, keys=self.keys,
                                 receiver=self.table.node, now=int(self.clock()))

    def receive(self, peer, envelope):
        if envelope.type == Type.OPEN:
            # An OPEN that has not crossed a transit node yet, of a route through one, is for the
            # transit node; any other is for the card device end.
            try:
                descriptor, _ = read_open(envelope)
            except NodeLinkError:
                descriptor = None
            if descriptor is not None and descriptor.transit_node is not None and envelope.hops == 0:
                return super().receive(peer, envelope)
            return self.legs.open(peer, envelope)
        if envelope.route_id in self.table.entries:
            return super().receive(peer, envelope)
        if envelope.route_id in self.legs.legs:
            return self.legs.receive(peer, envelope)
        if envelope.route_id in self.owner.owned:
            return self.owner.receive(peer, envelope)
        if envelope.route_id:
            reply = self.legs.table.dispatch(envelope).reply
            if reply is not None:
                self.submit(peer, reply)

    def channel_lost(self, peer):
        super().channel_lost(peer)
        self.legs.channel_lost(peer)
        self.owner.channel_lost(peer)

    async def finish(self):
        """After the node's channels closed at a stop: the routes of the owner's legs close,
        then the leg records' last report (NL-40)."""
        await self.owner.settle()
        await self.records.finish()

    async def maintain(self, stop):
        """`DELIVERED` reports, grant checks, route `PING`s, the owner end's `OPEN`s and the
        leg records until `stop` is set."""
        opener = asyncio.create_task(self.owner.run(stop))
        # The leg records go to the authority through the node's client (NL-40).
        self.records.client = getattr(self, 'client', None)
        records = asyncio.create_task(self.records.run(stop))
        checked = probed = 0.0
        try:
            while not stop.is_set():
                self.legs.report()
                now = time.monotonic()
                if now - checked >= GRANT_CHECK_SECONDS:
                    checked = now
                    self.legs.check_grants()
                if now - probed >= PROBE_SECONDS:
                    probed = now
                    self.owner.probe()
                try:
                    async with asyncio.timeout(REPORT_INTERVAL_SECONDS):
                        await stop.wait()
                except TimeoutError:
                    pass
        finally:
            await opener
            await records

