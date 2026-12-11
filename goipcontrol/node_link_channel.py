"""Node Link channels: plain TCP inside a WireGuard tunnel (NL-08, NL-12, NL-38).

The tunnel authenticates and encrypts each hop. WireGuard accepts a packet from a tunnel
address only from the peer whose key owns that address, so the service pins each peer's
node UUID to its tunnel address: an inbound channel from an address that no peer owns is
refused, and a `HELLO` that names another node than the one pinned to the channel's address
ends the channel without a reply. The service holds no key material and adds no second
encryption layer.

Reachability (NL-07, NL-08): a node with a listen port is `public` and accepts channels on
its tunnel address; every node dials the peers that have a listen port. When a second
channel to a peer comes up, both sides keep the channel dialled by the lower node UUID and
close the other with `CLOSE(duplicate_channel)`; of two channels dialled by the same node,
the newer one is kept. The closing side keeps reading the losing channel until the peer's
`CLOSE` or end of stream, at most `hello_timeout`, so envelopes the peer sent on it before it
learned of the winner are still delivered.

Each side sends `HELLO` at once and answers the peer's `HELLO` with `HELLO_ACK`, which
selects version 1 and echoes the peer's nonce. A channel is up when both have arrived;
before that, any other envelope is a protocol violation. A malformed envelope or an
unsupported version range is answered with a channel-scoped `ERROR`, and the channel
closes. A channel-scoped `CLOSE` or `ERROR` from the peer closes the channel without a
reply. Channel-scoped `PING` is answered with `PONG`; an up channel sends `PING` every
`ping_interval`, which also keeps a NAT mapping alive, and closes after `silence_limit`
without a byte from the peer. Route envelopes go to `routes.receive(peer, envelope)`; when
the channel that carried a peer's route envelopes closes, `routes.channel_lost(peer)` runs
before any envelope of a new channel to that peer is taken.

This is the Python implementation of the rules that `agent/src/channel.rs` implements for
the site agent, on one asyncio event loop.
"""

import asyncio
from collections import deque
from dataclasses import dataclass, field
from ipaddress import IPv4Address
import os
import time
from uuid import UUID

from goipcore import node_link
from goipcore.node_link import CloseReason, Envelope, EnvelopeReader, ErrorCode, NodeLinkError, Reachability, Type


PING_INTERVAL_SECONDS = 10.0
SILENCE_LIMIT_SECONDS = 30.0
HELLO_TIMEOUT_SECONDS = 10.0
REDIAL_SECONDS = 5.0
DIAL_TIMEOUT_SECONDS = 5.0
# Unsent bytes above which a channel refuses more envelopes.
BUFFER_LIMIT = 1 << 20
# Open channels per peer, in any state.
PEER_CHANNEL_LIMIT = 4
CLOSED_LOG = 64
READ_SIZE = 64 * 1024
# The highest RTT a channel report carries: a minute, in microseconds (NL-27).
REPORTED_RTT_MAX_US = 60_000_000


@dataclass(frozen=True)
class Peer:
    """A node that this node holds a channel with; `port` is set when it is `public`."""

    node: UUID
    address: IPv4Address
    port: int | None = None

    def __post_init__(self):
        if not isinstance(self.node, UUID):
            raise ValueError('A peer needs a node UUID')
        object.__setattr__(self, 'address', IPv4Address(self.address))
        if self.port is not None and (type(self.port) is not int or not 0 <= self.port <= 65535):
            raise ValueError('A peer port is a TCP port')


@dataclass
class Settings:
    node: UUID
    # This node's tunnel address: channels are dialled from it and accepted on it.
    address: IPv4Address
    # The listen port of a `public` node; None for a `nat` node.
    listen: int | None = None
    peers: list = field(default_factory=list)
    ping_interval: float = PING_INTERVAL_SECONDS
    silence_limit: float = SILENCE_LIMIT_SECONDS
    hello_timeout: float = HELLO_TIMEOUT_SECONDS
    redial: float = REDIAL_SECONDS

    def __post_init__(self):
        self.address = IPv4Address(self.address)

    @property
    def reachability(self):
        return Reachability.NAT if self.listen is None else Reachability.PUBLIC

    def validate(self):
        if not isinstance(self.node, UUID) or not self.node.int:
            raise ValueError('The node UUID is zero')
        if self.address.is_unspecified:
            raise ValueError('The node needs a tunnel address')
        if self.listen is not None and (type(self.listen) is not int or not 1 <= self.listen <= 65535):
            raise ValueError('The listen port is a TCP port from 1 to 65535')
        if not 0 < self.ping_interval < self.silence_limit:
            raise ValueError('The ping interval must be shorter than the silence limit')
        if not (self.hello_timeout > 0 and self.redial > 0):
            raise ValueError('The hello timeout and the redial pause must be positive')
        self.check_peers(self.peers)

    def check_peers(self, peers):
        """Every peer has its own node and its own tunnel address, other than this node's."""
        for index, peer in enumerate(peers):
            if not peer.node.int or peer.node == self.node:
                raise ValueError(f'peer {index} has no node UUID of its own')
            if peer.address.is_unspecified or peer.address == self.address:
                raise ValueError(f'peer {index} has no tunnel address of its own')
            if peer.port == 0:
                raise ValueError(f'peer {index} has listen port 0')
            if any(other.node == peer.node or other.address == peer.address for other in peers[:index]):
                raise ValueError(f'peer {index} repeats the node UUID or the address of another peer')


@dataclass
class PeerChanges:
    added: list = field(default_factory=list)
    # The peers that left the list, as they were.
    removed: list = field(default_factory=list)
    # The peers whose address or listen port changed, as they are now.
    changed: list = field(default_factory=list)


@dataclass(frozen=True)
class ChannelState:
    peer: UUID
    outbound: bool
    up: bool
    # The routes' envelopes to the peer go on this channel.
    active: bool
    # The last `PING` round trip, in seconds.
    rtt: float | None


@dataclass(frozen=True)
class Closed:
    peer: UUID
    outbound: bool
    reason: str
    # It carried the routes' envelopes, so the routes heard of the loss.
    lost: bool


class Channel:
    def __init__(self, ident, peer, outbound, reader, writer):
        self.id = ident
        self.peer = peer
        self.outbound = outbound
        self.reader = reader
        self.writer = writer
        self.up = None
        self.retiring = False
        self.rtt = None
        # The reason the service closed the channel with.
        self.ending = None

    def write(self, envelope):
        if not self.writer.is_closing():
            self.writer.write(envelope.encode())

    def buffered(self):
        return self.writer.transport.get_write_buffer_size()

    def abort(self):
        self.writer.transport.abort()


def duplicate_close():
    return Envelope(Type.CLOSE, payload=node_link.reason_payload(CloseReason.DUPLICATE_CHANNEL))


ERROR_NAMES = {ErrorCode.MALFORMED: 'malformed', ErrorCode.UNSUPPORTED_VERSION: 'unsupported_version'}


class Session:
    """One channel from connect to close; `run` returns why it ended."""

    def __init__(self, service, channel):
        self.service = service
        self.settings = service.settings
        self.channel = channel
        self.loop = asyncio.get_running_loop()
        now = self.loop.time()
        self.nonce = os.urandom(node_link.NONCE_BYTES)
        self.reader = EnvelopeReader()
        self.hello = False
        self.acked = False
        self.up = False
        self.started = now
        self.heard = now
        self.next_ping = now
        self.drain_until = None

    def send(self, envelope):
        self.channel.write(envelope)

    async def run(self):
        self.send(node_link.hello(self.settings.node, self.settings.reachability, self.nonce))
        while True:
            if self.up and self.drain_until is None and self.channel.retiring:
                self.drain_until = self.loop.time() + self.settings.hello_timeout
            if not self.up:
                deadline = self.started + self.settings.hello_timeout
            elif self.drain_until is not None:
                deadline = self.drain_until
            else:
                deadline = min(self.next_ping, self.heard + self.settings.silence_limit)
            try:
                async with asyncio.timeout_at(deadline):
                    data = await self.channel.reader.read(READ_SIZE)
            except TimeoutError:
                reason = self.timeout()
            except ConnectionResetError:
                return 'tcp_peer_reset'
            except OSError:
                return 'tcp_error'
            else:
                if not data:
                    return 'peer_closed'
                self.heard = self.loop.time()
                reason = self.receive(data)
            if reason is not None:
                return reason

    def receive(self, data):
        try:
            envelopes = self.reader.feed(data)
        except NodeLinkError as error:
            return self.fail(error.code)
        for envelope in envelopes:
            reason = self.handle(envelope)
            if reason is not None:
                return reason
        return None

    def timeout(self):
        now = self.loop.time()
        if not self.up:
            return 'hello_timeout'
        if self.drain_until is not None and now >= self.drain_until:
            return 'duplicate_channel'
        if now >= self.heard + self.settings.silence_limit:
            return 'silent'
        if now >= self.next_ping:
            self.send(Envelope(Type.PING, payload=node_link.TIMESTAMP.pack(time.monotonic_ns())))
            self.next_ping = now + self.settings.ping_interval
        return None

    def fail(self, code):
        """Answer a violation with a channel-scoped ERROR and close (NL-12, NL-26)."""
        self.send(Envelope(Type.ERROR, payload=node_link.reason_payload(code)))
        self.channel.writer.close()
        return ERROR_NAMES.get(code, 'channel_error')

    def handle(self, envelope):
        if not self.up:
            return self.handshake(envelope)
        kind = envelope.type
        if kind in (Type.HELLO, Type.HELLO_ACK):
            return self.fail(ErrorCode.MALFORMED)
        if kind in (Type.CLOSE, Type.ERROR) and not envelope.route_id:
            # CLOSE and ERROR never get a reply.
            code, _ = node_link.read_reason(envelope)
            if self.drain_until is not None or (kind == Type.CLOSE and code == CloseReason.DUPLICATE_CHANNEL):
                return 'duplicate_channel'
            return 'closed_by_peer' if kind == Type.CLOSE else 'error_from_peer'
        if kind == Type.PING and not envelope.route_id:
            self.send(Envelope(Type.PONG, payload=envelope.payload))
            return None
        if kind == Type.PONG and not envelope.route_id:
            sent, = node_link.TIMESTAMP.unpack(envelope.payload)
            self.channel.rtt = max(0, time.monotonic_ns() - sent) / 1e9
            return None
        self.service.routes.receive(self.channel.peer, envelope)
        return None

    def handshake(self, envelope):
        if envelope.type == Type.HELLO and not self.hello:
            try:
                node, _, (low, high), _, nonce = node_link.read_hello(envelope)
            except NodeLinkError as error:
                return self.fail(error.code)
            if node != self.channel.peer:
                # Not the node that owns this tunnel address: no reply.
                return 'unknown_node'
            if not low <= node_link.VERSION <= high:
                return self.fail(ErrorCode.UNSUPPORTED_VERSION)
            self.send(node_link.hello_ack(node_link.VERSION, nonce))
            self.hello = True
        elif envelope.type == Type.HELLO_ACK and not self.acked:
            try:
                _, _, nonce = node_link.read_hello_ack(envelope)
            except NodeLinkError as error:
                return self.fail(error.code)
            if nonce != self.nonce:
                return self.fail(ErrorCode.MALFORMED)
            self.acked = True
        else:
            return self.fail(ErrorCode.MALFORMED)
        if self.hello and self.acked:
            self.up = True
            self.next_ping = self.loop.time() + self.settings.ping_interval
            if not self.service.channel_up(self.channel):
                self.send(duplicate_close())
                self.drain_until = self.loop.time() + self.settings.hello_timeout
        return None


class Dialer:
    def __init__(self, peer):
        self.peer = peer
        self.stop = asyncio.Event()
        self.task = None


class ChannelService:
    """The channels of one node. `routes` takes the route envelopes (`receive(peer, envelope)`)
    and the loss of a peer's channel (`channel_lost(peer)`); `log(event, **fields)` hears
    `channel_up` and `channel_down`. The node epoch must be committed before `start` (NL-19)."""

    def __init__(self, settings, routes, *, log=None):
        settings.validate()
        self.settings = settings
        self.routes = routes
        self.log = log or (lambda event, **fields: None)
        self.peers = list(settings.peers)
        self.open = {}
        self.active = {}
        self.closed = deque(maxlen=CLOSED_LOG)
        self.next = 0
        self.ups = 0
        self.stopping = False
        self.server = None
        self.dialers = {}
        self.tasks = set()

    async def start(self):
        if self.settings.listen is not None:
            self.server = await asyncio.start_server(self.accepted, str(self.settings.address), self.settings.listen)
        for peer in self.peers:
            self.dial(peer)

    async def stop(self):
        """Close every channel and stop accepting and dialling."""
        self.stopping = True
        if self.server is not None:
            self.server.close()
        for dialer in self.dialers.values():
            dialer.stop.set()
        for channel in self.open.values():
            channel.ending = channel.ending or 'stopped'
            channel.abort()
        # Awaiting finished tasks does not yield to the loop, so wait only for unfinished ones.
        while pending := [task for task in self.tasks if not task.done()]:
            await asyncio.gather(*pending, return_exceptions=True)
        if self.server is not None:
            await self.server.wait_closed()

    def track(self, task):
        self.tasks.add(task)
        task.add_done_callback(self.tasks.discard)

    # The registry.

    def channels(self):
        """The open channels, oldest first."""
        return [ChannelState(channel.peer, channel.outbound, channel.up is not None,
                             self.active.get(channel.peer) == ident, channel.rtt)
                for ident, channel in sorted(self.open.items())]

    def connected(self, peer):
        return peer in self.active

    def rtt(self, peer):
        ident = self.active.get(peer)
        return None if ident is None else self.open[ident].rtt

    def buffered(self, peer):
        """Bytes queued on the peer's kept channel and not yet written."""
        ident = self.active.get(peer)
        return 0 if ident is None else self.open[ident].buffered()

    def peername(self, peer):
        """The peer's tunnel address and listen port (0 without one), as relay events record
        a channel peer; the unspecified address for a node that is no peer."""
        found = next((item for item in self.peers if item.node == peer), None)
        if found is None:
            return ('0.0.0.0', 0)
        return (str(found.address), found.port or 0)

    def channel_report(self):
        """The last `PING` round trip of each active channel, in microseconds (NL-27)."""
        return [(state.peer, min(round(state.rtt * 1e6), REPORTED_RTT_MAX_US))
                for state in self.channels() if state.active and state.rtt is not None]

    def has_channel(self, peer):
        return any(channel.peer == peer for channel in self.open.values())

    def attach(self, peer, outbound, reader, writer):
        count = sum(channel.peer == peer for channel in self.open.values())
        if self.stopping or count >= PEER_CHANNEL_LIMIT:
            return None
        self.next += 1
        channel = Channel(self.next, peer, outbound, reader, writer)
        self.open[channel.id] = channel
        return channel

    def dialler(self, channel):
        return self.settings.node if channel.outbound else channel.peer

    def keeps(self, new, old):
        """Of two up channels to one peer, the one to keep (NL-08)."""
        new_dialler, old_dialler = self.dialler(new), self.dialler(old)
        return new_dialler == old_dialler or new_dialler < old_dialler

    def channel_up(self, channel):
        """The channel finished its handshake; False when an older channel to the peer wins."""
        self.ups += 1
        channel.up = self.ups
        ident = self.active.get(channel.peer)
        old = None if ident is None else self.open[ident]
        if old is not None and not self.keeps(channel, old):
            channel.retiring = True
            return False
        self.active[channel.peer] = channel.id
        if old is None:
            self.log('channel_up', peer=channel.peer)
        elif not old.retiring:
            old.retiring = True
            old.write(duplicate_close())
        return True

    def detach(self, channel, reason):
        """Forget the channel; True when it carried the routes' envelopes to its peer."""
        if self.open.pop(channel.id, None) is None:
            return False
        channel.writer.close()
        # A peer that reads nothing more cannot hold the socket open.
        asyncio.get_running_loop().call_later(self.settings.hello_timeout, channel.abort)
        reason = channel.ending or reason
        lost = self.active.get(channel.peer) == channel.id
        if lost:
            del self.active[channel.peer]
            self.log('channel_down', peer=channel.peer, reason=reason)
        self.closed.append(Closed(channel.peer, channel.outbound, reason, lost))
        return lost

    def close_peer(self, peer, reason):
        for channel in self.open.values():
            if channel.peer == peer:
                channel.ending = channel.ending or reason
                channel.abort()

    def submit(self, peer, envelope):
        """Queue an envelope on the peer's kept channel; False without one, or when the
        channel holds more than `BUFFER_LIMIT` unsent bytes."""
        ident = self.active.get(peer)
        if ident is None:
            return False
        channel = self.open[ident]
        if channel.writer.is_closing() or channel.buffered() > BUFFER_LIMIT:
            return False
        channel.write(envelope)
        return True

    async def run(self, channel):
        reason = 'stopped'
        try:
            reason = await Session(self, channel).run()
        finally:
            # The routes hear of the loss before any envelope of a new channel is taken.
            if self.detach(channel, reason):
                self.routes.channel_lost(channel.peer)

    # Accepting and dialling.

    async def accepted(self, reader, writer):
        self.track(asyncio.current_task())
        source = writer.get_extra_info('peername')
        address = None if source is None else IPv4Address(source[0])
        peer = next((peer for peer in self.peers if peer.address == address), None)
        channel = None if peer is None else self.attach(peer.node, False, reader, writer)
        if channel is None:
            writer.transport.abort()
            return
        await self.run(channel)

    def dial(self, peer):
        if peer.port is None:
            return
        dialer = Dialer(peer)
        dialer.task = asyncio.get_running_loop().create_task(self.dialling(dialer))
        self.track(dialer.task)
        self.dialers[peer.node] = dialer

    async def connect(self, peer, stop=None):
        """Dial `peer` once from this node's tunnel address and run the channel to its end;
        False when no channel came about."""
        try:
            async with asyncio.timeout(DIAL_TIMEOUT_SECONDS):
                reader, writer = await asyncio.open_connection(
                    str(peer.address), peer.port, local_addr=(str(self.settings.address), 0))
        except (OSError, TimeoutError):
            return False
        channel = self.attach(peer.node, True, reader, writer)
        if channel is None:
            writer.transport.abort()
            return False
        if stop is not None and stop.is_set():
            # The peer left the list while the dial was under way.
            self.detach(channel, 'peer_removed')
            return False
        await self.run(channel)
        return True

    async def dialling(self, dialer):
        while not dialer.stop.is_set() and not self.stopping:
            if not self.has_channel(dialer.peer.node):
                await self.connect(dialer.peer, dialer.stop)
            try:
                async with asyncio.timeout(self.settings.redial):
                    await dialer.stop.wait()
            except TimeoutError:
                pass

    def stop_dialer(self, node):
        dialer = self.dialers.pop(node, None)
        if dialer is not None:
            dialer.stop.set()

    def set_peers(self, peers):
        """Follow a new peer list (NL-27). The list is refused with ValueError, and nothing
        changes, when a peer is this node or repeats another peer's node or address."""
        peers = list(peers)
        self.settings.check_peers(peers)
        old, self.peers = self.peers, peers
        changes = PeerChanges()
        current = {peer.node: peer for peer in peers}
        for peer in old:
            new = current.get(peer.node)
            if new is None:
                self.stop_dialer(peer.node)
                self.close_peer(peer.node, 'peer_removed')
                changes.removed.append(peer)
            elif new != peer:
                if new.address != peer.address:
                    self.stop_dialer(peer.node)
                    self.close_peer(peer.node, 'peer_changed')
                    self.dial(new)
                elif getattr(self.dialers.get(peer.node), 'peer', None) != new:
                    self.stop_dialer(peer.node)
                    self.dial(new)
                changes.changed.append(new)
        known = {peer.node for peer in old}
        for peer in peers:
            if peer.node not in known:
                self.dial(peer)
                changes.added.append(peer)
        return changes
