"""A Python Node Link transit node (NL-10, NL-27, NL-38).

The node commits its epoch in PostgreSQL (NL-19), registers at the authority as `public`
with its listen port, sends a heartbeat with the last `PING` round trip of each active
channel, and refreshes the grant keys and its peer list every `interval` seconds. Its
channels follow the peer list (`node_link_channel`). It holds no device and no card device
end: it forwards the routes whose grant names it as transit node (`TransitTable`), checks
that grant under the authority's published keys, and refuses every other `OPEN`. With a
peers file it also writes its WireGuard peers from the peer list (`node_wireguard`), as a
site agent does, for root to apply with `opengoip-wg apply`.

The control plane is plain HTTP/1.1 to the authority's tunnel address, one request per
connection, dialled from this node's tunnel address, as the site agent calls it
(`agent/src/authority.rs`). Events go to standard error as `event key=value` lines, in the
site agent's names.
"""

import asyncio
import json
import signal
import sys
from dataclasses import dataclass
from ipaddress import IPv4Address
import time
from uuid import UUID

from goipcore import node_grant, node_wireguard
from goipcore.node_link import TransitTable

from .node_link_channel import ChannelService, Peer, Settings


PREFIX = '/node-link/v1'
# Connect, write and read timeout of one call.
TIMEOUT_SECONDS = 5.0
# The largest reply this client reads.
MAX_REPLY = 1 << 20
# The pause before the next call after the authority failed, if shorter than the interval.
RETRY_SECONDS = 5.0
AUTHORITY_INTERVAL_SECONDS = 30.0
CHANNEL_REPORTS = 256


def log(event, **fields):
    text = ''.join(f' {key}={"-" if value is None else value}' for key, value in fields.items())
    print(event + text, file=sys.stderr, flush=True)


class AuthorityError(Exception):
    pass


class Unreachable(AuthorityError):
    def __str__(self):
        return f'unreachable: {self.args[0]}'


class Refused(AuthorityError):
    def __init__(self, status, message):
        super().__init__(status, message)
        self.status = status
        self.message = message

    def __str__(self):
        return f'refused {self.status}: {self.message}'


class Invalid(AuthorityError):
    def __str__(self):
        return f'invalid reply: {self.args[0]}'


def parse_reply(raw):
    """Split an HTTP/1.1 reply into its status and its JSON object body."""
    head, separator, body = raw.partition(b'\r\n\r\n')
    if not separator:
        raise Invalid('no header end')
    try:
        lines = head.decode('ascii').split('\r\n')
    except UnicodeDecodeError:
        raise Invalid('header is not text') from None
    parts = lines[0].split(' ', 2)
    if not parts[0].startswith('HTTP/1.') or len(parts) < 2 or not parts[1].isdecimal():
        raise Invalid('status')
    length = None
    for line in lines[1:]:
        name, colon, value = line.partition(':')
        if not colon:
            raise Invalid('header line')
        name, value = name.strip().lower(), value.strip()
        if name == 'content-length':
            if not value.isdecimal():
                raise Invalid('content-length')
            length = int(value)
        elif name == 'transfer-encoding':
            raise Invalid('transfer-encoding')
    if length is not None:
        if len(body) < length:
            raise Invalid('short body')
        body = body[:length]
    try:
        value = json.loads(body)
    except (ValueError, RecursionError):
        raise Invalid('body is not JSON') from None
    if not isinstance(value, dict):
        raise Invalid('body is not a JSON object')
    return int(parts[1]), value


def field(value, key):
    if key not in value:
        raise Invalid(f'no `{key}`')
    return value[key]


def integer(value, key, low, high):
    item = field(value, key)
    if type(item) is not int or not low <= item <= high:
        raise Invalid(key)
    return item


def published_key(item):
    try:
        return node_grant.PublishedKey(bytes.fromhex(field(item, 'key_id')), bytes.fromhex(field(item, 'public_key')),
                                       integer(item, 'not_before', -2 ** 63, 2 ** 63 - 1),
                                       integer(item, 'not_after', -2 ** 63, 2 ** 63 - 1))
    except (TypeError, ValueError) as error:
        raise Invalid(f'grant key: {error}') from None


@dataclass(frozen=True)
class Listed:
    """A peer as the authority lists it: what the channels need, and its WireGuard identity
    when the operator enrolled one."""
    peer: Peer
    wireguard: node_wireguard.WireGuard | None = None


@dataclass(frozen=True)
class PeerList:
    """The authority's peer list, with this node's own WireGuard keys."""
    peers: list
    own: node_wireguard.Keys | None = None


def listed_peer(item):
    try:
        port = field(item, 'port')
        if port is not None:
            port = integer(item, 'port', 1, 65535)
        peer = Peer(UUID(field(item, 'node')), IPv4Address(field(item, 'address')), port)
        return Listed(peer, node_wireguard.listed_wireguard(item))
    except (TypeError, ValueError, AttributeError) as error:
        raise Invalid(f'peer: {error}') from None


class AuthorityClient:
    def __init__(self, host, port, source, node):
        self.host = str(IPv4Address(host))
        self.port = port
        self.source = str(IPv4Address(source))
        self.node = node

    async def call(self, method, path, body=None):
        payload = b'' if body is None else json.dumps(body).encode()
        request = f'{method} {PREFIX}{path} HTTP/1.1\r\nHost: {self.host}:{self.port}\r\nConnection: close\r\n'
        if body is not None:
            request += f'Content-Type: application/json\r\nContent-Length: {len(payload)}\r\n'
        raw = bytearray()
        try:
            async with asyncio.timeout(TIMEOUT_SECONDS):
                reader, writer = await asyncio.open_connection(self.host, self.port, local_addr=(self.source, 0))
                try:
                    writer.write(request.encode('ascii') + b'\r\n' + payload)
                    while len(raw) <= MAX_REPLY:
                        data = await reader.read(64 * 1024)
                        if not data:
                            break
                        raw.extend(data)
                finally:
                    writer.close()
        except (OSError, TimeoutError) as error:
            raise Unreachable(str(error) or type(error).__name__) from None
        if len(raw) > MAX_REPLY:
            raise Invalid('reply too long')
        status, value = parse_reply(bytes(raw))
        if status != 200:
            message = value.get('error')
            raise Refused(status, message if isinstance(message, str) else '')
        return value

    def node_path(self, operation):
        return f'/nodes/{self.node}/{operation}'

    async def register(self, epoch, listen_port, features=0):
        await self.call('POST', self.node_path('register'),
                        {'epoch': epoch, 'listen_port': listen_port, 'features': features})

    async def heartbeat(self, epoch, channels):
        report = [{'node': str(node), 'rtt_us': rtt} for node, rtt in channels[:CHANNEL_REPORTS]]
        await self.call('POST', self.node_path('heartbeat'), {'epoch': epoch, 'channels': report})

    async def grant_keys(self):
        items = field(await self.call('GET', '/grant-keys'), 'keys')
        if not isinstance(items, list) or not all(isinstance(item, dict) for item in items):
            raise Invalid('keys')
        return [published_key(item) for item in items]

    async def peers(self):
        """The nodes this node must hold channels to, each with its WireGuard identity, and
        this node's own WireGuard keys."""
        reply = await self.call('GET', self.node_path('peers'))
        items = field(reply, 'peers')
        if not isinstance(items, list) or not all(isinstance(item, dict) for item in items):
            raise Invalid('peers')
        try:
            own = node_wireguard.listed_keys(reply)
        except ValueError as error:
            raise Invalid(f'own WireGuard keys: {error}') from None
        return PeerList([listed_peer(item) for item in items], own)


class TransitRoutes:
    """The node's routes: the forwarding entries of a transit node, nothing else."""

    def __init__(self, node, epoch, *, clock=time.time):
        self.table = TransitTable(node, epoch)
        self.clock = clock
        # The authority's published grant keys; None until the first refresh.
        self.keys = None
        self.service = None

    def check(self, route_id, generation, descriptor, grant):
        if self.keys is None:
            return 'no_authority'
        try:
            node_grant.verify(grant, descriptor, route_id=route_id, generation=generation, keys=self.keys,
                              receiver=self.table.node, now=int(self.clock()))
        except node_grant.GrantError as error:
            return error.reason
        return None

    def receive(self, peer, envelope):
        self.record(self.table.receive(peer, envelope, self.check, self.service.submit))

    def channel_lost(self, peer):
        self.record(self.table.channel_lost(peer, self.service.submit))

    @staticmethod
    def record(events):
        for event in events:
            fields = {'route': event.route_id, 'generation': event.generation}
            if event.kind != 'opened':
                fields['reason'] = event.reason
            log(f'transit_{event.kind}', **fields)


def follow_peers(service, peers):
    """Take the authority's peer list (NL-27) and log what changed."""
    try:
        changes = service.set_peers(peers)
    except ValueError as error:
        log('peers_refused', error=error)
        return
    for event, items in (('peer_added', changes.added), ('peer_removed', changes.removed),
                         ('peer_changed', changes.changed)):
        for peer in items:
            log(event, peer=peer.node, address=peer.address, port=peer.port)


async def refresh(client, service, routes, epoch, listen, interval, stop, wireguard=None):
    """Register or send a heartbeat, then refresh the grant keys and the peers, every
    `interval` seconds; after a failure at most `RETRY_SECONDS` later. A peers file writer
    (`wireguard`) takes each peer list."""
    registered = False
    while not stop.is_set():
        pause = interval
        try:
            if registered:
                try:
                    await client.heartbeat(epoch, service.channel_report())
                except Refused as error:
                    # 409: the authority has another epoch for this node; register again.
                    registered = error.status != 409
                    raise
            else:
                await client.register(epoch, listen)
                registered = True
                log('authority_registered', epoch=epoch)
            keys = await client.grant_keys()
            peers = await client.peers()
            if keys != routes.keys:
                log('grant_keys', keys=','.join(key.key_id.hex() for key in keys))
                routes.keys = keys
            follow_peers(service, [item.peer for item in peers.peers])
            if wireguard is not None:
                wireguard.take([(item.peer.node, item.peer.address, item.wireguard) for item in peers.peers],
                               peers.own)
                wireguard.write(time.time())
        except AuthorityError as error:
            log('authority_failed', error=error)
            pause = min(interval, RETRY_SECONDS)
        try:
            async with asyncio.timeout(pause):
                await stop.wait()
        except TimeoutError:
            pass


def peers_writer(path, address, authority_address):
    """The transit node's peers file. A transit node listens, so it is not NAT and keeps no
    peer alive; the base configuration owns this node's and the authority's tunnel
    addresses."""
    return node_wireguard.PeerWriter(path, nat=False, reserved=(IPv4Address(address), IPv4Address(authority_address)),
                                     log=lambda event, **fields: log(event, **fields))


async def keep_peers_file(wireguard, stop):
    """Write the peers file again every second when it changed: a scheduled key switch
    takes effect by this node's clock (NL-12), without a new peer list."""
    while not stop.is_set():
        wireguard.write(time.time())
        try:
            async with asyncio.timeout(1.0):
                await stop.wait()
        except TimeoutError:
            pass


async def run(node, epoch, address, listen, authority, routes, stop, *, interval=AUTHORITY_INTERVAL_SECONDS,
              wireguard_peers=None, **timers):
    """Run this node's channels for `routes` until `stop` is set. `authority` is
    `(host, port)`; `wireguard_peers` is the peers file to write, if any; `timers` are the
    channel settings `ping_interval`, `silence_limit`, `hello_timeout` and `redial`. Routes
    with a `maintain(stop)` coroutine run it beside the channels."""
    service = ChannelService(Settings(node, address, listen, **timers), routes, log=log)
    routes.service = service
    client = AuthorityClient(authority[0], authority[1], address, node)
    wireguard = None if wireguard_peers is None else peers_writer(wireguard_peers, address, authority[0])
    await service.start()
    log('ready', node=node, epoch=epoch)
    helpers = []
    if wireguard is not None:
        helpers.append(asyncio.create_task(keep_peers_file(wireguard, stop)))
    if hasattr(routes, 'maintain'):
        helpers.append(asyncio.create_task(routes.maintain(stop)))
    try:
        await refresh(client, service, routes, epoch, listen, interval, stop, wireguard)
    finally:
        stop.set()
        for helper in helpers:
            await helper
        await service.stop()
    log('stopped')


def stop_on_signals():
    """An event that SIGTERM and SIGINT set."""
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for signum in (signal.SIGTERM, signal.SIGINT):
        loop.add_signal_handler(signum, stop.set)
    return stop


async def serve(node, epoch, address, listen, authority, *, interval=AUTHORITY_INTERVAL_SECONDS,
                wireguard_peers=None, **timers):
    """Run the transit node until SIGTERM or SIGINT."""
    await run(node, epoch, address, listen, authority, TransitRoutes(node, epoch), stop_on_signals(),
              interval=interval, wireguard_peers=wireguard_peers, **timers)
