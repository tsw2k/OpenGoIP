"""OpenGoIP WireGuard peers (Node Link NL-12, NL-27): the Python side of `agent/wireguard`.

Everything the Python side knows about WireGuard is here; the rest of OpenGoIP sees only
tunnel addresses. The module holds the keys and endpoints as the authority keeps and lists
them (`parse_key`, `encode_key`, `valid_endpoint`, `Keys`, `listed_wireguard`), with a
scheduled key switch (`Keys.at`), and the peers file (`render`, `write_peers`,
`PeerWriter`) in the format the Rust crate writes and the root side, `opengoip-wg apply`,
checks. `agent/vectors/wireguard.json` holds this module's output, and the Rust crate
must match it.

The peers file is a WireGuard configuration with an optional first `[Interface]` section
that holds only `PublicKey`, the key the node's interface must hold now, and then one
`[Peer]` section per peer in address order: its public key, its tunnel address as the only
allowed IP, its underlay endpoint when it has one, and a keepalive when the writing node is
NAT and the peer has an endpoint. Pure, apart from `write_peers`.
"""

import base64
import binascii
from dataclasses import dataclass
from ipaddress import IPv4Address, IPv6Address, ip_address
import os
import re
from uuid import UUID

HEADER = '# WireGuard peers from the OpenGoIP node authority (Node Link NL-12).\n'
# The keepalive a NAT node keeps toward a peer with an endpoint, below common NAT timeouts.
KEEPALIVE_SECONDS = 25
# The most peers a peers file may hold.
PEER_LIMIT = 256
LABEL = re.compile(r'[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?')


def parse_key(value):
    """A WireGuard key as `wg` prints it: 32 bytes in canonical padded base64. ValueError
    for anything else."""
    try:
        key = base64.b64decode(str(value), validate=True)
    except (binascii.Error, ValueError):
        key = b''
    if len(key) != 32 or base64.b64encode(key).decode() != value:
        raise ValueError('Expected a WireGuard key: 32 bytes in base64')
    return key


def encode_key(value):
    return None if value is None else base64.b64encode(bytes(value)).decode()


def valid_endpoint(value):
    """`host:port`: an IPv4 address or a DNS name, or an IPv6 address in brackets, and a port
    from 1 to 65535 without a leading zero."""
    if not isinstance(value, str) or ':' not in value:
        return False
    host, port = value.rsplit(':', 1)
    if not re.fullmatch(r'[1-9][0-9]{0,4}', port) or int(port) > 65535:
        return False
    if host.startswith('[') and host.endswith(']'):
        try:
            return isinstance(ip_address(host[1:-1]), IPv6Address) and '%' not in host
        except ValueError:
            return False
    if re.fullmatch(r'[0-9.]+', host):
        try:
            return isinstance(ip_address(host), IPv4Address)
        except ValueError:
            return False
    return len(host) <= 253 and all(LABEL.fullmatch(label) for label in host.split('.'))


@dataclass(frozen=True)
class Switch:
    """A scheduled switch to a node's next key: in force from `at` (Unix seconds) on."""
    key: bytes
    at: int


@dataclass(frozen=True)
class Keys:
    """A node's keys as the authority lists them: the key in force when it answered, and a
    scheduled switch."""
    public_key: bytes
    next: Switch | None = None

    def at(self, now):
        """The key in force at `now`, by this node's clock."""
        if self.next is not None and now >= self.next.at:
            return self.next.key
        return self.public_key


@dataclass(frozen=True)
class WireGuard:
    """A node's WireGuard identity: its keys, and the underlay `host:port` of a node that
    others reach directly (None for a NAT node)."""
    keys: Keys
    endpoint: str | None = None


def listed_keys(item):
    """The keys of `wg_public_key`, `wg_next_key` and `wg_switch_at` in an authority reply,
    or None for a node without one. A next key comes with its switch time and a key, and
    differs from the key. ValueError for anything else."""
    public, following, at = item.get('wg_public_key'), item.get('wg_next_key'), item.get('wg_switch_at')
    if following is None:
        if at is not None:
            raise ValueError('wg_switch_at')
        switch = None
    else:
        if type(at) is not int:
            raise ValueError('wg_switch_at')
        switch = Switch(parse_key(following), at)
    if public is None:
        if switch is not None:
            raise ValueError('wg_next_key')
        return None
    keys = Keys(parse_key(public), switch)
    if switch is not None and switch.key == keys.public_key:
        raise ValueError('wg_next_key')
    return keys


def listed_wireguard(item):
    """A listed peer's WireGuard identity, or None when it has no key. An endpoint needs a
    key. ValueError for anything else."""
    keys, endpoint = listed_keys(item), item.get('wg_endpoint')
    if keys is None:
        if endpoint is not None:
            raise ValueError('wg_endpoint')
        return None
    if endpoint is not None and not valid_endpoint(endpoint):
        raise ValueError('wg_endpoint')
    return WireGuard(keys, endpoint)


@dataclass(frozen=True)
class Peer:
    """One WireGuard peer of a node, with the key in force."""
    node: UUID
    address: IPv4Address
    public_key: bytes
    endpoint: str | None = None


def render(own, peers, nat):
    """The peers file: the public key `own` the node's interface must hold now, when there is
    one, then one `[Peer]` section per peer, in address order. A NAT node (`nat`) keeps every
    peer with an endpoint alive."""
    text = HEADER
    if own is not None:
        text += f"\n[Interface]\n# the public key this node's interface holds now\nPublicKey = {encode_key(own)}\n"
    for peer in sorted(peers, key=lambda item: item.address):
        text += (f'\n[Peer]\n# node {peer.node}\nPublicKey = {encode_key(peer.public_key)}\n'
                 f'AllowedIPs = {peer.address}/32\n')
        if peer.endpoint is not None:
            text += f'Endpoint = {peer.endpoint}\n'
            if nat:
                text += f'PersistentKeepalive = {KEEPALIVE_SECONDS}\n'
    return text


def select(listed, reserved, now):
    """The peers of `listed`, `(node, address, WireGuard or None)` items, with their keys in
    force at `now`, and the nodes left out with why: `no_key` for a node enrolled without a
    key, `reserved_address` for one at an address the base configuration owns (this node's
    or the authority's)."""
    peers, left_out = [], []
    for node, address, wireguard in listed:
        if wireguard is None:
            left_out.append((node, 'no_key'))
        elif address in reserved:
            left_out.append((node, 'reserved_address'))
        else:
            peers.append(Peer(node, address, wireguard.keys.at(now), wireguard.endpoint))
    return peers, left_out


def write_peers(path, text):
    """Replace `path` with `text` in one step: a reader sees the old file or the new. A file
    that already holds `text` is left alone, so that a timer can run this often and a path
    unit sees only changes. True when written."""
    try:
        with open(path, encoding='utf-8') as file:
            if file.read() == text:
                return False
    except (FileNotFoundError, UnicodeDecodeError):
        pass
    directory, name = os.path.split(os.path.abspath(path))
    partial = os.path.join(directory, f'.{name}.partial')
    descriptor = os.open(partial, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
    with os.fdopen(descriptor, 'w') as file:
        file.write(text)
        file.flush()
        os.fsync(file.fileno())
    os.replace(partial, path)
    return True


class PeerWriter:
    """A node's peers file, from the authority's last peer list, as the site agent writes it
    (`agent/src/wireguard.rs`): written again only when the peers or the interface key
    changed, and checked every second so that a scheduled switch takes effect by this
    node's clock. `log(event, **fields)` records each write in the agent's names."""

    def __init__(self, path, *, nat, reserved, log):
        self.path, self.nat, self.reserved, self.log = path, nat, tuple(reserved), log
        self.listed = None
        self.own = None
        self.written = None
        self.named = None

    def take(self, listed, own):
        """The authority's newest peer list, `(node, address, WireGuard or None)` items, and
        this node's own keys (None without one)."""
        self.listed, self.own = list(listed), own

    def write(self, now):
        if self.listed is None:
            return
        peers, left_out = select(self.listed, self.reserved, now)
        own = None if self.own is None else self.own.at(now)
        text = render(own, peers, self.nat)
        if text == self.written:
            return
        try:
            write_peers(self.path, text)
        except OSError as error:
            self.log('wireguard_failed', path=self.path, error=error.strerror or error)
            return
        self.written = text
        self.log('wireguard_peers', path=self.path, peers=len(peers))
        for node, reason in left_out:
            self.log('wireguard_peer_left_out', peer=node, reason=reason)
        if own != self.named:
            self.log('wireguard_interface_key', key=encode_key(own) or '-')
            self.named = own
