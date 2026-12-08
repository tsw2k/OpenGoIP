"""Node Link authority (NODE_LINK_PROTOCOL_SPEC_EN.md NL-05, NL-10, NL-12, NL-17, NL-18, NL-27).

The authority enrolls nodes with the tunnel address they call from and, optionally,
their WireGuard public key and underlay endpoint, schedules the switch of a node to its
next WireGuard key, keeps the
Ed25519 grant keys and the ledger of cross-site bindings, and serves the node
control plane as plain HTTP on its WireGuard tunnel address. Nodes report the RTT of
their channels with each heartbeat; a binding between two NAT nodes gets the transit
node of each generation by those reports. A caller is
identified by its source address; nothing in the request can claim another node.
"""

import base64
import binascii
from datetime import datetime, timezone
from ipaddress import IPv4Address, IPv6Address, ip_address
import json
import os
from os import urandom
import re
import time
from uuid import UUID

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat
from starlette.applications import Starlette
from starlette.concurrency import run_in_threadpool
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

from goipcore import node_grant
from goipcore.node_link import RouteDescriptor, SourceKind

from .database import Connection, require_current_schema


PREFIX = '/node-link/v1'
GRANT_SECONDS = 600
# The highest RTT limit of a binding: the relay's GET RESPONSE repeat gap (NL-23).
RTT_CEILING_MS = 2000
# A heartbeat with a channel report of `CHANNEL_REPORTS` peers fits in the body limit.
MAX_BODY = 32768
# Transit selection (NL-10): at most this many candidates per binding; a reported channel
# RTT counts for this long; the current transit node stays while it is within the margin
# of the best candidate, the larger of 10 ms and a tenth.
TRANSIT_CANDIDATES = 8
CHANNEL_REPORTS = 256
REPORTED_RTT_MAX_US = 60_000_000
RTT_REPORT_SECONDS = 120
SWITCH_MARGIN_US = 10_000
MAX_U32 = 0xFFFFFFFF
NAME = re.compile(r'[A-Za-z0-9._-]{1,64}')
LABEL = re.compile(r'[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?')
# The keepalive toward a peer with an endpoint, below common NAT timeouts (as the agent).
KEEPALIVE_SECONDS = 25
# A WireGuard key switch is scheduled at least this far ahead, so that every holder of the
# node's key reads it from the peer list in time, and at most this far (NL-12).
KEY_SWITCH_NOTICE_SECONDS = 300
KEY_SWITCH_HORIZON_SECONDS = 30 * 86400
PEERS_HEADER = '# WireGuard peers of the enrolled nodes, written by the OpenGoIP authority.\n'
WRAP_CONTEXT = b'OpenGoIP Node Link grant key\x00'
NIL = UUID(int=0)


class AuthorityError(Exception):
    def __init__(self, status, message):
        super().__init__(message)
        self.status = status
        self.message = message


def unix(value: datetime) -> int:
    return int(value.timestamp())


def moment(seconds) -> datetime:
    return datetime.fromtimestamp(seconds, timezone.utc)


def node_uuid(value):
    try:
        node = value if isinstance(value, UUID) else UUID(str(value))
    except ValueError:
        raise AuthorityError(400, 'Expected a node UUID') from None
    if node == NIL:
        raise AuthorityError(400, 'Expected a node UUID')
    return node


def u32(value, field, *, low=1):
    if not isinstance(value, int) or isinstance(value, bool) or not low <= value <= MAX_U32:
        raise AuthorityError(400, f'`{field}` must be an integer from {low} to {MAX_U32}')
    return value


def tunnel_ipv4(value):
    try:
        address = ip_address(str(value))
    except ValueError:
        raise AuthorityError(400, 'Expected an IPv4 tunnel address') from None
    if not isinstance(address, IPv4Address) or address.is_unspecified or address.is_multicast:
        raise AuthorityError(400, 'Expected an IPv4 tunnel address')
    return address


def wireguard_key(value):
    """A WireGuard public key as `wg` prints it: 32 bytes in canonical padded base64."""
    try:
        key = base64.b64decode(str(value), validate=True)
    except (binascii.Error, ValueError):
        key = b''
    if len(key) != 32 or base64.b64encode(key).decode() != value:
        raise AuthorityError(400, 'Expected a WireGuard public key: 32 bytes in base64')
    return key


def valid_endpoint(value):
    """`host:port` as the agent takes it: an IPv4 address or a DNS name, or an IPv6 address
    in brackets, and a port from 1 to 65535 without a leading zero."""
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


# Operator side: enrollment, keys and the binding ledger.

def enroll(db, node, tunnel_address, *, wg_public_key=None, wg_endpoint=None):
    """Enroll `node`, or enroll it again: with a new tunnel address, WireGuard key or endpoint.
    Each enrollment states the whole identity, so one without a key leaves the node without
    WireGuard peers. A WireGuard key names one node; an endpoint needs a key (NL-12)."""
    node, address = node_uuid(node), tunnel_ipv4(tunnel_address)
    key = None if wg_public_key is None else wireguard_key(wg_public_key)
    if wg_endpoint is not None and (key is None or not valid_endpoint(wg_endpoint)):
        raise AuthorityError(400, 'A WireGuard endpoint is host:port and needs a WireGuard key')
    with db.write_transaction():
        owner = db.execute('SELECT node_id FROM node_link_nodes WHERE tunnel_address = ?', (str(address),)).fetchone()
        if owner and owner['node_id'] != node:
            raise AuthorityError(409, f'Tunnel address {address} belongs to node {owner["node_id"]}')
        if key is not None:
            owner = key_owner(db, key)
            if owner and owner['node_id'] != node:
                raise AuthorityError(409, f'The WireGuard key belongs to node {owner["node_id"]}')
        db.execute('INSERT INTO node_link_nodes(node_id, tunnel_address, wg_public_key, wg_endpoint) '
                   'VALUES (?, ?, ?, ?) ON CONFLICT (node_id) DO UPDATE SET '
                   'tunnel_address = EXCLUDED.tunnel_address, wg_public_key = EXCLUDED.wg_public_key, '
                   'wg_endpoint = EXCLUDED.wg_endpoint, wg_next_key = NULL, wg_switch_at = NULL',
                   (node, str(address), key, wg_endpoint))
    return node


def key_owner(db, key):
    """The node whose current or next WireGuard key is `key`, or None."""
    return db.execute('SELECT node_id FROM node_link_nodes WHERE wg_public_key = ? OR wg_next_key = ?',
                      (key, key)).fetchone()


def switch_keys(db, now):
    """Make the next key the node's key for every switch whose time has come (NL-12)."""
    with db.write_transaction():
        db.execute('UPDATE node_link_nodes SET wg_public_key = wg_next_key, wg_next_key = NULL, wg_switch_at = NULL '
                   'WHERE wg_switch_at <= ?', (moment(now),))


def schedule_key_switch(db, node, wg_public_key, switch_at, now):
    """Schedule `node` to switch to the WireGuard key `wg_public_key` at `switch_at` (Unix
    seconds), from `KEY_SWITCH_NOTICE_SECONDS` to `KEY_SWITCH_HORIZON_SECONDS` ahead. Every
    holder of the node's key switches then by its own clock, and the node's interface takes
    the next private key that the operator placed beside its base configuration (NL-12).
    A pending switch is replaced."""
    node, key = node_uuid(node), wireguard_key(wg_public_key)
    if type(switch_at) is not int or not now + KEY_SWITCH_NOTICE_SECONDS <= switch_at <= now + KEY_SWITCH_HORIZON_SECONDS:
        raise AuthorityError(400, f'A key switch is {KEY_SWITCH_NOTICE_SECONDS} s to '
                                  f'{KEY_SWITCH_HORIZON_SECONDS // 86400} days ahead')
    switch_keys(db, now)
    with db.write_transaction():
        row = db.execute('SELECT wg_public_key FROM node_link_nodes WHERE node_id = ?', (node,)).fetchone()
        if row is None:
            raise AuthorityError(404, f'Node {node} is not enrolled')
        if row['wg_public_key'] is None:
            raise AuthorityError(409, f'Node {node} has no WireGuard key to switch from; enroll it with one')
        if bytes(row['wg_public_key']) == key:
            raise AuthorityError(409, 'The next WireGuard key is the current one')
        owner = key_owner(db, key)
        if owner and owner['node_id'] != node:
            raise AuthorityError(409, f'The WireGuard key belongs to node {owner["node_id"]}')
        db.execute('UPDATE node_link_nodes SET wg_next_key = ?, wg_switch_at = ? WHERE node_id = ?',
                   (key, moment(switch_at), node))
    return switch_at


def cancel_key_switch(db, node, now):
    """Drop the pending key switch of `node`; one whose time has come cannot be cancelled."""
    node = node_uuid(node)
    switch_keys(db, now)
    with db.write_transaction():
        row = db.execute('UPDATE node_link_nodes SET wg_next_key = NULL, wg_switch_at = NULL '
                         'WHERE node_id = ? AND wg_next_key IS NOT NULL RETURNING node_id', (node,)).fetchone()
    if row is None:
        raise AuthorityError(404, f'Node {node} has no pending key switch')


def encoded_key(value):
    return None if value is None else base64.b64encode(bytes(value)).decode()


def wireguard_peers(db, now):
    """The `[Peer]` sections of every enrolled node with a WireGuard key, in the agent's
    format, for the authority host's interface: it holds a peer for each node, with the key
    in force at `now`. The root helper (`opengoip-agent --wireguard-apply`) applies the text
    there too."""
    switch_keys(db, now)
    rows = db.execute('SELECT node_id, host(tunnel_address) AS address, wg_public_key, wg_endpoint '
                      'FROM node_link_nodes WHERE wg_public_key IS NOT NULL ORDER BY tunnel_address').fetchall()
    text = PEERS_HEADER
    for item in rows:
        text += (f'\n[Peer]\n# node {item["node_id"]}\nPublicKey = {encoded_key(item["wg_public_key"])}\n'
                 f'AllowedIPs = {item["address"]}/32\n')
        if item['wg_endpoint'] is not None:
            text += f'Endpoint = {item["wg_endpoint"]}\n'
    return text, len(rows)


def write_peers(path, text):
    """Replace `path` in one step, as the agent does: a reader sees the old file or the new.
    A file that already holds `text` is left alone, so that a timer can run this often and a
    path unit sees only changes. True when written."""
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


def add_binding(db, *, name, gateway_node, gateway_wire_id, sim_node, sim_wire_id, ghsfvt_long=False,
                require_bank_atr=False, source_kind=SourceKind.BANK, transit_nodes=(), rtt_limit_ms=None):
    """Create a binding. `transit_nodes` lists, in the operator's order, the public nodes that
    may carry the routes of two NAT nodes (NL-10): each OPEN gets one of them, chosen by the
    reported channel RTTs, and the grant signs it with the rest of the descriptor. Until the
    first OPEN the binding names the first. `rtt_limit_ms` is the highest path RTT of the
    card leg, 1 to `RTT_CEILING_MS`; without it the gateway node uses the ceiling (NL-23)."""
    if not isinstance(name, str) or not NAME.fullmatch(name):
        raise AuthorityError(400, 'A binding name has 1 to 64 letters, digits, dots, dashes or underscores')
    gateway, sim = node_uuid(gateway_node), node_uuid(sim_node)
    if gateway == sim:
        raise AuthorityError(400, 'A cross-site binding needs two different nodes')
    if isinstance(transit_nodes, (str, UUID)) or not isinstance(transit_nodes, (list, tuple)):
        raise AuthorityError(400, 'Transit nodes are a list of node UUIDs')
    transits = [node_uuid(node) for node in transit_nodes]
    if len(transits) > TRANSIT_CANDIDATES or len(set(transits)) != len(transits):
        raise AuthorityError(400, f'A binding has at most {TRANSIT_CANDIDATES} different transit nodes')
    if gateway in transits or sim in transits:
        raise AuthorityError(400, 'A transit node is neither the gateway node nor the SIM node')
    u32(gateway_wire_id, 'gateway_wire_id')
    u32(sim_wire_id, 'sim_wire_id')
    if rtt_limit_ms is not None and (type(rtt_limit_ms) is not int or not 1 <= rtt_limit_ms <= RTT_CEILING_MS):
        raise AuthorityError(400, f'The RTT limit is 1 to {RTT_CEILING_MS} ms')
    kind = SourceKind(source_kind)
    with db.write_transaction():
        known = {row['node_id'] for row in db.execute(
            'SELECT node_id FROM node_link_nodes WHERE node_id = ANY(?)', ([gateway, sim] + transits,)).fetchall()}
        for node in [gateway, sim] + transits:
            if node not in known:
                raise AuthorityError(404, f'Node {node} is not enrolled')
        for column, node, value, what in (('name', gateway, name, 'name'),
                                         ('gateway_wire_id', gateway, gateway_wire_id, 'line'),
                                         ('sim_wire_id', sim, sim_wire_id, 'bank slot')):
            owner = 'sim_node' if column == 'sim_wire_id' else 'gateway_node'
            if db.execute(f'SELECT 1 FROM node_link_bindings WHERE {owner} = ? AND {column} = ? '
                          'AND released_at IS NULL', (node, value)).fetchone():
                raise AuthorityError(409, f'A live binding already uses this {what}')
        row = db.execute(
            'INSERT INTO node_link_bindings(name, gateway_node, gateway_wire_id, sim_node, sim_wire_id, source_kind, '
            'ghsfvt_long, require_bank_atr, rtt_limit_ms) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) RETURNING route_id',
            (name, gateway, gateway_wire_id, sim, sim_wire_id, int(kind), bool(ghsfvt_long),
             bool(require_bank_atr), rtt_limit_ms)).fetchone()
        for rank, node in enumerate(transits):
            db.execute('INSERT INTO node_link_binding_transits(route_id, node_id, rank) VALUES (?, ?, ?)',
                       (row['route_id'], node, rank))
        if transits:
            db.execute('UPDATE node_link_bindings SET transit_node = ? WHERE route_id = ?',
                       (transits[0], row['route_id']))
    return row['route_id']


def release_binding(db, route_id):
    """Release a binding. Its generation rises, so no earlier grant opens it again."""
    with db.write_transaction():
        row = db.execute('UPDATE node_link_bindings SET released_at = clock_timestamp(), '
                         'generation = LEAST(generation + 1, ?) WHERE route_id = ? AND released_at IS NULL '
                         'RETURNING generation', (MAX_U32, route_id)).fetchone()
    if row is None:
        raise AuthorityError(404, f'No live binding has route id {route_id}')
    return row['generation']


def wrapping(settings):
    if settings.node_authority_wrapping_key is None:
        raise AuthorityError(503, 'GOIP_NODE_AUTHORITY_WRAPPING_KEY is not configured')
    return AESGCM(bytes.fromhex(settings.node_authority_wrapping_key.get_secret_value()))


def add_key(db, settings, *, not_before, not_after):
    """Create a grant key valid from `not_before` to `not_after` (Unix seconds)."""
    if not not_before < not_after:
        raise AuthorityError(400, 'A key window ends after it starts')
    private = Ed25519PrivateKey.generate()
    public = node_grant.public_bytes(private.public_key())
    ident = node_grant.key_id(public)
    nonce = urandom(12)
    raw = private.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())
    wrapped = nonce + wrapping(settings).encrypt(nonce, raw, WRAP_CONTEXT + ident)
    with db.write_transaction():
        db.execute('INSERT INTO node_link_grant_keys(key_id, public_key, wrapped_private_key, not_before, not_after) '
                   'VALUES (?, ?, ?, ?, ?)', (ident, public, wrapped, moment(not_before), moment(not_after)))
    return ident


def revoke_key(db, key_id):
    with db.write_transaction():
        row = db.execute('UPDATE node_link_grant_keys SET revoked_at = clock_timestamp() '
                         'WHERE key_id = ? AND revoked_at IS NULL RETURNING key_id', (bytes(key_id),)).fetchone()
    if row is None:
        raise AuthorityError(404, 'No unrevoked key has this id')


def published_keys(db, now):
    """Keys that are not revoked, each until one grant lifetime after its window ends: a grant it
    signed near the end of its window stays verifiable until it expires (NL-18)."""
    rows = db.execute('SELECT key_id, public_key, not_before, not_after FROM node_link_grant_keys '
                      'WHERE revoked_at IS NULL AND not_after > ? ORDER BY not_before, key_id',
                      (moment(now - GRANT_SECONDS),)).fetchall()
    return [node_grant.PublishedKey(bytes(row['key_id']), bytes(row['public_key']), unix(row['not_before']),
                                    unix(row['not_after'])) for row in rows]


def signing_key(db, settings, now):
    row = db.execute('SELECT key_id, wrapped_private_key FROM node_link_grant_keys WHERE revoked_at IS NULL '
                     'AND not_before <= ? AND not_after > ? ORDER BY not_before DESC, key_id LIMIT 1',
                     (moment(now), moment(now))).fetchone()
    if row is None:
        raise AuthorityError(503, 'No grant key is valid now')
    wrapped, ident = bytes(row['wrapped_private_key']), bytes(row['key_id'])
    try:
        raw = wrapping(settings).decrypt(wrapped[:12], wrapped[12:], WRAP_CONTEXT + ident)
    except InvalidTag:
        raise AuthorityError(503, 'The grant key does not open with the configured wrapping key') from None
    return Ed25519PrivateKey.from_private_bytes(raw)


# Node side: the operations of NL-27.

def node_at(db, address):
    """The enrolled node whose tunnel address is `address`."""
    row = db.execute('SELECT node_id, epoch FROM node_link_nodes WHERE tunnel_address = ?', (str(address),)).fetchone()
    if row is None:
        raise AuthorityError(403, 'This address is not enrolled')
    return row


def caller(db, node, address):
    """The enrolled node that `address` belongs to must be `node`."""
    node = node_uuid(node)
    row = node_at(db, address)
    if row['node_id'] != node:
        raise AuthorityError(403, 'This address does not belong to the node')
    return row


def register(db, node, address, body, now):
    epoch = u32(body.get('epoch'), 'epoch')
    port = body.get('listen_port')
    if port is not None and (not isinstance(port, int) or isinstance(port, bool) or not 1 <= port <= 65535):
        raise AuthorityError(400, '`listen_port` must be null or a port from 1 to 65535')
    features = u32(body.get('features', 0), 'features', low=0)
    with db.write_transaction():
        row = caller(db, node, address)
        if row['epoch'] is not None and epoch < row['epoch']:
            raise AuthorityError(409, f'Epoch {epoch} is older than the registered epoch {row["epoch"]}')
        db.execute('UPDATE node_link_nodes SET epoch = ?, listen_port = ?, features = ?, registered_at = ?, '
                   'heartbeat_at = ? WHERE node_id = ?', (epoch, port, features, moment(now), moment(now), row['node_id']))
        # A new process has no channels yet.
        db.execute('DELETE FROM node_link_channel_rtts WHERE node_id = ?', (row['node_id'],))
    return {'epoch': epoch}


def current_epoch(row, body):
    epoch = u32(body.get('epoch'), 'epoch')
    if row['epoch'] != epoch:
        raise AuthorityError(409, f'Epoch {epoch} is not the registered epoch')
    return epoch


def channel_report(body):
    """`channels`: the last `PING` round trip of each active channel, as `{node, rtt_us}`."""
    items = body.get('channels', [])
    if not isinstance(items, list) or len(items) > CHANNEL_REPORTS:
        raise AuthorityError(400, f'`channels` is a list of at most {CHANNEL_REPORTS} channels')
    report = {}
    for item in items:
        if not isinstance(item, dict) or set(item) != {'node', 'rtt_us'} or not isinstance(item['node'], str):
            raise AuthorityError(400, 'Each channel is {"node": UUID, "rtt_us": microseconds}')
        peer, rtt = node_uuid(item['node']), item['rtt_us']
        if not isinstance(rtt, int) or isinstance(rtt, bool) or not 0 <= rtt <= REPORTED_RTT_MAX_US:
            raise AuthorityError(400, f'`rtt_us` must be an integer from 0 to {REPORTED_RTT_MAX_US}')
        if peer in report:
            raise AuthorityError(400, f'Channel {peer} is reported twice')
        report[peer] = rtt
    return report


def heartbeat(db, node, address, body, now):
    """A heartbeat carries the node's channel report, which replaces its previous one.
    Channels to nodes that are not enrolled, or to the node itself, are left out."""
    report = channel_report(body)
    with db.write_transaction():
        row = caller(db, node, address)
        epoch = current_epoch(row, body)
        me = row['node_id']
        db.execute('UPDATE node_link_nodes SET heartbeat_at = ? WHERE node_id = ?', (moment(now), me))
        db.execute('DELETE FROM node_link_channel_rtts WHERE node_id = ?', (me,))
        for peer, rtt in report.items():
            db.execute('INSERT INTO node_link_channel_rtts(node_id, peer_id, rtt_us, reported_at) '
                       'SELECT ?, node_id, ?, ? FROM node_link_nodes WHERE node_id = ? AND node_id <> ?',
                       (me, rtt, moment(now), peer, me))
    return {'epoch': epoch}


def grant_keys(db, address, now):
    node_at(db, address)
    return {'keys': [{'key_id': key.key_id.hex(), 'public_key': key.public_key.hex(), 'not_before': key.not_before,
                      'not_after': key.not_after} for key in published_keys(db, now)]}


BINDING_COLUMNS = ('route_id, name, gateway_node, gateway_line, gateway_wire_id, sim_node, sim_source, sim_wire_id, '
                   'source_kind, ghsfvt_long, require_bank_atr, transit_node, rtt_limit_ms, generation')


def descriptor(row):
    return RouteDescriptor(row['gateway_node'], row['gateway_line'], row['gateway_wire_id'], row['sim_node'],
                           row['sim_source'], row['sim_wire_id'], row['source_kind'], row['transit_node'])


def bindings(db, node, address):
    row = caller(db, node, address)
    rows = db.execute(f'SELECT {BINDING_COLUMNS}, ARRAY(SELECT node_id FROM node_link_binding_transits t '
                      'WHERE t.route_id = b.route_id ORDER BY rank) AS transits FROM node_link_bindings b '
                      'WHERE gateway_node = ? AND released_at IS NULL ORDER BY route_id', (row['node_id'],)).fetchall()
    return {'bindings': [{
        'route_id': item['route_id'], 'name': item['name'], 'gateway_line': str(item['gateway_line']),
        'gateway_wire_id': item['gateway_wire_id'], 'sim_node': str(item['sim_node']),
        'sim_source': str(item['sim_source']), 'sim_wire_id': item['sim_wire_id'],
        'source_kind': item['source_kind'],
        'transit_node': None if item['transit_node'] is None else str(item['transit_node']),
        'transit_candidates': [str(transit) for transit in item['transits']],
        'ghsfvt_long': item['ghsfvt_long'],
        'require_bank_atr': item['require_bank_atr'],
        'rtt_limit_ms': item['rtt_limit_ms'],
    } for item in rows]}


def key_fields(item):
    return {'wg_public_key': encoded_key(item['wg_public_key']), 'wg_next_key': encoded_key(item['wg_next_key']),
            'wg_switch_at': None if item['wg_switch_at'] is None else unix(item['wg_switch_at'])}


def peers(db, node, address, now):
    """The nodes that `node` must hold channels to for its live bindings: the other end of a
    direct binding, every transit candidate of a binding through a transit node, and both ends
    of a binding that lists `node` as a transit candidate. Each with its tunnel address, once
    it registered as `public` its listen port, and its WireGuard key and endpoint (NL-12).
    The ends hold channels to every candidate, so that they can measure them (NL-10). Keys
    are those in force at `now`, with a scheduled switch; the caller's own come beside."""
    row = caller(db, node, address)
    me = row['node_id']
    switch_keys(db, now)
    own = db.execute('SELECT wg_public_key, wg_next_key, wg_switch_at FROM node_link_nodes WHERE node_id = ?',
                     (me,)).fetchone()
    rows = db.execute(
        'SELECT node_id, host(tunnel_address) AS address, listen_port, wg_public_key, wg_endpoint, wg_next_key, '
        'wg_switch_at '
        'FROM node_link_nodes WHERE node_id <> ? AND node_id IN ('
        'SELECT CASE WHEN b.gateway_node = ? THEN b.sim_node ELSE b.gateway_node END FROM node_link_bindings b '
        'WHERE ? IN (b.gateway_node, b.sim_node) AND b.released_at IS NULL '
        'AND NOT EXISTS (SELECT 1 FROM node_link_binding_transits t WHERE t.route_id = b.route_id) '
        'UNION SELECT t.node_id FROM node_link_binding_transits t JOIN node_link_bindings b USING (route_id) '
        'WHERE ? IN (b.gateway_node, b.sim_node) AND b.released_at IS NULL '
        'UNION SELECT b.gateway_node FROM node_link_binding_transits t JOIN node_link_bindings b USING (route_id) '
        'WHERE t.node_id = ? AND b.released_at IS NULL '
        'UNION SELECT b.sim_node FROM node_link_binding_transits t JOIN node_link_bindings b USING (route_id) '
        'WHERE t.node_id = ? AND b.released_at IS NULL) '
        'ORDER BY node_id', (me, me, me, me, me, me)).fetchall()
    return {'peers': [{'node': str(item['node_id']), 'address': item['address'], 'port': item['listen_port'],
                       'wg_endpoint': item['wg_endpoint'], **key_fields(item)} for item in rows],
            **key_fields(own)}


def granted(db, settings, row, generation, now):
    issued = int(now)
    not_after = issued + GRANT_SECONDS
    grant = node_grant.sign(signing_key(db, settings, now), descriptor(row), route_id=row['route_id'],
                            generation=generation, issued_at=issued, not_after=not_after,
                            ghsfvt_long=row['ghsfvt_long'], require_bank_atr=row['require_bank_atr'])
    transit = None if row['transit_node'] is None else str(row['transit_node'])
    return {'route_id': row['route_id'], 'generation': generation, 'issued_at': issued, 'not_after': not_after,
            'transit_node': transit, 'grant': grant.hex()}


def owned_binding(db, node_row, route_id):
    row = db.execute(f'SELECT {BINDING_COLUMNS}, released_at FROM node_link_bindings WHERE route_id = ? '
                     'AND gateway_node = ? FOR UPDATE', (route_id, node_row['node_id'])).fetchone()
    if row is None:
        raise AuthorityError(404, f'Route {route_id} is not a binding of this node')
    if row['released_at'] is not None:
        raise AuthorityError(409, f'Route {route_id} is released')
    return row


def choose_transit(db, row, now):
    """The transit node of the binding's next generation (NL-10), or None for a direct binding.

    Only candidates registered as `public` take part. A candidate is measured when both ends
    reported a channel to it within `RTT_REPORT_SECONDS`; its estimate is the sum of the two
    RTTs, and it is excluded when the estimate reaches the binding's limit (NL-23). The
    measured candidate with the lowest estimate wins, unless the current transit node is
    measured and within the switch margin of it. Without a measured candidate, the first
    unmeasured one in the operator's order. Without either, the OPEN is refused."""
    candidates = db.execute(
        'SELECT t.node_id, t.rank, n.listen_port FROM node_link_binding_transits t JOIN node_link_nodes n '
        'USING (node_id) WHERE t.route_id = ? ORDER BY t.rank', (row['route_id'],)).fetchall()
    if not candidates:
        return None
    ends = (row['gateway_node'], row['sim_node'])
    reported = {(item['node_id'], item['peer_id']): item['rtt_us'] for item in db.execute(
        'SELECT node_id, peer_id, rtt_us FROM node_link_channel_rtts WHERE node_id IN (?, ?) AND reported_at >= ?',
        (*ends, moment(now - RTT_REPORT_SECONDS))).fetchall()}
    limit_us = (row['rtt_limit_ms'] or RTT_CEILING_MS) * 1000
    measured, unmeasured, public = [], [], False
    for item in candidates:
        if item['listen_port'] is None:
            continue
        public = True
        hops = [reported.get((end, item['node_id'])) for end in ends]
        if None in hops:
            unmeasured.append(item['node_id'])
        elif sum(hops) < limit_us:
            measured.append((sum(hops), item['rank'], item['node_id']))
    if measured:
        best = min(measured)
        current = [item for item in measured if item[2] == row['transit_node']]
        if current and current[0][0] <= best[0] + max(SWITCH_MARGIN_US, best[0] // 10):
            return current[0][2]
        return best[2]
    if unmeasured:
        return unmeasured[0]
    if not public:
        raise AuthorityError(409, f'No transit node of route {row["route_id"]} is registered as public')
    raise AuthorityError(409, f'No transit node of route {row["route_id"]} is under its RTT limit')


def open_binding(db, settings, address, route_id, body, now):
    """The gateway node opens a leg: the generation rises by one, durably, and is granted.
    A binding through a transit node gets the transit node of this generation, which the
    grant signs; a refused OPEN uses no generation."""
    with db.write_transaction():
        node_row = node_at(db, address)
        current_epoch(node_row, body)
        row = owned_binding(db, node_row, route_id)
        transit = choose_transit(db, row, now)
        if row['generation'] >= MAX_U32:
            raise AuthorityError(409, f'Route {route_id} has used every generation')
        generation = row['generation'] + 1
        row = {**row, 'transit_node': transit}
        reply = granted(db, settings, row, generation, now)
        db.execute('UPDATE node_link_bindings SET generation = ?, transit_node = ? WHERE route_id = ?',
                   (generation, transit, route_id))
    return reply


def renew_grant(db, settings, address, route_id, body, now):
    with db.write_transaction():
        node_row = node_at(db, address)
        current_epoch(node_row, body)
        generation = u32(body.get('generation'), 'generation')
        row = owned_binding(db, node_row, route_id)
        if row['generation'] != generation:
            raise AuthorityError(409, f'Generation {generation} is not the current generation of route {route_id}')
        return granted(db, settings, row, generation, now)


# HTTP.

def reply(value, status=200):
    return JSONResponse(value, status_code=status, headers={'Cache-Control': 'no-store'})


async def json_body(request):
    if request.headers.get('content-type', '').partition(';')[0].strip().lower() != 'application/json':
        raise AuthorityError(415, 'Required: application/json')
    data = bytearray()
    async for chunk in request.stream():
        data.extend(chunk)
        if len(data) > MAX_BODY:
            raise AuthorityError(413, 'Request size limit exceeded')
    try:
        value = json.loads(data.decode('utf-8'))
    except (ValueError, RecursionError):
        raise AuthorityError(400, 'Invalid JSON') from None
    if not isinstance(value, dict):
        raise AuthorityError(400, 'Expected a JSON object')
    return value


def route_number(text):
    if not text.isascii() or not text.isdecimal() or len(text) > 19 or not 0 < int(text) < 2 ** 63:
        raise AuthorityError(404, 'Unknown route')
    return int(text)


def application(settings, *, clock=time.time, connect=Connection):
    """The node control plane. Serve it on the tunnel address only, without proxy headers:
    the source address is the caller's identity."""

    def operations(path, address, body, now):
        with connect(settings) as db:
            require_current_schema(db)
            if path[0] == 'nodes' and path[2] == 'register':
                return register(db, path[1], address, body, now)
            if path[0] == 'nodes' and path[2] == 'heartbeat':
                return heartbeat(db, path[1], address, body, now)
            if path[0] == 'nodes' and path[2] == 'peers':
                return peers(db, path[1], address, now)
            if path[0] == 'nodes':
                return bindings(db, path[1], address)
            if path[0] == 'grant-keys':
                return grant_keys(db, address, now)
            if path[2] == 'open':
                return open_binding(db, settings, address, route_number(path[1]), body, now)
            return renew_grant(db, settings, address, route_number(path[1]), body, now)

    def endpoint(name, *, body):
        async def run(request: Request):
            try:
                address = tunnel_ipv4(request.client.host if request.client else '')
                payload = await json_body(request) if body else None
                path = (name[0], request.path_params.get('key'), name[1])
                value = await run_in_threadpool(operations, path, address, payload, clock())
            except AuthorityError as error:
                return reply({'error': error.message}, error.status)
            return reply(value)
        return run

    routes = [
        Route(PREFIX + '/nodes/{key}/register', endpoint(('nodes', 'register'), body=True), methods=['POST']),
        Route(PREFIX + '/nodes/{key}/heartbeat', endpoint(('nodes', 'heartbeat'), body=True), methods=['POST']),
        Route(PREFIX + '/nodes/{key}/bindings', endpoint(('nodes', 'bindings'), body=False), methods=['GET']),
        Route(PREFIX + '/nodes/{key}/peers', endpoint(('nodes', 'peers'), body=False), methods=['GET']),
        Route(PREFIX + '/grant-keys', endpoint(('grant-keys', None), body=False), methods=['GET']),
        Route(PREFIX + '/bindings/{key}/open', endpoint(('bindings', 'open'), body=True), methods=['POST']),
        Route(PREFIX + '/bindings/{key}/grant', endpoint(('bindings', 'grant'), body=True), methods=['POST']),
    ]

    async def refused(request, exc):
        status = getattr(exc, 'status_code', 404)
        return reply({'error': 'Method not allowed' if status == 405 else 'Not found'}, status)

    return Starlette(routes=routes, exception_handlers={404: refused, 405: refused})
