"""Node Link authority (NODE_LINK_PROTOCOL_SPEC_EN.md NL-05, NL-10, NL-12, NL-17, NL-18, NL-27).

The authority enrolls nodes with the tunnel address they call from and, optionally,
their WireGuard public key and underlay endpoint, schedules the switch of a node to its
next WireGuard key, keeps the
Ed25519 grant keys and the ledger of cross-site bindings, and serves the node
control plane as plain HTTP on its WireGuard tunnel address. Nodes report the RTT of
their channels with each heartbeat; a binding between two NAT nodes gets the transit
node of each generation by those reports. A caller is
identified by its source address; nothing in the request can claim another node.

The authority also records each generation it issues, takes the leg records that the
nodes report, and joins the owner end's and the card device end's record of each
generation (NL-40).
"""

from datetime import datetime, timezone
from ipaddress import IPv4Address, ip_address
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
from goipcore import node_wireguard
from goipcore.node_link import RouteDescriptor, SourceKind
from goipcore.node_wireguard import encode_key as encoded_key, valid_endpoint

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
# The keepalive toward a peer with an endpoint, below common NAT timeouts (as the agent).
KEEPALIVE_SECONDS = 25
# A WireGuard key switch is scheduled at least this far ahead, so that every holder of the
# node's key reads it from the peer list in time, and at most this far (NL-12).
KEY_SWITCH_NOTICE_SECONDS = 300
KEY_SWITCH_HORIZON_SECONDS = 30 * 86400
WRAP_CONTEXT = b'OpenGoIP Node Link grant key\x00'
# Leg records in one report (NL-27): at most this many, each a JSON object of a few hundred bytes.
LEG_REPORTS = 32
LEG_ROLES = ('owner', 'card')
LEG_CLOSED_BY = ('local', 'remote', 'channel', 'restart')
LEG_DELIVERY = ('reported', 'unknown')
LEG_PATH = ('rtt_us', 'rttvar_us', 'samples', 'lost')
LEG_FIELDS = frozenset({'role', 'epoch', 'route_id', 'generation', 'peer_node', 'delivery', 'opened_at', 'live_at',
                        'closed_at', 'closed_by', 'close_reason', 'bank_lost', 'exchange_open', 'observed', 'path'})
# A reported time this far from the authority's clock is refused as wrong.
LEG_CLOCK_SKEW_SECONDS = 400 * 86400
LEG_JOIN_LIMIT = 100
# Routes in one page of the administrators' list.
ROUTE_LIST_LIMIT = 50
ROUTE_LIST_MAX = 100
ROUTE_STATES = ('active', 'released')
# The join keeps a generation this long after its last grant ended and its ends' records were
# last reported closed, as long as a node keeps its own leg records (NL-40).
LEG_RETENTION_DAYS = 30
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
        return node_wireguard.parse_key(value)
    except ValueError:
        raise AuthorityError(400, 'Expected a WireGuard public key: 32 bytes in base64') from None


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


def wireguard_peers(db, now):
    """The authority host's peers file (`node_wireguard`): a `[Peer]` section for every
    enrolled node with a WireGuard key, with the key in force at `now`. Root applies it with
    `opengoip-wg apply`, as on every node."""
    switch_keys(db, now)
    rows = db.execute('SELECT node_id, host(tunnel_address) AS address, wg_public_key, wg_endpoint '
                      'FROM node_link_nodes WHERE wg_public_key IS NOT NULL ORDER BY tunnel_address').fetchall()
    peers = [node_wireguard.Peer(item['node_id'], IPv4Address(item['address']), bytes(item['wg_public_key']),
                                 item['wg_endpoint']) for item in rows]
    return node_wireguard.render(None, peers, nat=False), len(peers)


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
        # The earlier processes' legs ended with them, their outcome unknown (NL-40); a
        # close the node reports later replaces this one.
        db.execute("UPDATE node_link_leg_reports SET closed_at = ?, closed_by = 'restart', "
                   "close_reason = 'node_restarted', exchange_open = NULL, reported_at = ? "
                   'WHERE node_id = ? AND epoch < ? AND closed_at IS NULL',
                   (moment(now), moment(now), row['node_id'], epoch))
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
        # The authority's record of the generation, for the join of its legs (NL-40).
        db.execute('INSERT INTO node_link_generations(route_id, generation, gateway_epoch, transit_node, issued_at, '
                   'not_after) VALUES (?, ?, ?, ?, ?, ?)',
                   (route_id, generation, node_row['epoch'], transit, moment(reply['issued_at']),
                    moment(reply['not_after'])))
    return reply


def renew_grant(db, settings, address, route_id, body, now):
    with db.write_transaction():
        node_row = node_at(db, address)
        current_epoch(node_row, body)
        generation = u32(body.get('generation'), 'generation')
        row = owned_binding(db, node_row, route_id)
        if row['generation'] != generation:
            raise AuthorityError(409, f'Generation {generation} is not the current generation of route {route_id}')
        reply = granted(db, settings, row, generation, now)
        db.execute('UPDATE node_link_generations SET not_after = ?, renewals = renewals + 1 '
                   'WHERE route_id = ? AND generation = ?', (moment(reply['not_after']), route_id, generation))
        return reply


# Leg records (NL-27, NL-40).

def leg_time(item, key, now, *, required=False):
    value = item.get(key)
    if value is None and not required:
        return None
    if not isinstance(value, (int, float)) or isinstance(value, bool) or value != value:
        raise AuthorityError(400, f'`{key}` must be Unix seconds')
    if abs(value - now) > LEG_CLOCK_SKEW_SECONDS:
        raise AuthorityError(400, f'`{key}` is too far from the authority\'s clock')
    return moment(value)


def leg_choice(item, key, choices):
    value = item.get(key)
    if value is not None and value not in choices:
        raise AuthorityError(400, f'`{key}` must be null or one of {", ".join(choices)}')
    return value


def leg_flag(item, key):
    value = item.get(key)
    if value is not None and not isinstance(value, bool):
        raise AuthorityError(400, f'`{key}` must be null or a boolean')
    return value


def leg_record(item, now):
    """One reported leg record, checked for its form."""
    if not isinstance(item, dict) or not set(item) <= LEG_FIELDS or not {'role', 'epoch', 'route_id', 'generation',
                                                                        'peer_node', 'opened_at'} <= set(item):
        raise AuthorityError(400, 'Each leg is an object with the fields of NL-27')
    role = item['role']
    if role not in LEG_ROLES:
        raise AuthorityError(400, '`role` must be owner or card')
    route_id = item['route_id']
    if not isinstance(route_id, int) or isinstance(route_id, bool) or not 0 < route_id < 2 ** 63:
        raise AuthorityError(400, '`route_id` must be a route id')
    if not isinstance(item['peer_node'], str):
        raise AuthorityError(400, '`peer_node` must be a node UUID')
    closed_by, reason = leg_choice(item, 'closed_by', LEG_CLOSED_BY), item.get('close_reason')
    closed_at = leg_time(item, 'closed_at', now)
    if (closed_at is None) != (closed_by is None) or (closed_by is None) != (reason is None):
        raise AuthorityError(400, '`closed_at`, `closed_by` and `close_reason` come together')
    if reason is not None and (not isinstance(reason, str) or not NAME.fullmatch(reason)):
        raise AuthorityError(400, '`close_reason` must be a name of 1 to 64 letters, digits, `.`, `_` or `-`')
    observed = item.get('observed', '')
    if not isinstance(observed, str) or len(observed) > 256 or not observed.isascii() or not observed.isprintable():
        raise AuthorityError(400, '`observed` must be printable text of at most 256 characters')
    bank_lost = leg_flag(item, 'bank_lost')
    if role == 'card' and bank_lost is not None:
        raise AuthorityError(400, 'Only the owner end reports `bank_lost`')
    path = item.get('path')
    if path is not None:
        if not isinstance(path, dict) or set(path) != set(LEG_PATH) or not all(
                isinstance(path[key], int) and not isinstance(path[key], bool) and 0 <= path[key] < 2 ** 62
                for key in LEG_PATH):
            raise AuthorityError(400, '`path` must be null or {rtt_us, rttvar_us, samples, lost}')
        if role != 'owner' or path['samples'] >= 2 ** 31 or path['lost'] >= 2 ** 31:
            raise AuthorityError(400, 'Only the owner end reports a path, with at most 2^31 samples')
    return {
        'role': role, 'epoch': u32(item['epoch'], 'epoch'), 'route_id': route_id,
        'generation': u32(item['generation'], 'generation'), 'peer_node': node_uuid(item['peer_node']),
        'delivery': leg_choice(item, 'delivery', LEG_DELIVERY), 'opened_at': leg_time(item, 'opened_at', now,
                                                                                       required=True),
        'live_at': leg_time(item, 'live_at', now), 'closed_at': closed_at, 'closed_by': closed_by,
        'close_reason': reason, 'bank_lost': bank_lost, 'exchange_open': leg_flag(item, 'exchange_open'),
        'observed': observed, 'path': path,
    }


def leg_refusal(db, node_row, record):
    """Why the authority does not take a well-formed record from this node, or None."""
    binding = db.execute('SELECT gateway_node, sim_node, generation FROM node_link_bindings WHERE route_id = ?',
                         (record['route_id'],)).fetchone()
    if binding is None:
        return f'Route {record["route_id"]} is not a binding'
    end = binding['gateway_node'] if record['role'] == 'owner' else binding['sim_node']
    if end != node_row['node_id']:
        return f'This node is not the {record["role"]} end of route {record["route_id"]}'
    if record['generation'] > binding['generation']:
        return f'Generation {record["generation"]} of route {record["route_id"]} was not issued'
    if record['epoch'] > node_row['epoch']:
        return f'Epoch {record["epoch"]} is newer than the registered epoch'
    return None


# A reported record keeps its first close (NL-40). A close by `restart` only presumes the
# leg's end: a close of another kind that the node reports later replaces it.
LEG_CLOSE_TAKEN = ("(r.closed_at IS NULL OR (r.closed_by = 'restart' AND EXCLUDED.closed_by IS NOT NULL "
                   "AND EXCLUDED.closed_by <> 'restart'))")
LEG_CLOSE_FIELDS = ('closed_at', 'closed_by', 'close_reason', 'bank_lost', 'exchange_open', 'observed', 'path_rtt_us',
                    'path_rttvar_us', 'path_samples', 'path_lost')
LEG_CLOSE_MERGE = ', '.join(f'{name} = CASE WHEN {LEG_CLOSE_TAKEN} THEN EXCLUDED.{name} ELSE r.{name} END'
                            for name in LEG_CLOSE_FIELDS)


def report_legs(db, node, address, body, now):
    """A node's leg records (NL-27): each one taken, or refused with its reason, so that one
    bad record does not hold back the others. A record keeps the first close it reports,
    unless that was a presumed `restart`; a later report only fills what it lacked."""
    items = body.get('legs')
    if not isinstance(items, list) or not items or len(items) > LEG_REPORTS:
        raise AuthorityError(400, f'`legs` is a list of 1 to {LEG_REPORTS} leg records')
    records, refused = [], []
    for index, item in enumerate(items):
        try:
            records.append((index, leg_record(item, now)))
        except AuthorityError as error:
            refused.append({'index': index, 'error': error.message})
    with db.write_transaction():
        node_row = caller(db, node, address)
        current_epoch(node_row, body)
        for index, record in records:
            reason = leg_refusal(db, node_row, record)
            if reason is not None:
                refused.append({'index': index, 'error': reason})
                continue
            path = record['path'] or {}
            db.execute(
                'INSERT INTO node_link_leg_reports AS r (node_id, role, epoch, route_id, generation, peer_node, '
                'delivery, opened_at, live_at, closed_at, closed_by, close_reason, bank_lost, exchange_open, '
                'observed, path_rtt_us, path_rttvar_us, path_samples, path_lost, reported_at) '
                'VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) '
                'ON CONFLICT (node_id, role, epoch, route_id, generation) DO UPDATE SET '
                'delivery = COALESCE(r.delivery, EXCLUDED.delivery), live_at = COALESCE(r.live_at, EXCLUDED.live_at), '
                f'{LEG_CLOSE_MERGE}, '
                'reported_at = EXCLUDED.reported_at',
                (node_row['node_id'], record['role'], record['epoch'], record['route_id'], record['generation'],
                 record['peer_node'], record['delivery'], record['opened_at'], record['live_at'], record['closed_at'],
                 record['closed_by'], record['close_reason'], record['bank_lost'], record['exchange_open'],
                 record['observed'], path.get('rtt_us'), path.get('rttvar_us'), path.get('samples'), path.get('lost'),
                 moment(now)))
    refused.sort(key=lambda item: item['index'])
    return {'accepted': len(items) - len(refused), 'refused': refused}


REPORT_COLUMNS = ('node_id::text AS node, epoch, peer_node::text AS peer_node, delivery, opened_at, live_at, '
                  'closed_at, closed_by, close_reason, bank_lost, exchange_open, observed, path_rtt_us, '
                  'path_rttvar_us, path_samples, path_lost, reported_at')


def timestamp(value):
    return None if value is None else value.isoformat()


def report_view(row):
    if row is None:
        return None
    view = {key: row[key] for key in ('node', 'epoch', 'peer_node', 'delivery', 'closed_by', 'close_reason',
                                      'bank_lost', 'exchange_open', 'observed')}
    view.update({key: timestamp(row[key]) for key in ('opened_at', 'live_at', 'closed_at', 'reported_at')})
    view['path'] = None if row['path_samples'] is None else {key: row['path_' + key] for key in LEG_PATH}
    return view


def findings(issued, owner, card):
    """What the join of one generation shows (NL-40)."""
    found = []
    if owner is None:
        if issued is not None:
            found.append('owner_not_reported')
    elif owner['live_at'] is not None and card is None:
        # The owner had the card device end's OPEN_ACK, so that end held the leg.
        found.append('card_not_reported')
    ends = [end for end in (owner, card) if end is not None]
    if any(end['closed_at'] is None for end in ends):
        found.append('open')
    if any(end['exchange_open'] or end['closed_by'] == 'restart' for end in ends):
        found.append('outcome_unknown')
    return found


def joined_generations(db, route_id, limit):
    """Newest first, the generations of `route_id` that the authority issued or that an end
    reported, each joined with the leg records of its owner end and its card device end (NL-40)."""
    numbers = [row['generation'] for row in db.execute(
        'SELECT generation FROM node_link_generations WHERE route_id = ? UNION '
        'SELECT generation FROM node_link_leg_reports WHERE route_id = ? ORDER BY generation DESC LIMIT ?',
        (route_id, route_id, limit)).fetchall()]
    issued = {row['generation']: row for row in db.execute(
        'SELECT generation, gateway_epoch, transit_node::text AS transit_node, issued_at, not_after, renewals '
        'FROM node_link_generations WHERE route_id = ? AND generation = ANY(?)', (route_id, numbers)).fetchall()}
    reports = {}
    # The latest epoch's record of each role, should an end have reported a generation twice.
    for row in db.execute(f'SELECT generation, role, {REPORT_COLUMNS} FROM node_link_leg_reports '
                          'WHERE route_id = ? AND generation = ANY(?) ORDER BY epoch', (route_id, numbers)).fetchall():
        reports[(row['generation'], row['role'])] = report_view(row)
    generations = []
    for number in numbers:
        row = issued.get(number)
        owner, card = reports.get((number, 'owner')), reports.get((number, 'card'))
        generations.append({
            'generation': number,
            'issued': None if row is None else {
                'gateway_epoch': row['gateway_epoch'], 'transit_node': row['transit_node'],
                'issued_at': timestamp(row['issued_at']), 'not_after': timestamp(row['not_after']),
                'renewals': row['renewals']},
            'owner': owner, 'card': card, 'findings': findings(row, owner, card),
        })
    return generations


def route_legs(db, route_id, *, limit=LEG_JOIN_LIMIT):
    """The binding of `route_id` and, newest first, its generations joined with the leg
    records of its owner end and its card device end (NL-40)."""
    binding = db.execute('SELECT route_id, name, gateway_node, sim_node, generation, released_at '
                         'FROM node_link_bindings WHERE route_id = ?', (route_id,)).fetchone()
    if binding is None:
        raise AuthorityError(404, f'Route {route_id} is not a binding')
    generations = joined_generations(db, route_id, limit)
    return {'route_id': binding['route_id'], 'name': binding['name'], 'gateway_node': str(binding['gateway_node']),
            'sim_node': str(binding['sim_node']), 'generation': binding['generation'],
            'released_at': timestamp(binding['released_at']), 'generations': generations}


def prune(db, now):
    """Remove each generation whose last grant ended, and whose ends' records were all closed
    and last reported, more than `LEG_RETENTION_DAYS` ago on this clock: its issue record and
    both ends' records together, so the join never shows half of one (NL-40). A generation
    with an open record stays until its node reports the close or registers again."""
    cutoff = moment(now - LEG_RETENTION_DAYS * 86400)
    with db.write_transaction():
        row = db.execute(
            'WITH ended AS ('
            'SELECT route_id, generation FROM node_link_generations WHERE not_after < ? '
            'UNION SELECT route_id, generation FROM node_link_leg_reports '
            'EXCEPT SELECT route_id, generation FROM node_link_generations WHERE not_after >= ? '
            'EXCEPT SELECT route_id, generation FROM node_link_leg_reports '
            'WHERE closed_at IS NULL OR reported_at >= ?), '
            'reports AS (DELETE FROM node_link_leg_reports r USING ended e '
            'WHERE r.route_id = e.route_id AND r.generation = e.generation RETURNING 1), '
            'issued AS (DELETE FROM node_link_generations g USING ended e '
            'WHERE g.route_id = e.route_id AND g.generation = e.generation RETURNING 1) '
            'SELECT (SELECT count(*) FROM ended) AS generations, (SELECT count(*) FROM reports) AS reports, '
            '(SELECT count(*) FROM issued) AS issued', (cutoff, cutoff, cutoff)).fetchone()
    return {key: row[key] for key in ('generations', 'reports', 'issued')}


def prune_legs(settings, *, clock=time.time):
    """The authority's part of the daily `prune-device-connections`."""
    with Connection(settings) as db:
        return prune(db, clock())


def routes(db, *, state=None, limit=ROUTE_LIST_LIMIT, offset=0):
    """The authority's bindings, the unreleased first and then the newest, each with both
    ends' node state and the join of its newest generation (NL-40)."""
    where = {None: '', 'active': 'WHERE b.released_at IS NULL', 'released': 'WHERE b.released_at IS NOT NULL'}[state]
    total = db.execute(f'SELECT count(*) AS total FROM node_link_bindings b {where}').fetchone()['total']
    rows = db.execute(
        'SELECT b.route_id, b.name, b.gateway_node::text AS gateway_node, b.gateway_wire_id, '
        'b.sim_node::text AS sim_node, b.sim_wire_id, b.transit_node::text AS transit_node, b.generation, '
        'b.released_at, b.created_at, g.epoch AS gateway_epoch, g.heartbeat_at AS gateway_heartbeat_at, '
        's.epoch AS sim_epoch, s.heartbeat_at AS sim_heartbeat_at FROM node_link_bindings b '
        'JOIN node_link_nodes g ON g.node_id = b.gateway_node JOIN node_link_nodes s ON s.node_id = b.sim_node '
        f'{where} ORDER BY b.released_at IS NOT NULL, b.route_id DESC LIMIT ? OFFSET ?', (limit, offset)).fetchall()
    items = []
    for row in rows:
        latest = joined_generations(db, row['route_id'], 1)
        items.append({
            'route_id': row['route_id'], 'name': row['name'],
            'gateway': {'node': row['gateway_node'], 'wire_id': row['gateway_wire_id'], 'epoch': row['gateway_epoch'],
                        'heartbeat_at': timestamp(row['gateway_heartbeat_at'])},
            'sim': {'node': row['sim_node'], 'wire_id': row['sim_wire_id'], 'epoch': row['sim_epoch'],
                    'heartbeat_at': timestamp(row['sim_heartbeat_at'])},
            'transit_node': row['transit_node'], 'generation': row['generation'],
            'released_at': timestamp(row['released_at']), 'created_at': timestamp(row['created_at']),
            'latest': latest[0] if latest else None,
        })
    return {'items': items, 'total': total, 'limit': limit, 'offset': offset}


def read_routes(db, user, query):
    """`GET /api/v1/node-link-routes` for administrators at the authority's host."""
    from portal.resources import APIError

    if user['role'] != 'admin':
        raise APIError(403, 'Administrator permissions are required')
    state = query.get('state') or None
    if state not in (None, *ROUTE_STATES):
        raise APIError(422, 'Select active or released routes')

    def number(name, default, low, high):
        value = query.get(name, str(default))
        if not value.isascii() or not value.isdigit() or not low <= int(value) <= high:
            raise APIError(422, f'`{name}` is {low} to {high}')
        return int(value)

    return routes(db, state=state, limit=number('limit', ROUTE_LIST_LIMIT, 1, ROUTE_LIST_MAX),
                  offset=number('offset', 0, 0, 2 ** 31 - 1))


def read_route_legs(db, user, route, query):
    """`GET /api/v1/node-link-routes/{route}` for administrators at the authority's host."""
    from portal.resources import APIError

    if user['role'] != 'admin':
        raise APIError(403, 'Administrator permissions are required')
    limit = query.get('limit', str(LEG_JOIN_LIMIT))
    if not limit.isascii() or not limit.isdigit() or not 1 <= int(limit) <= LEG_JOIN_LIMIT:
        raise APIError(422, f'`limit` is 1 to {LEG_JOIN_LIMIT}')
    try:
        return route_legs(db, route_number(route), limit=int(limit))
    except AuthorityError as error:
        raise APIError(404, error.message) from None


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
            if path[0] == 'nodes' and path[2] == 'legs':
                return report_legs(db, path[1], address, body, now)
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
        Route(PREFIX + '/nodes/{key}/legs', endpoint(('nodes', 'legs'), body=True), methods=['POST']),
        Route(PREFIX + '/grant-keys', endpoint(('grant-keys', None), body=False), methods=['GET']),
        Route(PREFIX + '/bindings/{key}/open', endpoint(('bindings', 'open'), body=True), methods=['POST']),
        Route(PREFIX + '/bindings/{key}/grant', endpoint(('bindings', 'grant'), body=True), methods=['POST']),
    ]

    async def refused(request, exc):
        status = getattr(exc, 'status_code', 404)
        return reply({'error': 'Method not allowed' if status == 405 else 'Not found'}, status)

    return Starlette(routes=routes, exception_handlers={404: refused, 405: refused})
