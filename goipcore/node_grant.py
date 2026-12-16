"""Signed Node Link route grants (NODE_LINK_PROTOCOL_SPEC_EN.md NL-17, NL-18).

A grant is 102 bytes. Its Ed25519 signature covers a context text, the route
descriptor of the OPEN and the grant bytes before the signature, so a grant is
valid only for the exact route it was issued for.
"""

from dataclasses import dataclass
from hashlib import sha256
import struct

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from .node_link import Direction, RouteDescriptor


VERSION = 1
BODY = struct.Struct('<B8sQIqqB')
SIGNATURE_SIZE = 64
SIZE = BODY.size + SIGNATURE_SIZE
CONTEXT = b'OpenGoIP Node Link grant 1\x00'
GHSFVT_LONG = 0x01
REQUIRE_BANK_ATR = 0x02
# The grant is for a line leg (NL-31): its OPEN goes toward the line, to the gateway node.
LINE_LEG = 0x04
KNOWN_FLAGS = GHSFVT_LONG | REQUIRE_BANK_ATR | LINE_LEG
CLOCK_SKEW_SECONDS = 300
MAX_GENERATION = 0xFFFFFFFF
MAX_ROUTE_ID = 0xFFFFFFFFFFFFFFFF


class GrantError(ValueError):
    """A grant that a node must refuse; `reason` names the failed check."""

    def __init__(self, reason):
        super().__init__(reason)
        self.reason = reason


def public_bytes(key: Ed25519PublicKey) -> bytes:
    return key.public_bytes(Encoding.Raw, PublicFormat.Raw)


def key_id(public_key: bytes) -> bytes:
    if len(public_key) != 32:
        raise ValueError('An Ed25519 public key has 32 bytes')
    return sha256(public_key).digest()[:8]


@dataclass(frozen=True)
class PublishedKey:
    key_id: bytes
    public_key: bytes
    not_before: int
    not_after: int

    def __post_init__(self):
        if key_id(self.public_key) != self.key_id:
            raise ValueError('The key id does not match the public key')
        if not self.not_before < self.not_after:
            raise ValueError('A key window ends after it starts')


@dataclass(frozen=True)
class Grant:
    key_id: bytes
    route_id: int
    generation: int
    issued_at: int
    not_after: int
    flags: int
    signature: bytes = b''

    @property
    def ghsfvt_long(self):
        return bool(self.flags & GHSFVT_LONG)

    @property
    def require_bank_atr(self):
        return bool(self.flags & REQUIRE_BANK_ATR)

    @property
    def line_leg(self):
        return bool(self.flags & LINE_LEG)

    def body(self):
        return BODY.pack(VERSION, self.key_id, self.route_id, self.generation, self.issued_at,
                         self.not_after, self.flags)

    def encode(self):
        if len(self.signature) != SIGNATURE_SIZE:
            raise ValueError('The grant is not signed')
        return self.body() + self.signature

    @classmethod
    def decode(cls, raw):
        raw = bytes(raw)
        if len(raw) != SIZE:
            raise GrantError('size')
        version, ident, route_id, generation, issued_at, not_after, flags = BODY.unpack(raw[:BODY.size])
        if version != VERSION:
            raise GrantError('version')
        if flags & ~KNOWN_FLAGS:
            raise GrantError('flags')
        return cls(ident, route_id, generation, issued_at, not_after, flags, raw[BODY.size:])


def signed_message(descriptor: RouteDescriptor, body: bytes) -> bytes:
    return CONTEXT + descriptor.encode() + body


def sign(private_key: Ed25519PrivateKey, descriptor: RouteDescriptor, *, route_id, generation, issued_at,
         not_after, ghsfvt_long=False, require_bank_atr=False, line_leg=False) -> bytes:
    if not 0 < route_id <= MAX_ROUTE_ID or not 0 < generation <= MAX_GENERATION:
        raise ValueError('A grant needs a route id and a generation in range')
    if not issued_at < not_after:
        raise ValueError('A grant expires after it is issued')
    flags = ((GHSFVT_LONG if ghsfvt_long else 0) | (REQUIRE_BANK_ATR if require_bank_atr else 0)
             | (LINE_LEG if line_leg else 0))
    grant = Grant(key_id(public_bytes(private_key.public_key())), route_id, generation, issued_at, not_after, flags)
    body = grant.body()
    return body + private_key.sign(signed_message(descriptor, body))


def verify(raw, descriptor: RouteDescriptor, *, route_id, generation, keys, receiver, now,
           toward=Direction.CARD) -> Grant:
    """Check a grant as the receiving node does (NL-17); return it or raise GrantError.
    `toward` is the direction of the OPEN: a grant for a card leg holds only toward the card,
    with the SIM node as device end; a line leg's grant only toward the line, with the
    gateway node as device end (NL-31)."""
    grant = Grant.decode(raw)
    key = next((key for key in keys if key.key_id == grant.key_id), None)
    if key is None:
        raise GrantError('unknown_key')
    if not key.not_before <= grant.issued_at < key.not_after:
        raise GrantError('key_window')
    try:
        Ed25519PublicKey.from_public_bytes(key.public_key).verify(grant.signature,
                                                                  signed_message(descriptor, raw[:BODY.size]))
    except InvalidSignature:
        raise GrantError('signature') from None
    if grant.route_id != route_id or grant.generation != generation:
        raise GrantError('route')
    if grant.issued_at > now + CLOCK_SKEW_SECONDS:
        raise GrantError('not_yet_valid')
    if grant.not_after <= now:
        raise GrantError('expired')
    line = Direction(toward) == Direction.LINE
    if grant.line_leg != line:
        raise GrantError('leg')
    if receiver not in (descriptor.gateway_node if line else descriptor.sim_node, descriptor.transit_node):
        raise GrantError('receiver')
    return grant
