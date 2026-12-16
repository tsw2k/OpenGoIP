"""Node Link envelope codec and route endpoint state.

Implements NODE_LINK_PROTOCOL_SPEC_EN.md revision 0.2 for envelopes and route
endpoints. Inner device frames travel verbatim: they are validated with the
existing SignedFrame and ControlFrame decoders and no inner byte is changed.
A grant is carried here as opaque bytes; `node_grant` signs and checks it.
`TransitTable` holds a transit node's forwarding entries (NL-10). The channel,
plain TCP inside WireGuard with the HELLO exchange of NL-38, is
`goipcontrol.node_link_channel`.
"""

from collections import deque
from dataclasses import dataclass, field, replace
from enum import IntEnum
import struct
from uuid import UUID

from . import sim_transport as wire


NODE_LINK_MAGIC = 0x314B4C4E  # b'NLK1' on the wire
VERSION = 1
HEADER = struct.Struct('<IBBBBQIIII')
MAX_PAYLOAD = 2 * wire.MAX_FRAME
MAX_HOPS = 1
MAX_GRANT = 1024
MAX_TEXT = 256
NONCE_BYTES = 16
U32 = 0xFFFFFFFF
U64 = 0xFFFFFFFFFFFFFFFF


class Type(IntEnum):
    HELLO = 1
    HELLO_ACK = 2
    OPEN = 3
    OPEN_ACK = 4
    FRAME = 5
    CONTROL = 6
    DELIVERED = 7
    GRANT = 8
    PING = 9
    PONG = 10
    CLOSE = 11
    ERROR = 12


class Direction(IntEnum):
    LINE = 0  # toward the gateway node, which owns the line and the route
    CARD = 1  # toward the SIM node, which owns the card endpoint


class CloseReason(IntEnum):
    NORMAL = 1
    REBIND = 2
    GRANT_EXPIRED = 3
    GRANT_REVOKED = 4
    POLICY_REVOKED = 5
    PATH_DEGRADED = 6
    LINE_LOST = 7
    CARD_LOST = 8
    DUPLICATE_CHANNEL = 9
    PEER_RESTARTED = 10


class ErrorCode(IntEnum):
    UNKNOWN_ROUTE = 1
    STALE_GENERATION = 2
    STALE_EPOCH = 3
    ROLE_MISMATCH = 4
    GRANT_INVALID = 5
    GRANT_EXPIRED = 6
    UNSUPPORTED_VERSION = 7
    OVERLOAD = 8
    MALFORMED = 9
    SEQUENCE_GAP = 10


class SourceKind(IntEnum):
    BANK = 1
    PCSC = 2
    SOFTSIM = 3


class Reachability(IntEnum):
    NAT = 0
    PUBLIC = 1


class DeliveryMode(IntEnum):
    UNKNOWN = 0   # the card side cannot observe device TCP acknowledgement
    REPORTED = 1  # DELIVERED carries the acknowledged inner-byte prefix


CHANNEL_TYPES = frozenset({Type.HELLO, Type.HELLO_ACK})
ROUTE_TYPES = frozenset({Type.OPEN, Type.OPEN_ACK, Type.FRAME, Type.CONTROL, Type.DELIVERED, Type.GRANT})
SEQUENCED_TYPES = frozenset({Type.FRAME, Type.CONTROL})
# The role of the device frames that the endpoint on each side sends.
SENDER_ROLE = {Direction.LINE: wire.MODULE, Direction.CARD: wire.BANK}

HELLO = struct.Struct('<16sBBBI16s')
HELLO_ACK = struct.Struct('<BI16s')
DESCRIPTOR = struct.Struct('<16s16sI16s16sIB16s')
DELIVERED = struct.Struct('<BQ')
TIMESTAMP = struct.Struct('<Q')
OPEN_ACK = struct.Struct('<B')
REASON = struct.Struct('<H')
FIXED_PAYLOADS = {Type.HELLO: HELLO.size, Type.HELLO_ACK: HELLO_ACK.size, Type.OPEN_ACK: OPEN_ACK.size,
                  Type.DELIVERED: DELIVERED.size, Type.PING: TIMESTAMP.size, Type.PONG: TIMESTAMP.size}


class NodeLinkError(ValueError):
    """A protocol violation. Channel scope closes the channel; route scope fails one route."""

    def __init__(self, code, message, *, route=False):
        super().__init__(message)
        self.code = ErrorCode(code)
        self.route = route


def malformed(message, *, route=False):
    return NodeLinkError(ErrorCode.MALFORMED, message, route=route)


def parse(decoder, raw):
    try:
        return decoder(raw)
    except ValueError as error:
        raise malformed(f'Invalid inner device frame: {error}', route=True) from None


def check_header(magic, version, length):
    if magic != NODE_LINK_MAGIC:
        raise malformed('Invalid Node Link namespace')
    if version != VERSION:
        raise NodeLinkError(ErrorCode.UNSUPPORTED_VERSION, 'Unsupported Node Link version')
    if length > MAX_PAYLOAD:
        raise malformed('Envelope payload is too long')


def reason_payload(code, text=''):
    data = text.encode('utf-8')
    if len(data) > MAX_TEXT:
        raise malformed('Reason text is too long')
    return REASON.pack(code) + data


@dataclass(frozen=True)
class Envelope:
    type: Type
    route_id: int = 0
    generation: int = 0
    epoch: int = 0
    seq: int = 0
    direction: Direction = Direction.LINE
    hops: int = 0
    payload: bytes = field(default=b'', repr=False)

    def __post_init__(self):
        try:
            object.__setattr__(self, 'type', Type(self.type))
            object.__setattr__(self, 'direction', Direction(self.direction))
        except ValueError:
            raise malformed('Unknown envelope type or direction') from None
        for value, limit in ((self.route_id, U64), (self.generation, U32), (self.epoch, U32), (self.seq, U32)):
            if type(value) is not int or not 0 <= value <= limit:
                raise malformed('Envelope field is out of range')
        if type(self.hops) is not int or not 0 <= self.hops <= MAX_HOPS:
            raise malformed('Envelope hop count is out of range')
        if type(self.payload) is not bytes or len(self.payload) > MAX_PAYLOAD:
            raise malformed('Envelope payload is too long')
        if self.type in CHANNEL_TYPES and (self.route_id or self.generation or self.epoch):
            raise malformed('A channel envelope carries no route')
        if self.type in ROUTE_TYPES and not self.route_id:
            raise malformed('A route envelope needs a route')
        if self.route_id and not (self.generation and self.epoch):
            raise malformed('A route envelope needs a generation and an epoch')
        if not self.route_id and (self.generation or self.hops):
            raise malformed('A channel envelope is not forwarded')
        if (self.type in SEQUENCED_TYPES) != (self.seq > 0):
            raise malformed('Only FRAME and CONTROL carry a sequence number')
        self.check_payload()

    def check_payload(self):
        size = len(self.payload)
        expected = FIXED_PAYLOADS.get(self.type)
        if expected is not None and size != expected:
            raise malformed('Envelope payload has the wrong size')
        if self.type == Type.OPEN and not DESCRIPTOR.size < size <= DESCRIPTOR.size + MAX_GRANT:
            raise malformed('OPEN needs a route descriptor and a grant')
        if self.type == Type.GRANT and not 0 < size <= MAX_GRANT:
            raise malformed('GRANT needs a grant')
        if self.type == Type.FRAME and not 32 <= size <= wire.MAX_FRAME:
            raise malformed('FRAME needs one signed device frame')
        if self.type == Type.CONTROL and size != 12:
            raise malformed('CONTROL needs one server control frame')
        if self.type in (Type.CLOSE, Type.ERROR):
            read_reason(self)

    def encode(self):
        return HEADER.pack(NODE_LINK_MAGIC, VERSION, self.type, self.direction, self.hops, self.route_id,
                           self.generation, self.epoch, self.seq, len(self.payload)) + self.payload

    @classmethod
    def decode(cls, raw):
        if len(raw) < HEADER.size:
            raise malformed('Envelope is shorter than its header')
        magic, version, kind, flags, hops, route_id, generation, epoch, seq, length = HEADER.unpack_from(raw)
        check_header(magic, version, length)
        if length != len(raw) - HEADER.size:
            raise malformed('Envelope length does not match its payload')
        if flags not in (0, 1):
            raise malformed('Unknown envelope flags')
        return cls(kind, route_id, generation, epoch, seq, flags, hops, bytes(raw[HEADER.size:]))

    def forwarded(self):
        """The envelope as a transit node sends it on. More than MAX_HOPS is rejected."""
        if not self.route_id:
            raise malformed('A channel envelope is not forwarded')
        return replace(self, hops=self.hops + 1)


class EnvelopeReader:
    """Split a channel byte stream into envelopes. Receive boundaries are not envelope boundaries."""

    def __init__(self):
        self.buffer = bytearray()

    def feed(self, data):
        self.buffer.extend(data)
        envelopes = []
        while len(self.buffer) >= HEADER.size:
            magic, version, *_, length = HEADER.unpack_from(self.buffer)
            check_header(magic, version, length)
            end = HEADER.size + length
            if len(self.buffer) < end:
                break
            raw = bytes(self.buffer[:end])
            del self.buffer[:end]
            envelopes.append(Envelope.decode(raw))
        return envelopes


def nonce_bytes(value):
    if type(value) is not bytes or len(value) != NONCE_BYTES:
        raise malformed('A nonce has 16 bytes')
    return value


def hello(node, reachability, nonce, *, features=0):
    return Envelope(Type.HELLO, payload=HELLO.pack(node_uuid(node).bytes, Reachability(reachability),
                                                   VERSION, VERSION, features, nonce_bytes(nonce)))


def read_hello(envelope):
    if envelope.type != Type.HELLO:
        raise malformed('Not a HELLO envelope')
    node, reachability, low, high, features, nonce = HELLO.unpack(envelope.payload)
    try:
        reachability = Reachability(reachability)
    except ValueError:
        raise malformed('Unknown reachability') from None
    if not 1 <= low <= high:
        raise malformed('Invalid version range')
    return node_uuid(UUID(bytes=node)), reachability, (low, high), features, nonce


def hello_ack(version, nonce, *, features=0):
    return Envelope(Type.HELLO_ACK, payload=HELLO_ACK.pack(version, features, nonce_bytes(nonce)))


def read_hello_ack(envelope):
    if envelope.type != Type.HELLO_ACK:
        raise malformed('Not a HELLO_ACK envelope')
    version, features, nonce = HELLO_ACK.unpack(envelope.payload)
    if version != VERSION:
        raise NodeLinkError(ErrorCode.UNSUPPORTED_VERSION, 'Unsupported Node Link version')
    return version, features, nonce


def read_reason(envelope):
    if envelope.type not in (Type.CLOSE, Type.ERROR) or len(envelope.payload) < REASON.size:
        raise malformed('Not a CLOSE or ERROR envelope')
    code, = REASON.unpack_from(envelope.payload)
    text = envelope.payload[REASON.size:]
    if len(text) > MAX_TEXT:
        raise malformed('Reason text is too long')
    try:
        code = (CloseReason if envelope.type == Type.CLOSE else ErrorCode)(code)
        return code, text.decode('utf-8')
    except (ValueError, UnicodeDecodeError):
        raise malformed('Invalid reason') from None


def read_delivered(envelope):
    if envelope.type != Type.DELIVERED:
        raise malformed('Not a DELIVERED envelope')
    mode, offset = DELIVERED.unpack(envelope.payload)
    try:
        mode = DeliveryMode(mode)
    except ValueError:
        raise malformed('Unknown delivery mode', route=True) from None
    if mode == DeliveryMode.UNKNOWN and offset:
        raise malformed('An unknown delivery carries no offset', route=True)
    return mode, offset


def node_uuid(value):
    if not isinstance(value, UUID) or not value.int:
        raise malformed('A node or object identifier is a non-nil UUID', route=True)
    return value


@dataclass(frozen=True)
class RouteDescriptor:
    gateway_node: UUID
    gateway_line: UUID
    gateway_wire_id: int
    sim_node: UUID
    sim_source: UUID
    sim_wire_id: int
    source_kind: SourceKind
    transit_node: UUID | None = None

    def __post_init__(self):
        for value in (self.gateway_node, self.gateway_line, self.sim_node, self.sim_source):
            node_uuid(value)
        parse(wire.identifier, self.gateway_wire_id)
        parse(wire.identifier, self.sim_wire_id)
        try:
            object.__setattr__(self, 'source_kind', SourceKind(self.source_kind))
        except ValueError:
            raise malformed('Unknown SIM source kind', route=True) from None
        if self.gateway_node == self.sim_node:
            raise malformed('A cross-site route needs two different nodes', route=True)
        if self.transit_node is not None and node_uuid(self.transit_node) in (self.gateway_node, self.sim_node):
            raise malformed('The transit node is not an endpoint', route=True)

    def encode(self):
        transit = self.transit_node.bytes if self.transit_node is not None else bytes(16)
        return DESCRIPTOR.pack(self.gateway_node.bytes, self.gateway_line.bytes, self.gateway_wire_id,
                               self.sim_node.bytes, self.sim_source.bytes, self.sim_wire_id,
                               self.source_kind, transit)

    @classmethod
    def decode(cls, raw):
        if len(raw) != DESCRIPTOR.size:
            raise malformed('Invalid route descriptor size', route=True)
        gateway, line, gateway_wire, sim, source, sim_wire, kind, transit = DESCRIPTOR.unpack(raw)
        transit = UUID(bytes=transit) if any(transit) else None
        return cls(UUID(bytes=gateway), UUID(bytes=line), gateway_wire, UUID(bytes=sim), UUID(bytes=source),
                   sim_wire, kind, transit)


def read_open(envelope):
    if envelope.type != Type.OPEN:
        raise malformed('Not an OPEN envelope')
    return RouteDescriptor.decode(envelope.payload[:DESCRIPTOR.size]), envelope.payload[DESCRIPTOR.size:]


@dataclass(frozen=True)
class Outcome:
    """What the channel service does with one received route envelope.

    deliver: give `frame` (SignedFrame) to the local relay or device.
    control: give `frame` (ControlFrame) to the local card-side device.
    acknowledged: the card side confirmed device delivery through `value` inner bytes.
    grant: verify the renewed grant in `value` (bytes).
    rtt: `value` is the echoed monotonic timestamp of an earlier PING.
    drop: discard the envelope.
    close: the route is closed with `reason`.
    In every case, send `reply` when it is set.
    """
    action: str
    frame: object = None
    reply: Envelope | None = None
    reason: IntEnum | None = None
    value: object = None


class RouteEndpoint:
    """One end of one leg (NL-30). `side` is where the end sits on the device path: LINE at
    the line, CARD at the card; frames follow it (NL-14). `owner` says whether this end runs
    the route, which opens the leg, sends `CONTROL` and `GRANT` and takes `OPEN_ACK` and
    `DELIVERED`. An owner end at the line holds a card leg (placements (a) and (c)); an owner
    end at the card side of a line leg holds that leg toward a line device end (placement (b),
    NL-31). By default the end at the line is the owner."""

    def __init__(self, route_id, generation, epoch, side, *, peer_epoch=None, delivery=DeliveryMode.UNKNOWN,
                 owner=None):
        for value, limit in ((route_id, U64), (generation, U32), (epoch, U32)):
            if type(value) is not int or not 1 <= value <= limit:
                raise malformed('Route field is out of range', route=True)
        self.route_id = route_id
        self.generation = generation
        self.epoch = epoch
        self.side = Direction(side)
        self.owner = self.side == Direction.LINE if owner is None else bool(owner)
        self.peer_epoch = peer_epoch
        self.delivery = DeliveryMode(delivery)
        self.sent_seq = 0
        self.received_seq = 0
        self.bytes_written = 0
        self.bytes_received = 0
        self.acknowledged = 0
        self.reported = 0
        self.closed = None
        self.reported_errors = set()

    @property
    def outbound(self):
        return Direction.CARD if self.side == Direction.LINE else Direction.LINE

    @property
    def live(self):
        return self.closed is None and self.peer_epoch is not None

    def envelope(self, kind, payload=b'', *, seq=0):
        return Envelope(kind, self.route_id, self.generation, self.epoch, seq, self.outbound, 0, payload)

    def opened(self, envelope):
        """Record OPEN_ACK on the owner end."""
        if (not self.owner or self.peer_epoch is not None or self.closed is not None
                or envelope.type != Type.OPEN_ACK or envelope.direction != self.side
                or envelope.route_id != self.route_id or envelope.generation != self.generation):
            raise NodeLinkError(ErrorCode.ROLE_MISMATCH, 'Unexpected OPEN_ACK', route=True)
        try:
            self.delivery = DeliveryMode(OPEN_ACK.unpack(envelope.payload)[0])
        except ValueError:
            raise malformed('Unknown delivery mode', route=True) from None
        self.peer_epoch = envelope.epoch

    def send(self, *frames):
        """Return the envelopes for inner device frames. Every frame is checked before any is counted."""
        if not self.live:
            raise NodeLinkError(ErrorCode.UNKNOWN_ROUTE, 'The route is not live', route=True)
        prepared = []
        for raw in frames:
            raw = bytes(raw)
            if len(raw) == 12:
                if not self.owner:
                    raise NodeLinkError(ErrorCode.ROLE_MISMATCH, 'Only the route owner sends controls', route=True)
                parse(wire.ControlFrame.decode, raw)
                prepared.append((Type.CONTROL, raw))
            else:
                if parse(wire.SignedFrame.decode, raw).source_role != SENDER_ROLE[self.side]:
                    raise NodeLinkError(ErrorCode.ROLE_MISMATCH, 'The frame role does not match the route side',
                                        route=True)
                prepared.append((Type.FRAME, raw))
        if self.sent_seq + len(prepared) > U32:
            raise NodeLinkError(ErrorCode.OVERLOAD, 'The route sequence is exhausted', route=True)
        envelopes = []
        for kind, raw in prepared:
            self.sent_seq += 1
            self.bytes_written += len(raw)
            envelopes.append(self.envelope(kind, raw, seq=self.sent_seq))
        return envelopes

    def delivered(self, offset=None):
        """DELIVERED from a device end: `offset` inner bytes reached the device, or None if unknown."""
        if self.owner or not self.live:
            raise NodeLinkError(ErrorCode.ROLE_MISMATCH, 'Only a live device end reports delivery', route=True)
        if offset is None:
            return self.envelope(Type.DELIVERED, DELIVERED.pack(DeliveryMode.UNKNOWN, 0))
        if type(offset) is not int or not self.reported <= offset <= self.bytes_received:
            raise malformed('Delivered offset is out of range', route=True)
        self.reported = offset
        return self.envelope(Type.DELIVERED, DELIVERED.pack(DeliveryMode.REPORTED, offset))

    def acknowledged_through(self, end_offset):
        """Session.tcp_acknowledged semantics: True, False, or None when delivery is not observable."""
        if self.delivery == DeliveryMode.UNKNOWN:
            return None
        return self.acknowledged >= end_offset

    def ping(self, now_ns):
        return self.envelope(Type.PING, TIMESTAMP.pack(now_ns))

    def renew(self, grant):
        if not self.owner:
            raise NodeLinkError(ErrorCode.ROLE_MISMATCH, 'Only the route owner renews the grant', route=True)
        return self.envelope(Type.GRANT, bytes(grant))

    def close(self, reason):
        reason = CloseReason(reason)
        self.closed = reason
        return self.envelope(Type.CLOSE, reason_payload(reason))

    def receive(self, envelope):
        if envelope.route_id != self.route_id:
            raise ValueError('The channel service dispatched an envelope to the wrong route')
        if envelope.type in (Type.CLOSE, Type.ERROR):
            return self.receive_close(envelope)
        if self.closed is not None:
            return self.reject(ErrorCode.UNKNOWN_ROUTE)
        if envelope.generation < self.generation:
            return self.reject(ErrorCode.STALE_GENERATION)
        if envelope.generation > self.generation:
            return self.fault(CloseReason.REBIND)
        if envelope.type in (Type.OPEN, Type.OPEN_ACK) or self.peer_epoch is None:
            return self.violation(ErrorCode.MALFORMED)
        if envelope.epoch < self.peer_epoch:
            return self.reject(ErrorCode.STALE_EPOCH)
        if envelope.epoch > self.peer_epoch:
            return self.fault(CloseReason.PEER_RESTARTED)
        if envelope.direction != self.side:
            return self.reject(ErrorCode.ROLE_MISMATCH)
        if envelope.type in SEQUENCED_TYPES:
            return self.receive_frame(envelope)
        if envelope.type == Type.DELIVERED:
            return self.receive_delivered(envelope)
        if envelope.type == Type.GRANT:
            if self.owner:
                return self.reject(ErrorCode.ROLE_MISMATCH)
            return Outcome('grant', value=envelope.payload)
        if envelope.type == Type.PING:
            return Outcome('reply', reply=self.envelope(Type.PONG, envelope.payload))
        if envelope.type == Type.PONG:
            return Outcome('rtt', value=TIMESTAMP.unpack(envelope.payload)[0])
        return self.violation(ErrorCode.MALFORMED)

    def receive_close(self, envelope):
        # CLOSE and ERROR never get a reply, so two nodes cannot exchange errors without end.
        if self.closed is not None or envelope.generation < self.generation:
            return Outcome('drop')
        if self.peer_epoch is not None and envelope.epoch < self.peer_epoch:
            return Outcome('drop')
        reason, _ = read_reason(envelope)
        self.closed = reason
        return Outcome('close', reason=reason)

    def receive_frame(self, envelope):
        # The channel preserves order, so a gap or repeat means the exchange can no longer be trusted.
        if envelope.seq != self.received_seq + 1:
            return self.violation(ErrorCode.SEQUENCE_GAP)
        try:
            if envelope.type == Type.CONTROL:
                if self.owner:
                    return self.violation(ErrorCode.ROLE_MISMATCH)
                frame, action = wire.ControlFrame.decode(envelope.payload), 'control'
            else:
                frame, action = wire.SignedFrame.decode(envelope.payload), 'deliver'
        except ValueError:
            return self.violation(ErrorCode.MALFORMED)
        if action == 'deliver' and frame.source_role != SENDER_ROLE[self.outbound]:
            # Skipping one frame of an ordered card exchange would corrupt it, so the route closes.
            return self.violation(ErrorCode.ROLE_MISMATCH)
        self.received_seq = envelope.seq
        self.bytes_received += len(envelope.payload)
        return Outcome(action, frame=frame)

    def receive_delivered(self, envelope):
        if not self.owner:
            return self.reject(ErrorCode.ROLE_MISMATCH)
        try:
            mode, offset = read_delivered(envelope)
        except NodeLinkError:
            return self.violation(ErrorCode.MALFORMED)
        if mode != self.delivery:
            return self.violation(ErrorCode.MALFORMED)
        if mode == DeliveryMode.REPORTED:
            if not self.acknowledged <= offset <= self.bytes_written:
                return self.violation(ErrorCode.MALFORMED)
            self.acknowledged = offset
        return Outcome('acknowledged', value=self.acknowledged)

    def reject(self, code):
        """Drop the envelope and report the cause once per route."""
        if code in self.reported_errors:
            return Outcome('drop', reason=code)
        self.reported_errors.add(code)
        return Outcome('drop', reply=self.envelope(Type.ERROR, reason_payload(code)), reason=code)

    def fault(self, reason):
        self.closed = reason
        return Outcome('close', reply=self.envelope(Type.CLOSE, reason_payload(reason)), reason=reason)

    def violation(self, code):
        self.closed = code
        return Outcome('close', reply=self.envelope(Type.ERROR, reason_payload(code)), reason=code)


class RouteTable:
    """Routes of one node: live endpoints and the highest generation seen per route (NL-20)."""

    def __init__(self, epoch):
        self.epoch = epoch
        self.highest = {}
        self.routes = {}

    def fence(self, route_id, generation):
        if generation <= self.highest.get(route_id, 0):
            raise NodeLinkError(ErrorCode.STALE_GENERATION, 'The route generation is not newer than the last one',
                                route=True)

    def install(self, endpoint):
        """Close a live older generation of the route before the new one sends anything."""
        envelopes = []
        previous = self.routes.get(endpoint.route_id)
        if previous is not None and previous.closed is None:
            envelopes.append(previous.close(CloseReason.REBIND))
        self.highest[endpoint.route_id] = endpoint.generation
        self.routes[endpoint.route_id] = endpoint
        return envelopes

    def open(self, route_id, generation, descriptor, grant, *, toward=Direction.CARD):
        """Owner end: start a leg toward its device end, the card by default or the line for a
        line leg (NL-31). The caller sends the returned envelopes in order."""
        if not isinstance(descriptor, RouteDescriptor) or not 0 < len(grant) <= MAX_GRANT:
            raise malformed('OPEN needs a route descriptor and a grant', route=True)
        toward = Direction(toward)
        self.fence(route_id, generation)
        endpoint = RouteEndpoint(route_id, generation, self.epoch,
                                 Direction.LINE if toward == Direction.CARD else Direction.CARD, owner=True)
        envelopes = self.install(endpoint)
        envelopes.append(Envelope(Type.OPEN, route_id, generation, self.epoch, 0, toward, 0,
                                  descriptor.encode() + bytes(grant)))
        return endpoint, envelopes

    def accept(self, envelope, delivery, *, side=Direction.CARD):
        """Device end: accept an OPEN whose grant the caller has verified, as the card device
        end by default or as the line device end of a line leg (NL-31)."""
        side = Direction(side)
        if envelope.type != Type.OPEN or envelope.direction != side:
            raise NodeLinkError(ErrorCode.ROLE_MISMATCH, 'Unexpected OPEN', route=True)
        self.fence(envelope.route_id, envelope.generation)
        endpoint = RouteEndpoint(envelope.route_id, envelope.generation, self.epoch, side,
                                 peer_epoch=envelope.epoch, delivery=delivery, owner=False)
        envelopes = self.install(endpoint)
        envelopes.append(endpoint.envelope(Type.OPEN_ACK, OPEN_ACK.pack(endpoint.delivery)))
        return endpoint, envelopes

    def refusal(self, envelope, code):
        """The ERROR that answers a route envelope this node cannot take, such as a refused OPEN."""
        code = ErrorCode(code)
        if envelope.type in (Type.CLOSE, Type.ERROR) or not envelope.route_id:
            return None
        return Envelope(Type.ERROR, envelope.route_id, envelope.generation, self.epoch, 0,
                        Direction.CARD if envelope.direction == Direction.LINE else Direction.LINE, 0,
                        reason_payload(code))

    def dispatch(self, envelope):
        endpoint = self.routes.get(envelope.route_id)
        if endpoint is None:
            return Outcome('drop', reply=self.refusal(envelope, ErrorCode.UNKNOWN_ROUTE),
                           reason=ErrorCode.UNKNOWN_ROUTE)
        return endpoint.receive(envelope)


@dataclass
class TransitEntry:
    """Transit node: the forwarding entry of one route (NL-10)."""

    generation: int
    gateway: UUID
    sim: UUID
    gateway_epoch: int | None
    sim_epoch: int | None = None


@dataclass(frozen=True)
class TransitEvent:
    """What happened to a forwarding entry: `opened`, `refused` or `closed`, and why."""

    kind: str
    route_id: int
    generation: int
    reason: str | None = None


class TransitTable:
    """The forwarding entries of a transit node (NL-10).

    The transit node runs no route state machine and makes no fencing decision for the
    ends. It takes an `OPEN` with `hops` 0 whose descriptor names it, only from the leg's
    owner end and only with a grant that `check` accepts, installs or replaces the route's
    entry and passes the `OPEN` on to the device end. An `OPEN` toward the card comes from
    the descriptor's gateway node and goes to its SIM node; an `OPEN` toward the line, of a
    line leg (NL-31), comes from the SIM node, the owner, and goes to the gateway node. Every
    other envelope of the route goes from one end to the other with `hops` raised by one.

    `send(node, envelope)` hands an envelope to the channel of `node` and returns False when
    it cannot; `check(route_id, generation, descriptor, grant, toward)` returns None for a
    grant that names this node as transit node for a leg toward `toward`, or the reason it
    does not.
    """

    def __init__(self, node, epoch):
        self.node = node_uuid(node)
        self.table = RouteTable(epoch)
        self.entries = {}

    def receive(self, peer, envelope, check, send):
        """An envelope from node `peer`; the events it caused.

        This node has no card device end: an `OPEN` that is not for it as transit node is
        refused with `ERROR(unknown_route)`, or `ERROR(malformed)` when its descriptor does
        not decode, and installs nothing."""
        if envelope.type == Type.OPEN:
            try:
                descriptor, grant = read_open(envelope)
            except NodeLinkError:
                return self.refuse(peer, envelope, ErrorCode.MALFORMED, send)
            if descriptor.transit_node is not None and envelope.hops == 0:
                return [self.accept(peer, envelope, descriptor, grant, check, send)]
            return self.refuse(peer, envelope, ErrorCode.UNKNOWN_ROUTE, send)
        if envelope.route_id in self.entries:
            return self.forward(peer, envelope, send)
        # A route this node does not carry; CLOSE and ERROR get no reply.
        if envelope.route_id:
            reply = self.table.dispatch(envelope).reply
            if reply is not None:
                send(peer, reply)
        return []

    def refuse(self, peer, envelope, code, send):
        reply = self.table.refusal(envelope, code)
        if reply is not None:
            send(peer, reply)
        return []

    def accept(self, peer, envelope, descriptor, grant, check, send):
        route_id, generation = envelope.route_id, envelope.generation

        def refuse(code, reason):
            self.entries.pop(route_id, None)
            self.refuse(peer, envelope, code, send)
            return TransitEvent('refused', route_id, generation, reason)

        toward = envelope.direction
        owner, device = ((descriptor.gateway_node, descriptor.sim_node) if toward == Direction.CARD
                         else (descriptor.sim_node, descriptor.gateway_node))
        if peer != owner:
            return refuse(ErrorCode.GRANT_INVALID, 'path')
        if descriptor.transit_node != self.node:
            return refuse(ErrorCode.GRANT_INVALID, 'not_transit')
        reason = check(route_id, generation, descriptor, grant, toward)
        if reason is not None:
            return refuse(ErrorCode.GRANT_INVALID, reason)
        if not send(device, envelope.forwarded()):
            return refuse(ErrorCode.UNKNOWN_ROUTE, 'unreachable')
        epochs = (envelope.epoch, None) if toward == Direction.CARD else (None, envelope.epoch)
        self.entries[route_id] = TransitEntry(generation, descriptor.gateway_node, descriptor.sim_node, *epochs)
        return TransitEvent('opened', route_id, generation)

    def forward(self, peer, envelope, send):
        route_id = envelope.route_id
        entry = self.entries[route_id]
        if peer == entry.gateway:
            onward = entry.sim
        elif peer == entry.sim:
            onward = entry.gateway
        else:
            return self.refuse(peer, envelope, ErrorCode.UNKNOWN_ROUTE, send)
        current = envelope.generation == entry.generation
        if current and envelope.type == Type.OPEN_ACK:
            # The device end's epoch, at the SIM node or, on a line leg, at the gateway node.
            if peer == entry.sim:
                entry.sim_epoch = envelope.epoch
            else:
                entry.gateway_epoch = envelope.epoch
        try:
            forwarded = envelope.forwarded()
        except NodeLinkError:
            # It has crossed a transit node already (NL-10, NL-12).
            return self.refuse(peer, envelope, ErrorCode.MALFORMED, send)
        if not send(onward, forwarded):
            return self.close(route_id, 'unreachable', send)
        if current and envelope.type in (Type.CLOSE, Type.ERROR):
            del self.entries[route_id]
            return [TransitEvent('closed', route_id, entry.generation, 'closed')]
        return []

    def close(self, route_id, reason, send):
        """Close the route at both ends and remove its entry: `CLOSE(card_lost)` toward the
        gateway node and `CLOSE(line_lost)` toward the SIM node, each with the entry's
        generation and the epoch the other end last sent, so that the end's fencing takes it.
        A device end that has not answered yet is sent this node's epoch."""
        entry = self.entries.pop(route_id, None)
        if entry is None:
            return []
        known = {node: self.table.epoch if epoch is None else epoch
                 for node, epoch in ((entry.gateway, entry.gateway_epoch), (entry.sim, entry.sim_epoch))}
        for node, direction, epoch, code in (
                (entry.gateway, Direction.LINE, known[entry.sim], CloseReason.CARD_LOST),
                (entry.sim, Direction.CARD, known[entry.gateway], CloseReason.LINE_LOST)):
            send(node, Envelope(Type.CLOSE, route_id, entry.generation, epoch, 0, direction, 1,
                                reason_payload(code)))
        return [TransitEvent('closed', route_id, entry.generation, reason)]

    def channel_lost(self, peer, send):
        """The channel to node `peer` is gone: close every route that runs through it."""
        events = []
        for route_id in [route for route, entry in self.entries.items() if peer in (entry.gateway, entry.sim)]:
            events.extend(self.close(route_id, 'channel_lost', send))
        return events


class DeliveryTracker:
    """Card side: map inner-frame bytes to device-side offsets and report the acknowledged prefix.

    Device transport encoding can change byte counts, so each delivered inner
    frame records the device-side offset at which it ends.
    """

    def __init__(self):
        self.pending = deque()
        self.inner = 0
        self.reported = 0

    def delivered(self, inner_size, device_end):
        self.inner += inner_size
        self.pending.append((self.inner, device_end))

    def advance(self, acknowledged):
        """`acknowledged(device_end)` is Session.tcp_acknowledged. Return a new offset to report, or None."""
        latest = None
        while self.pending:
            inner_end, device_end = self.pending[0]
            if acknowledged(device_end) is not True:
                break
            self.pending.popleft()
            latest = inner_end
        if latest is None or latest <= self.reported:
            return None
        self.reported = latest
        return latest
