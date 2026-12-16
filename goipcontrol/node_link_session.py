"""Present a Node Link route to NativeRelay as the remote side of a Route.

Phase 1 of DECENTRALIZED_NODE_ARCHITECTURE_EN.md. On the gateway node the relay
keeps calling the Session surface it already uses (send, bytes_written,
tcp_acknowledged, writer) while the frames travel as Node Link envelopes. On
the SIM node, CardSide delivers the route's frames to the local card-side
device and reports device delivery (NL-21). The owner end (`node_owner`) joins a peer
session to the relay as the bank side of a route, and `node_legs` keeps each leg's record.

A channel object provides:
  submit(envelope) -> bool   queue one envelope; False when the channel cannot take it
  buffered() -> int          bytes queued and not yet written to the channel
  peername                   (ip, port) of the channel peer, used in device events
  closing                    True once the channel is closing
"""

from dataclasses import dataclass, field
import sys
from time import monotonic

from goipcore import node_link, sim_transport as wire

from .native_sim_relay import BUFFER_LIMIT, PEER_MODE, TCP_MODES, Session


MODE = PEER_MODE


class LinkWriter:
    """The StreamWriter surface the relay uses, backed by a Node Link channel."""

    def __init__(self, channel, endpoint):
        self.channel = channel
        self.endpoint = endpoint
        self.closing = False

    @property
    def transport(self):
        return self

    def get_write_buffer_size(self):
        return self.channel.buffered()

    def get_extra_info(self, name, default=None):
        # No 'socket': the kernel queue of the channel says nothing about the remote device.
        return self.channel.peername if name == 'peername' else default

    def is_closing(self):
        return self.closing or self.channel.closing or self.endpoint.closed is not None

    def write(self, data):
        raise RuntimeError('Send device frames through RelayPeerSession.send')

    def close(self, reason=node_link.CloseReason.NORMAL):
        if self.closing:
            return
        self.closing = True
        if self.endpoint.closed is None and not self.channel.closing:
            self.channel.submit(self.endpoint.close(reason))


@dataclass
class RelayPeerSession(Session):
    """The gateway node's stand-in for the card side of one cross-site route."""

    endpoint: node_link.RouteEndpoint | None = field(default=None, repr=False)

    @classmethod
    def for_route(cls, endpoint, channel, descriptor, *, device_id, ordinal=0):
        if endpoint.side != node_link.Direction.LINE:
            raise ValueError('The gateway node owns the route')
        return cls(connection_id=f'node-link:{endpoint.route_id:x}:{endpoint.generation}', generation='',
                   wire_id=descriptor.sim_wire_id, role=wire.BANK, device_id=device_id, ordinal=ordinal,
                   mode=MODE, cipher=b'', writer=LinkWriter(channel, endpoint), endpoint=endpoint)

    def write(self, data):
        raise RuntimeError('Send device frames through RelayPeerSession.send')

    def send(self, *frames):
        if self.writer.is_closing() or self.writer.get_write_buffer_size() >= BUFFER_LIMIT:
            self.writer.close()
            return False
        try:
            envelopes = self.endpoint.send(*frames)
        except node_link.NodeLinkError:
            self.writer.close()
            return False
        for envelope in envelopes:
            if not self.writer.channel.submit(envelope):
                self.writer.close()
                return False
        # Offsets count inner-frame bytes, the unit of DELIVERED.
        self.bytes_written = self.endpoint.bytes_written
        return True

    def tcp_acknowledged(self, end_offset):
        return self.endpoint.acknowledged_through(end_offset)

    def receive(self, envelope):
        """Apply one route envelope. The caller sends outcome.reply and gives delivered frames to the relay."""
        outcome = self.endpoint.receive(envelope)
        if outcome.action == 'deliver':
            self.last_received_at = monotonic()
        return outcome


def delivery_mode(device):
    """Whether the card-side device can show TCP acknowledgement, as Session.tcp_acknowledged does locally."""
    if device.mode in TCP_MODES and sys.platform == 'linux':
        return node_link.DeliveryMode.REPORTED
    return node_link.DeliveryMode.UNKNOWN


class CardSide:
    """SIM node: deliver one route's frames to the local card-side device and report delivery."""

    def __init__(self, endpoint, device, descriptor):
        if endpoint.side != node_link.Direction.CARD:
            raise ValueError('The SIM node holds the card side')
        self.endpoint = endpoint
        self.device = device
        self.gateway_wire_id = descriptor.gateway_wire_id
        self.tracker = node_link.DeliveryTracker()

    def forward(self, frame):
        """Envelopes for a signed frame from the local card-side device, addressed to the remote line."""
        return self.endpoint.send(frame.relay(self.gateway_wire_id))

    def deliver(self, outcome):
        """Send a received FRAME or CONTROL to the device, readdressed to its local wire id."""
        if outcome.action == 'deliver':
            raw = outcome.frame.relay(self.device.wire_id)
        elif outcome.action == 'control':
            frame = outcome.frame
            raw = wire.ControlFrame(self.device.wire_id, frame.command, frame.aux).encode()
        else:
            raise ValueError('Only FRAME and CONTROL outcomes reach the device')
        if not self.device.send(raw):
            return False
        self.tracker.delivered(len(raw), self.device.bytes_written)
        return True

    def report(self):
        """DELIVERED for a newly acknowledged prefix, or None when nothing new is known."""
        if self.endpoint.delivery != node_link.DeliveryMode.REPORTED or not self.endpoint.live:
            return None
        offset = self.tracker.advance(self.device.tcp_acknowledged)
        return None if offset is None else self.endpoint.delivered(offset)
