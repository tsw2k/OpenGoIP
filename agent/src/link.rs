//! The route owner and the card device end joined by Node Link (placement (c), NL-31).
//!
//! `OwnerLink` runs the owner core with its card leg on a Node Link route endpoint, as
//! `goipcontrol/node_link_session.py` `RelayPeerSession` does for the Python relay: bytes
//! written to the card leg count inner-frame bytes, and the leg's acknowledgement state
//! comes from `DELIVERED`. `CardLink` is the card device end, as `CardSide`: it readdresses
//! frames to the local bank and reports the device's acknowledged prefix.

use crate::node_link::{
    close_reason, error_code, Action, DeliveryTracker, Envelope, NodeLinkError, Outcome, Reason, RouteDescriptor,
    RouteEndpoint,
};
use crate::owner::{Check, Oracle, Output, Owner, Side};
use crate::wire::{self, SignedFrame};

/// The authority's answers and the line's TCP state, as the owner core needs them.
pub trait Authority {
    fn check(&mut self) -> Check;
    fn card_started(&mut self) -> bool;
    fn reset_saved(&mut self) -> bool;
    fn route_closed(&mut self, notify_bank_loss: bool, idle_binding: bool) -> bool;
    fn line_acknowledged(&mut self, end: u64) -> Option<bool>;
}

struct Adapter<'a, A: Authority> {
    authority: &'a mut A,
    card: &'a RouteEndpoint,
}

impl<A: Authority> Oracle for Adapter<'_, A> {
    fn check(&mut self) -> Check {
        self.authority.check()
    }

    fn card_started(&mut self) -> bool {
        self.authority.card_started()
    }

    fn reset_saved(&mut self) -> bool {
        self.authority.reset_saved()
    }

    fn route_closed(&mut self, notify_bank_loss: bool, idle_binding: bool) -> bool {
        self.authority.route_closed(notify_bank_loss, idle_binding)
    }

    fn acknowledged(&mut self, side: Side, end: u64) -> Option<bool> {
        match side {
            Side::Bank => self.card.acknowledged_through(end),
            Side::Line => self.authority.line_acknowledged(end),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LinkOutput {
    /// An owner output; `Output::Send(Side::Bank, _)` never appears, it becomes `Envelope`.
    Owner(Output),
    /// Send on the channel toward the card device end.
    Envelope(Envelope),
    /// The card leg ended; the caller closes the route's line side.
    LegClosed(Reason),
    /// A PONG answered an earlier PING sent at this timestamp.
    Rtt(u64),
}

/// Owner end with its line local and its card leg on Node Link.
pub struct OwnerLink {
    pub owner: Owner,
    pub card: RouteEndpoint,
}

impl OwnerLink {
    /// `owner` must be built with `Config::remote_bank` set.
    pub fn new(owner: Owner, card: RouteEndpoint) -> Result<OwnerLink, NodeLinkError> {
        if card.side != crate::node_link::Direction::Line || !owner.remote_bank() {
            return Err(NodeLinkError { code: error_code::ROLE_MISMATCH, route: true });
        }
        Ok(OwnerLink { owner, card })
    }

    pub fn from_line<A: Authority>(&mut self, frame: &SignedFrame, now: f64, authority: &mut A) -> Vec<LinkOutput> {
        let outputs = self.owner.receive(Side::Line, frame, now, &mut Adapter { authority, card: &self.card });
        self.carry(outputs)
    }

    pub fn from_channel<A: Authority>(&mut self, envelope: &Envelope, now: f64, authority: &mut A) -> Vec<LinkOutput> {
        let outcome = self.card.receive(envelope);
        let mut result = Vec::new();
        if let Some(reply) = outcome.reply.clone() {
            result.push(LinkOutput::Envelope(reply));
        }
        match outcome.action {
            Action::Deliver => {
                let frame = SignedFrame::decode(outcome.frame.as_deref().unwrap()).expect("checked by the endpoint");
                let outputs = self.owner.receive(Side::Bank, &frame, now, &mut Adapter { authority, card: &self.card });
                result.extend(self.carry(outputs));
            }
            Action::Close => {
                self.owner.connection_lost(Side::Bank);
                result.push(LinkOutput::LegClosed(outcome.reason.unwrap()));
            }
            Action::Rtt => {
                if let Some(crate::node_link::Value::Timestamp(sent)) = outcome.value {
                    result.push(LinkOutput::Rtt(sent));
                }
            }
            _ => {}
        }
        result
    }

    pub fn tick<A: Authority>(&mut self, now: f64, authority: &mut A) -> Vec<LinkOutput> {
        let outputs = self.owner.tick(now, &mut Adapter { authority, card: &self.card });
        self.carry(outputs)
    }

    fn carry(&mut self, outputs: Vec<Output>) -> Vec<LinkOutput> {
        let mut result = Vec::with_capacity(outputs.len());
        for output in outputs {
            match output {
                Output::Send(Side::Bank, frames) => {
                    match self.card.send(&frames.iter().map(Vec::as_slice).collect::<Vec<_>>()) {
                        Ok(envelopes) => result.extend(envelopes.into_iter().map(LinkOutput::Envelope)),
                        Err(err) => {
                            self.owner.connection_lost(Side::Bank);
                            result.push(LinkOutput::LegClosed(Reason::Error(err.code)));
                        }
                    }
                }
                Output::Closed { .. } | Output::Aborted { .. } => {
                    let reason = if matches!(output, Output::Closed { .. }) {
                        close_reason::NORMAL
                    } else {
                        close_reason::CARD_LOST
                    };
                    result.push(LinkOutput::Owner(output));
                    if self.card.closed.is_none() {
                        result.push(LinkOutput::Envelope(self.card.close(reason).expect("a valid close reason")));
                    }
                }
                other => result.push(LinkOutput::Owner(other)),
            }
        }
        result
    }
}

/// The local card-side device (bank slot) of a card device end.
pub trait Device {
    /// Write `raw`; the device byte offset after it, or None when the device is gone.
    fn send(&mut self, raw: &[u8]) -> Option<u64>;
    /// Has the device acknowledged its stream up to `end`? None when unknown.
    fn acknowledged(&mut self, end: u64) -> Option<bool>;
}

/// Card device end: the SIM side of one route.
pub struct CardLink {
    pub endpoint: RouteEndpoint,
    gateway_wire_id: u32,
    local_wire_id: u32,
    tracker: DeliveryTracker,
}

impl CardLink {
    pub fn new(
        endpoint: RouteEndpoint,
        descriptor: &RouteDescriptor,
        local_wire_id: u32,
    ) -> Result<CardLink, NodeLinkError> {
        if endpoint.side != crate::node_link::Direction::Card {
            return Err(NodeLinkError { code: error_code::ROLE_MISMATCH, route: true });
        }
        Ok(CardLink {
            endpoint,
            gateway_wire_id: descriptor.gateway_wire_id,
            local_wire_id,
            tracker: DeliveryTracker::default(),
        })
    }

    /// Envelopes for a signed frame from the local bank, addressed to the remote line.
    ///
    /// A keepalive is answered here, because the owner end cannot send a bank-role frame
    /// back (NL-14), and is still forwarded so that the owner sees the bank alive (NL-34).
    pub fn from_device<D: Device>(
        &mut self,
        frame: &SignedFrame,
        device: &mut D,
    ) -> Result<Vec<Envelope>, NodeLinkError> {
        if frame.command == 1 && device.send(&frame.encode()).is_none() {
            return Err(NodeLinkError { code: error_code::UNKNOWN_ROUTE, route: true });
        }
        self.endpoint.send(&[&frame.relay(self.gateway_wire_id)])
    }

    /// Apply one route envelope. FRAME and CONTROL reach the device readdressed to its wire id;
    /// the flag is false when the device refused them and the route must close.
    pub fn receive<D: Device>(&mut self, envelope: &Envelope, device: &mut D) -> (Outcome, bool) {
        let outcome = self.endpoint.receive(envelope);
        let raw = match outcome.action {
            Action::Deliver => SignedFrame::decode(outcome.frame.as_deref().unwrap())
                .expect("checked by the endpoint")
                .relay(self.local_wire_id),
            Action::Control => {
                let (_, command, aux) =
                    wire::decode_control(outcome.frame.as_deref().unwrap()).expect("checked by the endpoint");
                wire::control(self.local_wire_id, command, aux).expect("a valid local control").to_vec()
            }
            _ => return (outcome, true),
        };
        let Some(device_end) = device.send(&raw) else {
            return (outcome, false);
        };
        self.tracker.delivered(raw.len() as u64, device_end);
        (outcome, true)
    }

    /// DELIVERED for a newly acknowledged prefix, or None when nothing new is known.
    pub fn report<D: Device>(&mut self, device: &mut D) -> Result<Option<Envelope>, NodeLinkError> {
        if self.endpoint.delivery != crate::node_link::delivery_mode::REPORTED || !self.endpoint.live() {
            return Ok(None);
        }
        match self.tracker.advance(|end| device.acknowledged(end)) {
            None => Ok(None),
            Some(offset) => self.endpoint.delivered(Some(offset)).map(Some),
        }
    }
}
