//! The node's records of its card legs, for the authority (NODE_LINK_PROTOCOL_SPEC_EN.md
//! NL-39, NL-40).
//!
//! The relay tells `LocalControl` when a leg opens, begins to carry frames and ends, at the
//! owner end and at the card device end (`relay::Record::Leg`). `LegBook` keeps one record
//! per role, route and generation, in memory: the agent has no database. A record keeps
//! its first open and its first close. Every change raises the record's revision, and the
//! authority thread reports the records whose latest revision the authority has not taken
//! (`report`). A closed record leaves the book once the authority has answered for its
//! last revision. At most `RECORD_LIMIT` records are kept: past it the oldest one goes and
//! is counted. Records not reported when the process stops are lost; the authority closes
//! the open records of an earlier epoch when the node registers again.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex, MutexGuard};

use serde_json::{json, Value};

use crate::node_link::{close_reason, delivery_mode, error_code, Reason};
use crate::relay::PathEstimate;

/// Records kept at most.
pub const RECORD_LIMIT: usize = 4096;
/// Records in one report: the authority takes at most this many (NL-27).
pub const REPORT_RECORDS: usize = 32;
/// Seconds between reports.
pub const REPORT_SECONDS: f64 = 5.0;
/// The longest observation list the authority takes.
pub const OBSERVED_LIMIT: usize = 256;

/// Which end of a card leg this node is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Role {
    Owner,
    Card,
}

impl Role {
    pub fn name(self) -> &'static str {
        match self {
            Role::Owner => "owner",
            Role::Card => "card",
        }
    }
}

/// How a leg ended (NL-39): who ended it and why, whether a card exchange was open, and at
/// the owner end the bank loss, the delivery observations and the path's estimate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct End {
    /// `local`, `remote` or `channel`.
    pub by: &'static str,
    pub reason: String,
    pub bank_lost: Option<bool>,
    pub exchange_open: Option<bool>,
    pub observed: Vec<&'static str>,
    pub path: Option<PathEstimate>,
}

impl End {
    pub fn new(by: &'static str, reason: impl Into<String>) -> End {
        End { by, reason: reason.into(), bank_lost: None, exchange_open: None, observed: Vec::new(), path: None }
    }
}

/// What happened to a leg.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// The owner sent its `OPEN`, or the card device end accepted one, from channel peer `peer`.
    Opened {
        peer: [u8; 16],
    },
    /// The leg began to carry frames (`OPEN_ACK`), in this delivery mode.
    Live {
        delivery: u8,
    },
    Closed(End),
}

/// The name of a `CLOSE` reason, or `error_` and the name of an `ERROR` code (NL-39).
pub fn reason_name(reason: Reason) -> String {
    match reason {
        Reason::Close(code) => close_name(code).to_string(),
        Reason::Error(code) => format!("error_{}", error_name(code)),
    }
}

pub fn close_name(code: u16) -> &'static str {
    match code {
        close_reason::NORMAL => "normal",
        close_reason::REBIND => "rebind",
        close_reason::GRANT_EXPIRED => "grant_expired",
        close_reason::GRANT_REVOKED => "grant_revoked",
        close_reason::POLICY_REVOKED => "policy_revoked",
        close_reason::PATH_DEGRADED => "path_degraded",
        close_reason::LINE_LOST => "line_lost",
        close_reason::CARD_LOST => "card_lost",
        close_reason::DUPLICATE_CHANNEL => "duplicate_channel",
        close_reason::PEER_RESTARTED => "peer_restarted",
        _ => "unknown",
    }
}

pub fn error_name(code: u16) -> &'static str {
    match code {
        error_code::UNKNOWN_ROUTE => "unknown_route",
        error_code::STALE_GENERATION => "stale_generation",
        error_code::STALE_EPOCH => "stale_epoch",
        error_code::ROLE_MISMATCH => "role_mismatch",
        error_code::GRANT_INVALID => "grant_invalid",
        error_code::GRANT_EXPIRED => "grant_expired",
        error_code::UNSUPPORTED_VERSION => "unsupported_version",
        error_code::OVERLOAD => "overload",
        error_code::MALFORMED => "malformed",
        error_code::SEQUENCE_GAP => "sequence_gap",
        _ => "unknown",
    }
}

type Key = (Role, u64, u32);

#[derive(Debug, Clone)]
struct Row {
    key: Key,
    peer: [u8; 16],
    delivery: Option<u8>,
    opened_at: f64,
    live_at: Option<f64>,
    closed: Option<(f64, End)>,
    revision: u64,
    reported: u64,
}

/// One record ready for the authority: its place in the book, the revision it shows, and
/// the record as the authority takes it.
#[derive(Debug, Clone)]
pub struct Pending {
    pub sequence: u64,
    pub revision: u64,
    pub item: Value,
}

/// The node's leg records.
#[derive(Debug)]
pub struct LegBook {
    epoch: u32,
    /// Records by insertion order, so the oldest go first.
    rows: BTreeMap<u64, Row>,
    keys: HashMap<Key, u64>,
    next: u64,
    /// Records dropped at the limit since the last report.
    pub dropped: u64,
}

pub type SharedLegs = Arc<Mutex<LegBook>>;

pub fn lock(legs: &SharedLegs) -> MutexGuard<'_, LegBook> {
    legs.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// A node UUID in canonical text, as `config::format_uuid` writes it.
pub fn format_uuid(bytes: &[u8; 16]) -> String {
    let hex: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
    format!("{}-{}-{}-{}-{}", &hex[..8], &hex[8..12], &hex[12..16], &hex[16..20], &hex[20..])
}

fn seconds(at: f64) -> Value {
    json!((at * 1000.0).round() / 1000.0)
}

impl LegBook {
    pub fn new(epoch: u32) -> LegBook {
        LegBook { epoch, rows: BTreeMap::new(), keys: HashMap::new(), next: 0, dropped: 0 }
    }

    pub fn shared(epoch: u32) -> SharedLegs {
        Arc::new(Mutex::new(LegBook::new(epoch)))
    }

    pub fn len(&self) -> usize {
        self.rows.len()
    }

    pub fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }

    /// One event of leg `route_id` at `generation` in `role`, at Unix time `at`. An open
    /// that the book already has, a second `OPEN_ACK` and a later close change nothing, nor
    /// does an event of a leg whose open the book has not got.
    pub fn record(&mut self, role: Role, route_id: u64, generation: u32, event: Event, at: f64) {
        let key = (role, route_id, generation);
        match event {
            Event::Opened { peer } => {
                if self.keys.contains_key(&key) {
                    return;
                }
                if self.rows.len() >= RECORD_LIMIT {
                    let (_, oldest) = self.rows.pop_first().unwrap();
                    self.keys.remove(&oldest.key);
                    self.dropped += 1;
                }
                let row = Row {
                    key,
                    peer,
                    delivery: None,
                    opened_at: at,
                    live_at: None,
                    closed: None,
                    revision: 1,
                    reported: 0,
                };
                self.keys.insert(key, self.next);
                self.rows.insert(self.next, row);
                self.next += 1;
            }
            Event::Live { delivery } => {
                let Some(row) = self.keys.get(&key).and_then(|sequence| self.rows.get_mut(sequence)) else { return };
                if row.live_at.is_some() || row.closed.is_some() {
                    return;
                }
                row.live_at = Some(at);
                row.delivery = Some(delivery);
                row.revision += 1;
            }
            Event::Closed(end) => {
                let Some(row) = self.keys.get(&key).and_then(|sequence| self.rows.get_mut(sequence)) else { return };
                if row.closed.is_some() {
                    return;
                }
                row.closed = Some((at, end));
                row.revision += 1;
            }
        }
    }

    /// The oldest records whose latest revision the authority has not answered for.
    pub fn pending(&self, limit: usize) -> Vec<Pending> {
        (self.rows.iter())
            .filter(|(_, row)| row.reported < row.revision)
            .take(limit)
            .map(|(&sequence, row)| Pending { sequence, revision: row.revision, item: self.item(row) })
            .collect()
    }

    /// The authority answered for these records at these revisions: a closed record whose
    /// last revision it answered for leaves the book.
    pub fn answered(&mut self, records: &[Pending]) {
        for record in records {
            let Some(row) = self.rows.get_mut(&record.sequence) else { continue };
            row.reported = row.reported.max(record.revision);
            if row.closed.is_some() && row.reported >= row.revision {
                let key = row.key;
                self.rows.remove(&record.sequence);
                self.keys.remove(&key);
            }
        }
    }

    /// A record as the authority takes it (NL-27): times in Unix seconds.
    fn item(&self, row: &Row) -> Value {
        let (role, route_id, generation) = row.key;
        let delivery = row.delivery.map(|mode| if mode == delivery_mode::REPORTED { "reported" } else { "unknown" });
        let mut item = json!({
            "role": role.name(), "epoch": self.epoch, "route_id": route_id, "generation": generation,
            "peer_node": format_uuid(&row.peer), "delivery": delivery, "opened_at": seconds(row.opened_at),
            "live_at": row.live_at.map(seconds), "closed_at": null, "closed_by": null, "close_reason": null,
            "bank_lost": null, "exchange_open": null, "observed": "", "path": null,
        });
        if let Some((at, end)) = &row.closed {
            let mut observed = end.observed.join(",");
            observed.truncate(OBSERVED_LIMIT);
            let path = end.path.filter(|path| path.samples > 0).map(|path| {
                json!({"rtt_us": path.rtt_us, "rttvar_us": path.rttvar_us, "samples": path.samples, "lost": path.lost})
            });
            let closed = json!({
                "closed_at": seconds(*at), "closed_by": end.by, "close_reason": end.reason,
                "bank_lost": if role == Role::Owner { end.bank_lost } else { None },
                "exchange_open": end.exchange_open, "observed": observed,
                "path": if role == Role::Owner { path } else { None },
            });
            for (name, value) in closed.as_object().unwrap() {
                item[name] = value.clone();
            }
        }
        item
    }
}

/// What one report pass did: the records sent, the ones the authority refused with its
/// reason, the records dropped at the limit since the last pass, and the failed call that
/// ended the pass, if one did.
#[derive(Debug)]
pub struct Pass<E> {
    pub sent: usize,
    pub refused: Vec<(Value, String)>,
    pub dropped: u64,
    pub failed: Option<E>,
}

/// Send the records the authority has not taken, oldest first, a batch at a time, and at
/// once again while a batch was full (NL-40). `send` returns the refused records by their
/// index in the batch; a failed call leaves the rest for the next pass.
pub fn report<E>(legs: &SharedLegs, mut send: impl FnMut(&[Value]) -> Result<Vec<(usize, String)>, E>) -> Pass<E> {
    let mut pass = Pass { sent: 0, refused: Vec::new(), dropped: 0, failed: None };
    loop {
        let pending = {
            let mut book = lock(legs);
            pass.dropped += std::mem::take(&mut book.dropped);
            book.pending(REPORT_RECORDS)
        };
        if pending.is_empty() {
            return pass;
        }
        let items: Vec<Value> = pending.iter().map(|record| record.item.clone()).collect();
        match send(&items) {
            Ok(refused) => {
                pass.refused.extend(refused.into_iter().map(|(index, error)| (items[index].clone(), error)));
                lock(legs).answered(&pending);
                pass.sent += items.len();
            }
            Err(error) => {
                pass.failed = Some(error);
                return pass;
            }
        }
        if pending.len() < REPORT_RECORDS {
            return pass;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PEER: [u8; 16] = [0x22; 16];

    fn estimate(samples: u32) -> PathEstimate {
        PathEstimate { rtt_us: 41_000, rttvar_us: 9_000, samples, lost: 1, limit_us: 1_500_000 }
    }

    #[test]
    fn a_record_keeps_its_first_open_and_close_and_counts_its_changes() {
        let mut book = LegBook::new(7);
        book.record(Role::Owner, 9, 1, Event::Opened { peer: PEER }, 100.0);
        book.record(Role::Owner, 9, 1, Event::Opened { peer: [0x33; 16] }, 101.0);
        book.record(Role::Owner, 9, 1, Event::Live { delivery: delivery_mode::REPORTED }, 102.0);
        book.record(Role::Owner, 9, 1, Event::Live { delivery: delivery_mode::UNKNOWN }, 103.0);
        let mut end = End::new("remote", "card_lost");
        (end.bank_lost, end.exchange_open, end.observed, end.path) =
            (Some(true), Some(true), vec!["bank_card_tcp_unacked"], Some(estimate(4)));
        book.record(Role::Owner, 9, 1, Event::Closed(end), 104.5);
        book.record(Role::Owner, 9, 1, Event::Closed(End::new("local", "normal")), 105.0);
        // An event of a leg the book has no open of.
        book.record(Role::Card, 9, 1, Event::Closed(End::new("local", "normal")), 105.0);
        let pending = book.pending(REPORT_RECORDS);
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].revision, 3);
        assert_eq!(
            pending[0].item,
            json!({
                "role": "owner", "epoch": 7, "route_id": 9, "generation": 1, "peer_node": format_uuid(&PEER),
                "delivery": "reported", "opened_at": 100.0, "live_at": 102.0, "closed_at": 104.5,
                "closed_by": "remote", "close_reason": "card_lost", "bank_lost": true, "exchange_open": true,
                "observed": "bank_card_tcp_unacked",
                "path": {"rtt_us": 41000, "rttvar_us": 9000, "samples": 4, "lost": 1},
            })
        );
    }

    #[test]
    fn a_card_record_carries_no_owner_fields_and_an_open_one_no_close() {
        let mut book = LegBook::new(7);
        book.record(Role::Card, 9, 2, Event::Opened { peer: PEER }, 100.0);
        let open = book.pending(1).remove(0).item;
        assert_eq!(
            (open["delivery"].clone(), open["live_at"].clone(), open["closed_at"].clone()),
            (Value::Null, Value::Null, Value::Null)
        );
        assert_eq!((open["closed_by"].clone(), open["observed"].clone()), (Value::Null, json!("")));
        let mut end = End::new("local", "card_lost");
        (end.bank_lost, end.exchange_open, end.path) = (Some(true), Some(false), Some(estimate(3)));
        end.observed = vec!["x"; 200];
        book.record(Role::Card, 9, 2, Event::Closed(end), 101.0);
        let closed = book.pending(1).remove(0).item;
        assert_eq!((closed["bank_lost"].clone(), closed["path"].clone()), (Value::Null, Value::Null));
        assert_eq!(closed["exchange_open"], json!(false));
        assert_eq!(closed["observed"].as_str().unwrap().len(), OBSERVED_LIMIT);
        // An owner path without samples is no path.
        book.record(Role::Owner, 9, 3, Event::Opened { peer: PEER }, 100.0);
        let mut end = End::new("local", "normal");
        end.path = Some(estimate(0));
        book.record(Role::Owner, 9, 3, Event::Closed(end), 101.0);
        assert_eq!(book.pending(2)[1].item["path"], Value::Null);
        // A leg that closed before its OPEN_ACK never goes live; a mode other than reported
        // is unknown.
        book.record(Role::Owner, 9, 4, Event::Opened { peer: PEER }, 100.0);
        book.record(Role::Owner, 9, 4, Event::Closed(End::new("remote", "error_unknown_route")), 101.0);
        book.record(Role::Owner, 9, 4, Event::Live { delivery: delivery_mode::REPORTED }, 102.0);
        book.record(Role::Owner, 9, 5, Event::Opened { peer: PEER }, 100.0);
        book.record(Role::Owner, 9, 5, Event::Live { delivery: delivery_mode::UNKNOWN }, 101.0);
        let items: Vec<Value> = book.pending(5).into_iter().map(|record| record.item).collect();
        assert_eq!((items[2]["live_at"].clone(), items[2]["delivery"].clone()), (Value::Null, Value::Null));
        assert_eq!(items[3]["delivery"], json!("unknown"));
    }

    #[test]
    fn records_go_oldest_first_and_leave_once_answered_closed() {
        let mut book = LegBook::new(7);
        for generation in 1..=40 {
            book.record(Role::Owner, 9, generation, Event::Opened { peer: PEER }, f64::from(generation));
        }
        let first = book.pending(REPORT_RECORDS);
        assert_eq!(first.len(), REPORT_RECORDS);
        assert_eq!(first[0].item["generation"], json!(1));
        book.answered(&first);
        // Open records stay, answered: the next batch starts after them.
        assert_eq!(book.len(), 40);
        assert_eq!(book.pending(REPORT_RECORDS)[0].item["generation"], json!(33));
        book.answered(&book.pending(REPORT_RECORDS));
        assert!(book.pending(REPORT_RECORDS).is_empty());
        // A close goes again; a record that changed after its batch was read stays.
        book.record(Role::Owner, 9, 1, Event::Closed(End::new("local", "normal")), 50.0);
        book.record(Role::Owner, 9, 2, Event::Live { delivery: 1 }, 50.0);
        let batch = book.pending(REPORT_RECORDS);
        assert_eq!(batch.len(), 2);
        book.record(Role::Owner, 9, 2, Event::Closed(End::new("local", "normal")), 51.0);
        book.answered(&batch);
        assert_eq!(book.len(), 39, "the closed record whose close was answered left");
        let again = book.pending(REPORT_RECORDS);
        assert_eq!((again.len(), again[0].item["generation"].clone()), (1, json!(2)));
        // An answer for an older revision does not lower the mark.
        book.answered(&again);
        book.answered(&batch);
        assert_eq!(book.len(), 38);
        assert!(book.pending(REPORT_RECORDS).is_empty());
        book.record(Role::Owner, 9, 3, Event::Live { delivery: 1 }, 52.0);
        let newer = book.pending(REPORT_RECORDS);
        book.answered(&newer);
        book.answered(&first[2..3]);
        assert!(book.pending(REPORT_RECORDS).is_empty(), "an open record's mark went back");
    }

    #[test]
    fn a_pass_sends_full_batches_until_one_is_not_full() {
        let legs = LegBook::shared(7);
        for generation in 1..=70 {
            lock(&legs).record(Role::Card, 9, generation, Event::Opened { peer: PEER }, 1.0);
        }
        lock(&legs).dropped = 2;
        let mut sizes = Vec::new();
        let pass = report(&legs, |items| -> Result<_, ()> {
            sizes.push(items.len());
            assert!(sizes.len() <= 3, "a pass sends an answered batch again");
            Ok(if sizes.len() == 2 { vec![(1, "no".to_string())] } else { Vec::new() })
        });
        assert_eq!(sizes, [32, 32, 6]);
        assert_eq!((pass.sent, pass.dropped, pass.failed), (70, 2, None));
        assert_eq!(pass.refused.len(), 1);
        assert_eq!((pass.refused[0].0["generation"].clone(), pass.refused[0].1.as_str()), (json!(34), "no"));
        assert!(lock(&legs).pending(1).is_empty(), "a refused record waits for its next change");
        assert_eq!(lock(&legs).dropped, 0);

        // A failed call ends the pass and leaves its batch and the rest.
        for generation in 71..=110 {
            lock(&legs).record(Role::Card, 9, generation, Event::Opened { peer: PEER }, 1.0);
        }
        let mut calls = 0;
        let pass = report(&legs, |_| {
            calls += 1;
            if calls == 2 {
                Err("down")
            } else {
                Ok(Vec::new())
            }
        });
        assert_eq!((pass.sent, pass.failed), (32, Some("down")));
        assert_eq!(lock(&legs).pending(REPORT_RECORDS).len(), 8);
        // Nothing to send: no call.
        let rest = lock(&legs).pending(REPORT_RECORDS);
        lock(&legs).answered(&rest);
        let pass = report(&legs, |_| -> Result<_, ()> { panic!("nothing to send") });
        assert_eq!(pass.sent, 0);
    }

    #[test]
    fn the_oldest_record_goes_at_the_limit() {
        let mut book = LegBook::new(7);
        for generation in 0..=RECORD_LIMIT as u32 {
            book.record(Role::Card, 9, generation + 1, Event::Opened { peer: PEER }, 1.0);
        }
        assert_eq!((book.len(), book.dropped), (RECORD_LIMIT, 1));
        assert_eq!(book.pending(1)[0].item["generation"], json!(2));
        // The dropped record's events are ignored, and its open would start it again.
        book.record(Role::Card, 9, 1, Event::Closed(End::new("local", "normal")), 2.0);
        assert_eq!(book.pending(RECORD_LIMIT).iter().filter(|item| item.item["generation"] == json!(1)).count(), 0);
    }

    #[test]
    fn reason_names_follow_the_specification() {
        assert_eq!(reason_name(Reason::Close(close_reason::CARD_LOST)), "card_lost");
        assert_eq!(reason_name(Reason::Close(close_reason::NORMAL)), "normal");
        assert_eq!(reason_name(Reason::Error(error_code::UNKNOWN_ROUTE)), "error_unknown_route");
        assert_eq!(reason_name(Reason::Error(error_code::SEQUENCE_GAP)), "error_sequence_gap");
        let names: Vec<&str> = (1..=10).map(close_name).collect();
        assert_eq!(names[5..8], ["path_degraded", "line_lost", "card_lost"]);
        assert_eq!((1..=10).map(error_name).filter(|name| *name == "unknown").count(), 0);
    }
}
