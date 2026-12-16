//! Card exchange tracking, as `goipcontrol/card_diagnostics.py` `Trace` defines it.
//!
//! The phase drives relay decisions (PPS repeats, GET RESPONSE repeats and caching);
//! the entries are the bounded diagnostics that the owner reports.

use crate::atr;

pub const DEFAULT_PPS: [u8; 3] = [0xFF, 0x00, 0xFF];
const READ: [u8; 4] = [0xB0, 0xB2, 0xC0, 0xF2];
const WRITE: [u8; 4] = [0xA4, 0x88, 0xD6, 0xDC];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    Opaque,
    Startup,
    Pps,
    Ready,
    Read,
    Response,
    WriteHeader,
    WriteData,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Response {
    Pps,
    Procedure,
    Status,
    Fragment,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub direction: &'static str,
    pub kind: &'static str,
    pub size: usize,
    pub code: Option<String>,
    pub wire: Option<Vec<u8>>,
}

pub fn hex_bytes(value: &[u8]) -> String {
    value.iter().map(|byte| format!("{byte:02X}")).collect::<Vec<_>>().join(" ")
}

#[derive(Debug, Clone)]
pub struct Trace {
    pub phase: Phase,
    instruction: Option<u8>,
    width: usize,
    pending_select: Option<Vec<u8>>,
    select_result_pending: bool,
    pub show_response: bool,
    pub entries: Vec<Entry>,
}

impl Default for Trace {
    fn default() -> Self {
        Self {
            phase: Phase::Opaque,
            instruction: None,
            width: 0,
            pending_select: None,
            select_result_pending: false,
            show_response: false,
            entries: Vec::new(),
        }
    }
}

impl Trace {
    pub fn add(
        &mut self,
        direction: &'static str,
        kind: &'static str,
        size: usize,
        code: Option<String>,
        wire: Option<&[u8]>,
    ) {
        self.entries.push(Entry { direction, kind, size, code, wire: wire.map(<[u8]>::to_vec) });
    }

    fn opaque(&mut self) {
        self.phase = Phase::Opaque;
        self.pending_select = None;
        self.select_result_pending = false;
        self.show_response = false;
    }

    pub fn reset(&mut self) {
        self.opaque();
        self.add("to_card", "reset", 0, None, None);
    }

    pub fn atr(&mut self, raw: &[u8], decode_t0: bool) {
        let Some(parsed) = atr::parse(raw) else {
            self.add("from_card", "fragment", raw.len(), None, None);
            return;
        };
        self.add("from_card", "atr", raw.len(), None, Some(raw));
        if decode_t0 && parsed.has_only_t0() {
            self.phase = Phase::Startup;
        }
    }

    pub fn command(&mut self, data: &[u8]) {
        if matches!(self.phase, Phase::Startup | Phase::Pps) && data == DEFAULT_PPS {
            self.phase = Phase::Pps;
            self.add("to_card", "pps", data.len(), None, Some(data));
            return;
        }
        if self.phase == Phase::WriteData && data.len() == self.width {
            self.phase = Phase::Response;
            self.add("to_card", "fragment", data.len(), None, None);
            return;
        }
        if self.phase == Phase::Response && self.pending_select.as_deref() == Some(data) {
            self.add("to_card", "command", data.len(), Some(hex_bytes(&data[..5])), Some(data));
            return;
        }
        if matches!(self.phase, Phase::Startup | Phase::Ready) && self.read_header(data) {
            let safe_select = self.instruction == Some(0xA4) && data[2..5] == [0x00, 0x00, 0x02] && data.len() == 7;
            self.pending_select = safe_select.then(|| data.to_vec());
            let wire = self.pending_select.clone();
            self.add("to_card", "command", data.len(), Some(hex_bytes(&data[..5])), wire.as_deref());
            return;
        }
        self.opaque();
        self.add("to_card", "fragment", data.len(), None, None);
    }

    fn read_header(&mut self, data: &[u8]) -> bool {
        if data.len() < 5 || !matches!(data[0], 0x00 | 0x80 | 0xA0) {
            return false;
        }
        let (ins, p3) = (data[1], data[4]);
        if READ.contains(&ins) && data.len() == 5 {
            self.phase = Phase::Read;
            self.width = if p3 == 0 { 256 } else { p3 as usize };
        } else if WRITE.contains(&ins) && p3 != 0 && (data.len() == 5 || data.len() == 5 + p3 as usize) {
            self.phase = if data.len() == 5 { Phase::WriteHeader } else { Phase::Response };
            self.width = p3 as usize;
        } else {
            return false;
        }
        self.instruction = Some(ins);
        self.show_response = self.select_result_pending && ins == 0xC0;
        self.select_result_pending = false;
        true
    }

    pub fn response(&mut self, data: &[u8]) -> Response {
        if self.phase == Phase::Pps && data == &DEFAULT_PPS[1..] {
            self.phase = Phase::Ready;
            self.add("from_card", "pps", data.len(), None, Some(data));
            return Response::Pps;
        }
        let exchange = matches!(self.phase, Phase::Read | Phase::Response | Phase::WriteHeader);
        if exchange && data == [0x60] {
            self.add("from_card", "procedure", 1, None, Some(data));
            return Response::Procedure;
        }
        if self.phase == Phase::WriteHeader && self.instruction.is_some_and(|ins| data == [ins]) {
            self.phase = Phase::WriteData;
            self.add("from_card", "procedure", 1, None, Some(data));
            return Response::Procedure;
        }
        if exchange {
            let exact = data.len() == 2
                || (self.phase == Phase::Read && data.len() == self.width + 3 && Some(data[0]) == self.instruction);
            let sw1 = data.len().checked_sub(2).map(|at| data[at]);
            if exact && sw1.is_some_and(|sw1| sw1 != 0x60 && matches!(sw1 >> 4, 6 | 9)) {
                let sw1 = sw1.unwrap();
                self.phase = Phase::Ready;
                self.pending_select = None;
                self.select_result_pending = self.instruction == Some(0xA4) && matches!(sw1, 0x61 | 0x9F);
                let shown = self.show_response.then_some(data);
                self.add("from_card", "status", data.len(), Some(hex_bytes(&data[data.len() - 2..])), shown);
                return Response::Status;
            }
        }
        self.opaque();
        self.add("from_card", "fragment", data.len(), None, None);
        Response::Fragment
    }
}
