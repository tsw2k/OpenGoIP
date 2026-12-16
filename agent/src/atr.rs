//! Direct-convention ATR framing, as `goipcore/card_transport.py` `ATR` defines it.

pub const MAX_ATR: usize = 33;

/// Protocols announced by a valid ATR, as a bit set (bit n = T=n).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Atr {
    pub protocols: u16,
}

impl Atr {
    pub fn has_only_t0(&self) -> bool {
        // `protocols - {15} == {0}`
        self.protocols & !(1 << 15) == 1
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvalidAtr;

/// `ATR.layout`: Ok(None) while TD bytes are still missing, Err when the ATR is invalid.
pub fn layout(raw: &[u8]) -> Result<Option<(usize, u16)>, InvalidAtr> {
    if !raw.is_empty() && raw[0] != 0x3B {
        return Err(InvalidAtr);
    }
    if raw.len() < 2 {
        return Ok(None);
    }
    let format = raw[1];
    let mut flags = format >> 4;
    let historical = (format & 0x0F) as usize;
    let mut offset = 2usize;
    let mut protocols: u16 = 0;
    while flags != 0 {
        offset += (flags & 7).count_ones() as usize;
        if offset > MAX_ATR || (flags & 8 != 0 && offset == MAX_ATR) {
            return Err(InvalidAtr);
        }
        if flags & 8 != 0 {
            if offset >= raw.len() {
                return Ok(None);
            }
            let descriptor = raw[offset];
            protocols |= 1 << (descriptor & 0x0F);
            flags = descriptor >> 4;
            offset += 1;
        } else {
            break;
        }
    }
    let length = offset + historical + usize::from(protocols & !1 != 0);
    if length > MAX_ATR {
        return Err(InvalidAtr);
    }
    Ok(Some((length, if protocols == 0 { 1 } else { protocols })))
}

/// `valid_atr`: the parsed ATR, or None.
pub fn parse(raw: &[u8]) -> Option<Atr> {
    let (length, protocols) = layout(raw).ok()??;
    if raw.len() != length {
        return None;
    }
    if protocols & !1 != 0 && raw[1..].iter().fold(0u8, |acc, byte| acc ^ byte) != 0 {
        return None;
    }
    Some(Atr { protocols })
}
