//! The node epoch (NL-19): a persisted, strictly increasing `u32`. Every process start
//! takes the next value and commits it durably before the node accepts or dials any
//! channel, so a restarted node never reuses an epoch that a late envelope could match.

use std::fs::{self, File};
use std::io::{self, Write};
use std::path::Path;

/// Take the next epoch from the file at `path` and commit it before returning it.
///
/// A missing file starts at 1. A file that does not hold an epoch, or holds the last
/// `u32`, is an error: a node that cannot tell its previous epoch must not start.
pub fn advance(path: &Path) -> io::Result<u32> {
    let previous = match fs::read_to_string(path) {
        Ok(text) => text
            .trim()
            .parse::<u32>()
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "the epoch file does not hold an epoch"))?,
        Err(error) if error.kind() == io::ErrorKind::NotFound => 0,
        Err(error) => return Err(error),
    };
    let next =
        previous.checked_add(1).ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "the epoch is exhausted"))?;
    let mut staged = path.as_os_str().to_owned();
    staged.push(".next");
    let staged = Path::new(&staged);
    {
        let mut file = File::create(staged)?;
        file.write_all(format!("{next}\n").as_bytes())?;
        file.sync_all()?;
    }
    fs::rename(staged, path)?;
    // The rename is durable once the directory that holds the file is.
    let directory = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    File::open(directory)?.sync_all()?;
    Ok(next)
}
