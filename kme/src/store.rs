//! The key file. Both servers start with the same bytes. A key is handed out
//! once: its bytes are overwritten with zeros in the file before it leaves.
//!
//! Side `a` makes new keys from the first half of the file and side `b` from
//! the second, so the two never pick the same bytes without talking.
//!
//! A key ID carries the position and length of the key and 8 secret bytes from
//! the file, so the other side finds the key and nobody can make up an ID.

use std::fs::{File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::Path;
use zeroize::{Zeroize, Zeroizing};

/// Secret bytes in front of each key that go into its ID.
const CHECK: usize = 8;

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Side {
    A,
    B,
}

pub struct Store {
    file: File,
    data: Zeroizing<Vec<u8>>,
    side: Side,
}

pub struct Key {
    pub id: String,
    pub bytes: Zeroizing<Vec<u8>>,
}

fn format_id(b: &[u8; 16]) -> String {
    let hex: String = b.iter().map(|x| format!("{x:02x}")).collect();
    format!(
        "{}-{}-{}-{}-{}",
        &hex[..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..]
    )
}

fn parse_id(id: &str) -> Option<[u8; 16]> {
    let groups: Vec<&str> = id.split('-').collect();
    if groups.iter().map(|g| g.len()).collect::<Vec<_>>() != [8, 4, 4, 4, 12] {
        return None;
    }
    let hex = groups.concat();
    if !hex.bytes().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    let mut out = [0; 16];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(out)
}

impl Store {
    pub fn open(path: &Path, side: Side) -> io::Result<Store> {
        let mut file = OpenOptions::new().read(true).write(true).open(path)?;
        let mut data = Zeroizing::new(Vec::new());
        file.read_to_end(&mut data)?;
        Ok(Store { file, data, side })
    }

    /// The half this side makes keys from.
    fn own_half(&self) -> (usize, usize) {
        let middle = self.data.len() / 2;
        match self.side {
            Side::A => (0, middle),
            Side::B => (middle, self.data.len()),
        }
    }

    /// First unused position of this side's half (used bytes are zero).
    fn cursor(&self) -> usize {
        let (start, end) = self.own_half();
        self.data[start..end]
            .iter()
            .position(|&b| b != 0)
            .map_or(end, |i| start + i)
    }

    /// How many more keys of `len` bytes this side can make.
    pub fn available(&self, len: usize) -> usize {
        (self.own_half().1 - self.cursor()) / (len + CHECK)
    }

    /// Zeroes the range in the file and in memory, and syncs.
    fn erase(&mut self, from: usize, to: usize) -> io::Result<()> {
        self.data[from..to].zeroize();
        self.file.seek(SeekFrom::Start(from as u64))?;
        self.file.write_all(&self.data[from..to])?;
        self.file.sync_data()
    }

    /// Makes `count` new keys of `len` bytes, or none if there are too few.
    pub fn take(&mut self, count: usize, len: usize) -> io::Result<Option<Vec<Key>>> {
        if len == 0 || len > usize::from(u16::MAX) || self.available(len) < count {
            return Ok(None);
        }
        let start = self.cursor();
        let keys = (0..count)
            .map(|i| {
                let at = start + i * (len + CHECK);
                let mut id = [0; 16];
                id[..6].copy_from_slice(&(at as u64).to_be_bytes()[2..]);
                id[6..8].copy_from_slice(&(len as u16).to_be_bytes());
                id[8..].copy_from_slice(&self.data[at..at + CHECK]);
                Key {
                    id: format_id(&id),
                    bytes: Zeroizing::new(self.data[at + CHECK..at + CHECK + len].to_vec()),
                }
            })
            .collect();
        self.erase(start, start + count * (len + CHECK))?;
        Ok(Some(keys))
    }

    /// Position and length behind an ID made by the other side, if valid and
    /// not yet used.
    fn find(&self, id: &str) -> Option<(usize, usize)> {
        let id = parse_id(id)?;
        let mut at = [0; 8];
        at[2..].copy_from_slice(&id[..6]);
        let at = usize::try_from(u64::from_be_bytes(at)).ok()?;
        let len = usize::from(u16::from_be_bytes([id[6], id[7]]));
        let end = at.checked_add(CHECK)?.checked_add(len)?;
        let (own_start, own_end) = self.own_half();
        let in_own_half = at < own_end && end > own_start;
        if len == 0 || end > self.data.len() || in_own_half {
            return None;
        }
        let check = &self.data[at..at + CHECK];
        let differ = check.iter().zip(&id[8..]).fold(0, |d, (a, b)| d | (a ^ b));
        (differ == 0 && check.iter().any(|&b| b != 0)).then_some((at, len))
    }

    /// The keys behind `ids`: all of them, or none if one is unknown.
    pub fn redeem(&mut self, ids: &[String]) -> io::Result<Option<Vec<Key>>> {
        let mut found: Vec<(usize, usize)> = Vec::new();
        for id in ids {
            match self.find(id) {
                // The same or overlapping keys cannot be asked for twice.
                Some((at, len)) if found.iter().all(|&(a, l)| at + CHECK + len <= a || a + CHECK + l <= at) => {
                    found.push((at, len));
                }
                _ => return Ok(None),
            }
        }
        let keys = found
            .iter()
            .zip(ids)
            .map(|(&(at, len), id)| Key {
                id: id.clone(),
                bytes: Zeroizing::new(self.data[at + CHECK..at + CHECK + len].to_vec()),
            })
            .collect();
        for &(at, len) in &found {
            self.erase(at, at + CHECK + len)?;
        }
        Ok(Some(keys))
    }
}
