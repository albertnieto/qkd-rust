//! The pre-shared key pool that authenticates the public messages. Both sides
//! start with a copy. Used bytes are deleted and never handed out again; each
//! successful session puts new key back.

use crate::error::Error;
use crate::random::Rng;
use std::io::Write;
use std::path::{Path, PathBuf};
use zeroize::{Zeroize, Zeroizing};

const MAGIC: &[u8; 8] = b"QKDPSK1\n";

impl Drop for Pool {
    fn drop(&mut self) {
        self.material.zeroize();
    }
}

/// A pool of shared secret bytes.
#[derive(Clone)]
pub struct Pool {
    path: Option<PathBuf>,
    id: [u8; 16],
    used: u64,
    material: Vec<u8>,
}

impl Pool {
    /// A new in-memory pool of `size` random bytes.
    pub fn generate(size: usize) -> Pool {
        let mut rng = Rng::default();
        let mut id = [0; 16];
        id.copy_from_slice(&rng.bytes(16));
        Pool {
            path: None,
            id,
            used: 0,
            material: rng.bytes(size),
        }
    }

    /// Reads a pool file; later changes are written back to it.
    pub fn load(path: &Path) -> Result<Pool, Error> {
        let data = Zeroizing::new(std::fs::read(path)?);
        if data.len() < 32 || &data[..8] != MAGIC {
            return Err(Error::Io("not a pre-shared key file".into()));
        }
        let mut id = [0; 16];
        id.copy_from_slice(&data[8..24]);
        let mut used = [0; 8];
        used.copy_from_slice(&data[24..32]);
        Ok(Pool {
            path: Some(path.into()),
            id,
            used: u64::from_le_bytes(used),
            material: data[32..].to_vec(),
        })
    }

    /// Writes the pool to a file readable only by its owner.
    pub fn save_as(&mut self, path: &Path) -> Result<(), Error> {
        self.path = Some(path.into());
        self.save()
    }

    fn save(&self) -> Result<(), Error> {
        let Some(path) = &self.path else { return Ok(()) };
        // Write a new file and rename it, so a crash never leaves half a pool.
        let mut tmp = path.clone().into_os_string();
        tmp.push(format!(".{:016x}.tmp", Rng::default().word()));
        let tmp = PathBuf::from(tmp);
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let result = options.open(&tmp).and_then(|mut f| {
            f.write_all(MAGIC)?;
            f.write_all(&self.id)?;
            f.write_all(&self.used.to_le_bytes())?;
            f.write_all(&self.material)?;
            f.sync_all()?;
            std::fs::rename(&tmp, path)
        });
        if result.is_err() {
            let _ = std::fs::remove_file(&tmp);
        }
        Ok(result?)
    }

    /// Identifies the pool; both sides must have the same one.
    pub fn id(&self) -> [u8; 16] {
        self.id
    }

    /// Position of the next unused byte.
    pub fn position(&self) -> u64 {
        self.used
    }

    /// Unused bytes left.
    pub fn available(&self) -> usize {
        self.material.len()
    }

    /// Takes `n` bytes starting at position `at`, and saves before returning.
    pub fn take(&mut self, at: u64, n: usize) -> Result<Vec<u8>, Error> {
        let exhausted = || Error::Io("pre-shared key pool exhausted or position already used".into());
        let skip = at.checked_sub(self.used).ok_or_else(exhausted)?;
        let skip = usize::try_from(skip).map_err(|_| exhausted())?;
        let end = skip
            .checked_add(n)
            .filter(|e| *e <= self.material.len())
            .ok_or_else(exhausted)?;
        let out = self.material[skip..end].to_vec();
        let rest = self.material[end..].to_vec();
        self.material.zeroize();
        self.material = rest;
        self.used = at + n as u64;
        self.save()?;
        Ok(out)
    }

    /// Adds new secret bytes and saves.
    pub fn append(&mut self, b: &[u8]) -> Result<(), Error> {
        // Copy by hand: growing in place could leave the old bytes in memory.
        let mut grown = Vec::with_capacity(self.material.len() + b.len());
        grown.extend_from_slice(&self.material);
        grown.extend_from_slice(b);
        self.material.zeroize();
        self.material = grown;
        self.save()
    }
}
