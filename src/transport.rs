//! Helpers for running a session over any `Read + Write` stream. Frames are
//! sent with a 4-byte length in front.

use crate::error::Error;
use crate::protocol::{abort_frame, Alice, Bob, Outcome, MAX_FRAME};
use std::io::{Read, Write};

fn write(stream: &mut impl Write, frames: &[Vec<u8>]) -> Result<(), Error> {
    for f in frames {
        stream.write_all(&(f.len() as u32).to_le_bytes())?;
        stream.write_all(f)?;
    }
    stream.flush()?;
    Ok(())
}

fn read(stream: &mut impl Read) -> Result<Vec<u8>, Error> {
    let mut len = [0; 4];
    stream.read_exact(&mut len)?;
    let len = u32::from_le_bytes(len) as usize;
    if len > MAX_FRAME {
        return Err(Error::Protocol("frame too large".into()));
    }
    let mut out = vec![0; len];
    stream.read_exact(&mut out)?;
    Ok(out)
}

macro_rules! run {
    ($party:ident, $stream:ident) => {{
        loop {
            if let Some(out) = $party.outcome() {
                return Ok(out.clone());
            }
            let frame = read($stream)?;
            match $party.handle(&frame) {
                Ok(out) => write($stream, &out)?,
                Err(e) => {
                    if !matches!(e, Error::PeerAborted(_)) {
                        let _ = write($stream, &[abort_frame(&e)]);
                    }
                    return Err(e);
                }
            }
        }
    }};
}

/// Runs Alice's side until it has a key or an error.
pub fn run_alice<S: Read + Write>(alice: &mut Alice, stream: &mut S) -> Result<Outcome, Error> {
    let first = alice.start()?;
    write(stream, &first)?;
    run!(alice, stream)
}

/// Runs Bob's side until it has a key or an error.
pub fn run_bob<S: Read + Write>(bob: &mut Bob, stream: &mut S) -> Result<Outcome, Error> {
    run!(bob, stream)
}
