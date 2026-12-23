//! The messages the two sides exchange.

use super::config::Config;
use crate::cascade::Request;
use crate::error::Error;
use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize)]
pub(super) enum Frame {
    Hello {
        version: u32,
        config: Config,
        pool: Option<([u8; 16], u64)>,
    },
    Detect {
        slots: u64,
        detected: Vec<u8>,
        bases: Vec<u8>,
    },
    Sift {
        bases: Vec<u8>,
        /// Alice's detections (BBM92), else empty.
        detected: Vec<u8>,
        intensities: Vec<u8>,
        key_mask: Vec<u8>,
        test_mask: Vec<u8>,
        test_bits: Vec<u8>,
    },
    TestBits(Vec<u8>),
    Proceed,
    /// LDPC: Alice's parities.
    Syndrome {
        seed: [u8; 32],
        bits: Vec<u8>,
    },
    Ask(Request),
    Parities {
        count: u64,
        bits: Vec<u8>,
    },
    Corrected,
    Verify {
        seed: Vec<u8>,
        hash: Vec<u8>,
    },
    Verified(bool),
    Amplify {
        length: u64,
        seed: Vec<u8>,
    },
    Tag([u8; 16]),
    Done,
    Abort(String),
}

/// The frame telling the peer why this side stopped.
pub fn abort_frame(e: &Error) -> Vec<u8> {
    postcard::to_stdvec(&Frame::Abort(e.to_string())).unwrap_or_default()
}
