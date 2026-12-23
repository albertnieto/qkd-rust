//! Errors. Every error ends the session without a key.

use std::fmt;

/// Why a session stopped.
#[derive(Debug, Clone, PartialEq)]
pub enum Error {
    /// The two sides have different settings.
    Incompatible(String),
    /// The settings or the data given to the library are not usable.
    Invalid(String),
    /// The error rate is above the limit.
    Eavesdropper,
    /// Not enough secret bits, or a fixed-length threshold was missed.
    NotEnoughKey(String),
    /// Bob's detection rate depends on his basis.
    DetectorMismatch,
    /// LDPC decoding found no solution.
    CorrectionFailed,
    /// The corrected keys differ.
    KeyMismatch,
    /// The public messages were changed or came from someone else.
    AuthFailed,
    /// The peer sent something that does not fit the protocol.
    Protocol(String),
    /// The peer stopped and said why.
    PeerAborted(String),
    /// Pre-shared key or connection problem.
    Io(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Incompatible(s) => write!(f, "incompatible peers: {s}"),
            Error::Invalid(s) => write!(f, "invalid input: {s}"),
            Error::Eavesdropper => write!(f, "error rate too high: possible eavesdropper"),
            Error::NotEnoughKey(s) => write!(f, "not enough secret key: {s}"),
            Error::DetectorMismatch => write!(f, "detection rate depends on the basis"),
            Error::CorrectionFailed => write!(f, "error correction failed"),
            Error::KeyMismatch => write!(f, "corrected keys differ"),
            Error::AuthFailed => write!(f, "authentication failed"),
            Error::Protocol(s) => write!(f, "protocol error: {s}"),
            Error::PeerAborted(s) => write!(f, "peer stopped: {s}"),
            Error::Io(s) => write!(f, "i/o error: {s}"),
        }
    }
}

impl std::error::Error for Error {}

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Error::Io(e.to_string())
    }
}
