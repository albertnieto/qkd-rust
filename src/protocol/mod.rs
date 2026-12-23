//! The post-processing protocol as two state machines, [`Alice`] and [`Bob`].
//!
//! The library opens no connection. Each side takes a received frame and
//! returns the frames to send, so any transport can carry them (TCP, a P2P
//! overlay, a file). Each side gets the raw data of the quantum channel as
//! input: from hardware, or from [`crate::sim`].
//!
//! The connection must deliver frames completely and in order. Secrecy and
//! authenticity of the frames are not needed: they are public, and the
//! transcript is authenticated at the end with the pre-shared key.

mod alice;
mod bob;
mod common;
mod config;
mod frames;
mod sifting;

pub use alice::Alice;
pub use bob::Bob;
pub use config::*;
pub use frames::abort_frame;
