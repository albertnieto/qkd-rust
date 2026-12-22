//! Decoy-state BB84 post-processing with finite-key bounds.
//!
//! Give [`protocol::Alice`] what was sent and [`protocol::Bob`] what was
//! detected, carry their frames over any connection, and both get the same
//! secret key, or an error and no key.
//!
//! **No outside expert has reviewed this library. Do not use it to protect real
//! data.** See SECURITY.md.
//!
//! ```
//! use qkd_rust::protocol::{Alice, Auth, Bob, Config, Source};
//! use qkd_rust::{psk::Pool, sim};
//!
//! let cfg = Config::single();
//! let link = sim::Link::default();
//! let (sent, measured) = sim::simulate(120_000, 0.3, Source::Single, &cfg.decoy, &link);
//! let pool = Pool::generate(1024);
//! let mut alice = Alice::new(cfg.clone(), Auth::Psk(pool.clone()), sent)?;
//! let mut bob = Bob::new(cfg, Auth::Psk(pool), measured)?;
//!
//! let mut to_bob = alice.start()?;
//! while !to_bob.is_empty() {
//!     let mut to_alice = Vec::new();
//!     for frame in &to_bob {
//!         to_alice.extend(bob.handle(frame)?);
//!     }
//!     to_bob.clear();
//!     for frame in &to_alice {
//!         to_bob.extend(alice.handle(frame)?);
//!     }
//! }
//! assert_eq!(alice.outcome().unwrap().key, bob.outcome().unwrap().key);
//! # Ok::<(), qkd_rust::error::Error>(())
//! ```

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod bits;
pub mod cascade;
pub mod decoy;
pub mod error;
pub mod fixed;
pub mod hash;
pub mod interval;
pub mod ldpc;
pub mod mdi;
pub mod protocol;
pub mod psk;
pub mod random;
pub mod security;
pub mod sim;
pub mod transport;
