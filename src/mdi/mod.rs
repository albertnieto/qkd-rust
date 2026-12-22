//! **Experimental** model of measurement-device-independent QKD (MDI-QKD, Lo,
//! Curty and Qi 2012). Alice and Bob each send weak laser pulses to a relay,
//! Charlie, who need not be trusted and announces when his measurement
//! succeeded. A flaw or an attack in the *detectors* then tells Eve nothing.
//!
//! This is a port of `pkg/mdi` of the Go project
//! [qp2p-go](https://github.com/albertnieto/qp2p-go), and it is **less than
//! the other protocols** of this library:
//!
//! - There is a simulation and an estimate of the key length. There is no
//!   session between parties and **no key is made**. A key needs about 10^11
//!   pulses, far more than a session of this library can hold.
//! - Error correction is only modelled (1.16·n·h(e) bits).
//! - The estimate ([`estimate`]) was derived by the author of qp2p-go. It is
//!   not the bound of Curty et al. (Nat. Commun. 5, 3732, 2014), it merges the
//!   Bell states into one stream, and nobody outside has reviewed it.

mod bound;
mod model;
mod simplex;

pub use bound::{estimate, Estimate, Security, CUTOFF};
pub use model::{expected, simulate, Charlie, Counts, HonestRelay, Params, Truth, X, Z};
