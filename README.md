# qkd-rust

**An open-source Rust library that turns the raw data of quantum key
distribution (QKD) into secret keys, with security math we want experts to
check.**

> **Not reviewed. Do not use it to protect real data.** No outside expert has
> checked the security math or the code. It was written with AI assistance. If
> you know QKD security proofs, your help is what this project needs most.

## What it does

You give each side the raw data of the quantum channel (what was sent, what was
detected), from hardware or from the built-in simulator. The library does the
rest and returns the same secret key on both sides, or an error and no key:

sifting → parameter estimation → error correction → key check →
privacy amplification → authentication

| Protocol | What it is | Key length from |
| --- | --- | --- |
| BB84, ideal single photons | Alice sends, Bob measures | Tomamichel et al. 2012 |
| BB84, decoy states | The same with a weak laser | Lim et al. 2014 |
| BBM92 | A source sends entangled pairs, both measure | Tomamichel et al. 2012 |
| Six-state | BB84 with a third basis as an extra check | the BB84 formula (no longer key) |
| MDI-QKD | **Experimental model only, makes no key** | an unpublished estimate |

- **Two ways to correct errors**: Cascade (default) reveals fewer bits; LDPC
  needs one message.
- **Finite-key bounds** for ideal single photons (Tomamichel et al. 2012) and
  decoy states (Lim et al. 2014), with outward-rounded arithmetic.
- **Fixed-length mode**: the key length is agreed before the session.
- **No networking inside.** Each side takes a message and returns messages, so
  any transport works, including peer-to-peer ones.
- **No `unsafe` code.**

## Try it

```sh
cargo run --release --example tcp    # two parties over a real TCP connection
cargo run --release -p qkd-cli -- run --protocol decoy
cargo run --release -p qkd-cli -- sweep --protocol bbm92 --from 0 --to 60 --step 15
cargo run --release -p qkd-cli -- help
cargo test --workspace
```

```rust
use qkd_rust::protocol::{Alice, Auth, Bob, Config};
use qkd_rust::transport::{run_alice, run_bob};

// On each computer, with its own data and a copy of the same key pool file:
let mut alice = Alice::new(Config::decoy(), Auth::Psk(pool), sent)?;
let outcome = run_alice(&mut alice, &mut tcp_stream)?;
```

Without a connection helper, call `Alice::start`, then pass every received
message to `handle` and send what it returns.

## Deliver keys to other programs

[`kme/`](kme/) is a key delivery server in the style of ETSI GS QKD 014.

## Use from other languages

[`python/`](python/) is a Python package. `ffi/` builds a C library (`cargo build --release -p qkd-ffi`), with the header
in `ffi/include/qkd.h`. [qp2p-go](https://github.com/albertnieto/qp2p-go) uses
it from Go.

## Help wanted

MDI-QKD, BBM92, six-state, LDPC and the server are newer than the rest and have
had less testing.

Open questions where an expert's answer would matter most:

1. Is the fixed-length mode sound with the Lim et al. formula, or does it need
   the formula of Wiesemann et al.?
2. Is a limit on parity bits, fixed from public data before error correction, a
   sound way to account for error correction leakage?
3. Can the bound of Mannalath, Zapatero and Curty replace Serfling's inequality
   in the phase error step?

See [SECURITY.md](SECURITY.md) for every assumption.

## Related projects

Other open-source work you should know. Which one fits you depends on what you
need. [DIFFERENCES.md](DIFFERENCES.md) compares them.

- [plutoniumm/qkd](https://github.com/plutoniumm/qkd): Rust core with Python
  API; simulator and key rates for many protocols
- [jdanielescanez/qkd](https://github.com/jdanielescanez/qkd): Rust protocol
  simulator
- [qcrypto](https://github.com/jorgegardiaz/qcrypto): Rust framework for
  quantum cryptography protocols
- [openQKDsecurity](https://github.com/nlutkenhaus/openQKDsecurity): MATLAB
  numerical security proofs and key rates
- [KlenM/Finite-key-Decoy-state-QKD](https://github.com/KlenM/Finite-key-Decoy-state-QKD):
  Python decoy-state finite-key formulas
- [gftea/cascade-protocol](https://github.com/gftea/cascade-protocol): Cascade
  in Rust
- [ibqkd-postproc](https://github.com/raoyizhou/ibqkd-postproc): Cascade and
  privacy amplification in C++
- [randextract](https://github.com/cryptohslu/randextract): reference
  implementations of privacy amplification
- [qkd_kme_server](https://github.com/thomasarmel/qkd_kme_server): ETSI QKD 014
  key delivery in Rust

This library started as the core of
[qp2p-go](https://github.com/albertnieto/qp2p-go).

## License

Apache-2.0.
