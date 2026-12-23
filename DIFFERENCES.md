# How this differs from related projects

Looked at on 2026-12-22. "Read" means documentation or parts of the source were
opened; "description" means only the repository or package description. Other
projects may have changed, or may do things we did not find. Please open an
issue if something here is wrong.

| Project | What it is | What it has that we lack | What we do differently | Checked |
| --- | --- | --- | --- | --- |
| [plutoniumm/qkd](https://github.com/plutoniumm/qkd) | Simulator and key-rate calculator, Rust core, Python API, MIT | Many more protocols (CV, SARG04 and others), GPU kernels, validation against experiments | We run the protocol as two parties exchanging messages; we found no such session in it. It evaluates the Lim et al. bound as published and says so; our default replaces the step that is not a true bound | Read |
| [jdanielescanez/qkd](https://github.com/jdanielescanez/qkd) | Protocol simulator in Rust, MIT | B92 and custom protocols | Finite-key decoy-state analysis (its description names none) | Description |
| [qcrypto](https://github.com/jorgegardiaz/qcrypto) | Protocol design and simulation framework in Rust | General quantum states and channels, more protocols | Finite-key bounds (its readme shows none) | Description |
| [openQKDsecurity](https://github.com/nlutkenhaus/openQKDsecurity) | MATLAB numerical proofs, MIT | A general proof method by research experts | We run a session; we do not prove anything new | Description |
| [KlenM/Finite-key-Decoy-state-QKD](https://github.com/KlenM/Finite-key-Decoy-state-QKD) | Python decoy finite-key formulas | | Used as a cross-check in qp2p-go | Read |
| [gftea/cascade-protocol](https://github.com/gftea/cascade-protocol), [ibqkd-postproc](https://github.com/raoyizhou/ibqkd-postproc), [randextract](https://github.com/cryptohslu/randextract) | One or two post-processing steps | Focused and, for some, faster implementations | The whole chain with its key length | Description |
| ETSI QKD 014 software, such as [qkd_kme_server](https://github.com/thomasarmel/qkd_kme_server) | Delivers keys that QKD devices already made | A mature key delivery server | We make the key; our small server is a minimal one | Description |

## Differences from qp2p-go

| | qp2p-go (Go) | qkd-rust |
| --- | --- | --- |
| Arithmetic | 1200-bit intervals | `f64` intervals rounded outward |
| Networking | built in | none in the library; you carry the messages |
| BBM92, six-state, LDPC, key delivery server | no | yes |
| Input | simulated inside | raw data from you, simulator separate |
| Eve simulation, `plan`, chat encryption | yes | no |
| MDI-QKD (model only) | yes | yes, ported from qp2p-go |
| Messages | JSON | binary; the two cannot talk to each other |

## Differences from Lim et al. 2014 (default bound)

- ε_sec is split over 31 events, not 21, to include the test-basis bounds.
- Serfling's inequality bounds the phase error, not the γ function.
- The error correction cost is a limit fixed before correction starts.
- Sample sizes are fixed, and the sample is chosen at random after sifting.
