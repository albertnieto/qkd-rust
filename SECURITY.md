# Security

**Status: not reviewed by anyone outside the project. Do not use it to protect
real data.** Please report problems in a GitHub issue.

## What must be true for a key to be secret

| Assumption | If it fails |
| --- | --- |
| The two key pool files were shared in a safe way and each byte is used once | An attacker can pretend to be the other side |
| Single mode: every pulse has one photon. Decoy mode: phase-randomised laser pulses with exactly the announced intensities | The bound is wrong |
| Bob's detection probability does not depend on his basis | The bound is wrong. The library only notices a large bias |
| BBM92: the two assumptions above hold for both sides' detectors. The pair source need not be trusted | The bound is wrong |
| No other device flaws (blinding, timing, Trojan horse) | An attacker can read or control the key. Software cannot fix this |
| The operating system's randomness is good | All secrets can be guessed |
| The finite-key theorems are right and apply to this code | The key length is wrong |

## Protocols

- **BB84**: prepare and measure.
- **BBM92**: the single-photon bound of Tomamichel et al. with entangled pairs.
  Alice's detector now matters in the same way as Bob's. The simulator ignores
  multiple pairs in one slot.
- **Six-state**: the key length is BB84's, from the errors in the test basis (X).
  The third basis (Y) is only an extra check that can stop a session. A full
  six-state analysis would allow a longer key; this library does not claim it.
- **BBM92 and six-state** have no decoy states and have had even less testing
  than BB84.

## MDI-QKD

`qkd_rust::mdi` is only a model and an estimate. It makes no key. The estimate
was derived by the author of qp2p-go, is not a published bound and has had no
review. Do not treat its numbers as a security claim.

## Open points

- The default mode picks the key length from the observed data (variable
  length). Fixed-length proofs do not cover that (arXiv:2405.16578).
- The sharp bound (arXiv:2410.04095) was checked numerically in qp2p-go, not
  re-derived.
- `Bound::Paper` is not a true bound (arXiv:2502.10340). Use it only to compare.
- The Hoeffding terms use the counts observed in the random sample.
- The interval arithmetic assumes IEEE 754 `f64` with rounding to nearest.
- The simulator draws Poisson photon numbers with an error of about 1e-15. It
  is a simulator; real hardware replaces it.
- The library erases keys and raw key bits from its own memory after use. This
  is best effort: it cannot erase copies made by the caller, the operating
  system (swap) or the compiler.
- `handle` expects frames in order. It does not limit how long a session takes.
