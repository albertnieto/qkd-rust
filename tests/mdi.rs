//! The experimental MDI-QKD estimate: its bounds against a simulation, cheating
//! relays, and values from the Go implementation it was ported from.

use qkd_rust::mdi::*;
use qkd_rust::random::Rng;

fn params(pulses: u64, eta: f64) -> Params {
    Params {
        pulses,
        eta_a: eta,
        eta_b: eta,
        ..Params::default()
    }
}

fn run(p: &Params, c: &Counts) -> Estimate {
    estimate(c, p, &Security::default(), c.n[Z][0][0] / 2).unwrap()
}

#[test]
fn bounds_are_on_the_safe_side() {
    let p = params(3_000_000, 1.0);
    let (c, truth) = simulate(&p, &HonestRelay::default()).unwrap();
    let r = run(&p, &c);
    assert!(r.single_key_basis <= truth.single[Z] as f64, "{r:?}");
    assert!(r.single_test_basis <= truth.single[X] as f64, "{r:?}");
    assert!(r.single_errors >= truth.wrong_single[X] as f64, "{r:?}");
}

#[test]
fn cheating_relays_get_no_key() {
    let p = params(3_000_000, 1.0);
    let always = |_: u32, _: u32, _: usize, rng: &mut Rng| (true, rng.bernoulli(0.5));
    let many_photons = |a: u32, b: u32, _: usize, _: &mut Rng| (a >= 2 || b >= 2, false);
    let (c, _) = simulate(&p, &always).unwrap();
    assert_eq!(run(&p, &c).key_bits, 0);
    let (c, _) = simulate(&p, &many_photons).unwrap();
    assert_eq!(run(&p, &c).key_bits, 0);
}

#[test]
fn long_honest_runs_have_a_key_and_noisy_ones_do_not() {
    let p = params(1_000_000_000_000, 0.3);
    let good = run(&p, &expected(&p, &HonestRelay::default()).unwrap());
    assert!(good.failure.is_none() && good.key_bits > 1_000_000, "{good:?}");
    let noisy = HonestRelay {
        misalignment: 0.08,
        ..HonestRelay::default()
    };
    assert_eq!(run(&p, &expected(&p, &noisy).unwrap()).key_bits, 0);
}

#[test]
#[ignore = "prints values to compare with the Go implementation"]
fn print_values() {
    for pulses in [1e11, 3e11, 1e12] {
        let p = params(pulses as u64, 0.3);
        let c = expected(&p, &HonestRelay::default()).unwrap();
        println!("{pulses:e} n00={} {:?}", c.n[Z][0][0], run(&p, &c));
    }
}
