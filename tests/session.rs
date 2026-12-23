//! Whole sessions, including the ways they must fail.

use qkd_rust::decoy::Bound;
use qkd_rust::error::Error;
use qkd_rust::fixed::Fixed;
use qkd_rust::protocol::{Alice, AliceData, Auth, Bob, BobData, Config, Outcome, Reconciliation, Source};
use qkd_rust::psk::Pool;
use qkd_rust::sim::{simulate, simulate_bbm92, simulate_six_state, Link};
use qkd_rust::transport::{run_alice, run_bob};
use std::net::{TcpListener, TcpStream};

/// Runs both sides in memory. `tamper` may change each frame.
fn run(
    a: Config,
    b: Config,
    data: (AliceData, BobData),
    pools: (Pool, Pool),
    mut tamper: impl FnMut(usize, &mut Vec<u8>),
) -> Result<(Outcome, Outcome), Error> {
    let mut alice = Alice::new(a, Auth::Psk(pools.0), data.0)?;
    let mut bob = Bob::new(b, Auth::Psk(pools.1), data.1)?;
    let mut queue: std::collections::VecDeque<(bool, Vec<u8>)> =
        alice.start()?.into_iter().map(|f| (true, f)).collect();
    let mut count = 0;
    while let Some((to_bob, mut frame)) = queue.pop_front() {
        tamper(count, &mut frame);
        count += 1;
        let out = if to_bob {
            bob.handle(&frame)?
        } else {
            alice.handle(&frame)?
        };
        queue.extend(out.into_iter().map(|f| (!to_bob, f)));
    }
    match (alice.outcome(), bob.outcome()) {
        (Some(x), Some(y)) => Ok((x.clone(), y.clone())),
        _ => Err(Error::Protocol("stalled".into())),
    }
}

fn pools() -> (Pool, Pool) {
    let p = Pool::generate(1024);
    (p.clone(), p)
}

fn data(cfg: &Config, pulses: usize, link: &Link) -> (AliceData, BobData) {
    simulate(pulses, 0.3, cfg.source, &cfg.decoy, link)
}

fn same_key(r: &(Outcome, Outcome)) {
    assert_eq!(r.0.key, r.1.key);
    assert!(r.0.key.len() >= 32 && r.0.stats.authenticated);
}

#[test]
fn single_photons_give_the_same_key() {
    let cfg = Config::single();
    let r = run(
        cfg.clone(),
        cfg.clone(),
        data(&cfg, 150_000, &Link::default()),
        pools(),
        |_, _| {},
    )
    .unwrap();
    same_key(&r);
    assert!(r.1.stats.corrected > 0);
}

#[test]
fn decoy_states_give_the_same_key() {
    for bound in [Bound::Conservative, Bound::Sharp] {
        let cfg = Config {
            bound,
            ..Config::decoy()
        };
        let r = run(
            cfg.clone(),
            cfg.clone(),
            data(&cfg, 1 << 22, &Link::default()),
            pools(),
            |_, _| {},
        )
        .unwrap();
        same_key(&r);
        assert!(r.0.stats.secret_bits > 30_000, "{:?}", r.0.stats);
    }
}

#[test]
fn fixed_length_gives_exactly_that_length() {
    let fixed = Fixed {
        leak: 25_484,
        min_vacuum: 0,
        min_single: 108_000,
        min_test_single: 13_000,
        max_test_error: 0.072,
    };
    let cfg = Config {
        fixed: Some(fixed),
        ..Config::decoy()
    };
    let r = run(
        cfg.clone(),
        cfg.clone(),
        data(&cfg, 1 << 22, &Link::default()),
        pools(),
        |_, _| {},
    )
    .unwrap();
    same_key(&r);
    assert_eq!(r.0.stats.secret_bits, fixed.decoy_length(&cfg.security));

    // A missed threshold gives no key at all.
    let strict = Config {
        fixed: Some(Fixed {
            min_single: 130_000,
            ..fixed
        }),
        ..Config::decoy()
    };
    let e = run(
        strict.clone(),
        strict.clone(),
        data(&strict, 1 << 22, &Link::default()),
        pools(),
        |_, _| {},
    );
    assert!(matches!(e, Err(Error::NotEnoughKey(_))), "{:?}", e.err());
}

#[test]
fn too_many_errors_stop_the_session() {
    let cfg = Config::single();
    let link = Link {
        noise: 0.15,
        ..Link::default()
    };
    let e = run(cfg.clone(), cfg.clone(), data(&cfg, 100_000, &link), pools(), |_, _| {});
    assert_eq!(e.err(), Some(Error::Eavesdropper));
}

#[test]
fn a_changed_message_is_noticed() {
    let cfg = Config::single();
    let d = data(&cfg, 120_000, &Link::default());
    // Change one byte of each early frame in turn: never two keys that differ.
    for target in 0..8 {
        let r = run(cfg.clone(), cfg.clone(), d.clone(), pools(), |i, f| {
            if i == target {
                let last = f.len() - 1;
                f[last] ^= 1;
            }
        });
        assert!(r.is_err(), "change to frame {target} went unnoticed");
    }
}

#[test]
fn different_settings_or_pools_are_refused() {
    let cfg = Config::single();
    let d = data(&cfg, 50_000, &Link::default());
    let weak = Config {
        security: qkd_rust::security::Security {
            eps_sec: 1e-3,
            ..cfg.security
        },
        ..cfg.clone()
    };
    let e = run(weak, cfg.clone(), d.clone(), pools(), |_, _| {});
    assert!(matches!(e, Err(Error::Incompatible(_))));
    let e = run(
        cfg.clone(),
        cfg.clone(),
        d.clone(),
        (Pool::generate(100), Pool::generate(100)),
        |_, _| {},
    );
    assert!(matches!(e, Err(Error::Incompatible(_))));
    let decoy = Config::decoy();
    assert!(
        Alice::new(decoy.clone(), Auth::Insecure, d.0.clone()).is_err(),
        "no intensities"
    );
    let _ = (decoy, Source::Decoy);
}

#[test]
fn pool_is_refilled_and_can_be_saved() {
    let cfg = Config::single();
    let pool = Pool::generate(64);
    let before = pool.available();
    let d = data(&cfg, 120_000, &Link::default());
    let mut alice = Alice::new(cfg.clone(), Auth::Psk(pool.clone()), d.0).unwrap();
    let mut bob = Bob::new(cfg, Auth::Psk(pool), d.1).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let mut stream = listener.accept().unwrap().0;
        let out = run_bob(&mut bob, &mut stream).unwrap();
        (out, bob.into_auth())
    });
    let mine = run_alice(&mut alice, &mut TcpStream::connect(address).unwrap()).unwrap();
    let (theirs, auth) = server.join().unwrap();
    assert_eq!(mine.key, theirs.key);
    let Auth::Psk(mut pool) = auth else { panic!("pool lost") };
    assert_eq!(pool.available(), before);
    let path = std::env::temp_dir().join(format!("qkd-pool-{}", std::process::id()));
    pool.save_as(&path).unwrap();
    let loaded = Pool::load(&path).unwrap();
    assert_eq!(
        (loaded.id(), loaded.position(), loaded.available()),
        (pool.id(), pool.position(), before)
    );
    std::fs::remove_file(path).unwrap();
}

#[test]
fn six_state_gives_the_same_key_and_checks_the_third_basis() {
    let cfg = Config::six_state();
    let d = simulate_six_state(250_000, 0.2, &Link::default());
    let r = run(cfg.clone(), cfg.clone(), d, pools(), |_, _| {}).unwrap();
    same_key(&r);
    assert!(r.0.stats.check_bits > 0);

    // Errors in the Y basis alone must stop the session.
    let (a, mut b) = simulate_six_state(250_000, 0.2, &Link::default());
    for i in 0..b.bits.len() {
        if b.bases[i] == 2 && i % 4 == 0 {
            b.bits[i] ^= 1;
        }
    }
    let e = run(cfg.clone(), cfg.clone(), (a, b), pools(), |_, _| {});
    assert_eq!(e.err(), Some(Error::Eavesdropper));
}

#[test]
fn bbm92_gives_the_same_key() {
    let cfg = Config::bbm92();
    let d = simulate_bbm92(300_000, 0.3, &Link::default());
    let r = run(cfg.clone(), cfg.clone(), d, pools(), |_, _| {}).unwrap();
    same_key(&r);
    assert!(r.0.stats.detected < 300_000);
}

#[test]
fn protocols_do_not_mix() {
    let d = simulate_six_state(50_000, 0.2, &Link::default());
    let e = run(
        Config::six_state(),
        Config::single(),
        (d.0.clone(), Default::default()),
        pools(),
        |_, _| {},
    );
    assert!(e.is_err());
    let d = simulate_bbm92(50_000, 0.3, &Link::default());
    let e = run(Config::single(), Config::single(), d, pools(), |_, _| {});
    assert!(matches!(e, Err(Error::Invalid(_))), "{:?}", e.err());
    let e = run(
        Config::bbm92(),
        Config::single(),
        simulate_bbm92(50_000, 0.3, &Link::default()),
        pools(),
        |_, _| {},
    );
    assert!(matches!(e, Err(Error::Incompatible(_))), "{:?}", e.err());
}

#[test]
fn ldpc_gives_the_same_key_in_one_message() {
    for cfg in [Config::single(), Config::decoy()] {
        let cfg = Config {
            reconciliation: Reconciliation::Ldpc,
            ..cfg
        };
        let pulses = if cfg.source == Source::Single { 150_000 } else { 1 << 22 };
        // Decoding may fail now and then, so allow a second try.
        let mut frames = 0;
        let r = (0..3)
            .find_map(|_| {
                frames = 0;
                let d = data(&cfg, pulses, &Link::default());
                match run(cfg.clone(), cfg.clone(), d, pools(), |_, _| frames += 1) {
                    Err(Error::CorrectionFailed) => None,
                    r => Some(r.unwrap()),
                }
            })
            .expect("decoding failed three times");
        same_key(&r);
        assert!(r.1.stats.corrected > 0);
        assert_eq!(r.0.stats.leaked, r.0.stats.leak_budget);
        assert!(frames < 20, "{frames}");
    }
    let ldpc = Config {
        reconciliation: Reconciliation::Ldpc,
        ..Config::single()
    };
    let d = data(&ldpc, 100_000, &Link::default());
    let e = run(ldpc, Config::single(), d, pools(), |_, _| {});
    assert!(matches!(e, Err(Error::Incompatible(_))));
}
