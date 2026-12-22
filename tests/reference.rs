//! Key lengths and bounds against values from an independent Python
//! implementation (the same file the Go project `qp2p-go` uses).

use qkd_rust::decoy::{estimate, Bound, Counts, DecoyParams};
use qkd_rust::security::{single_photon_length, Security};
use serde_json::Value;

fn num(v: &Value) -> f64 {
    v.as_str().unwrap().parse().unwrap()
}

fn int(v: &Value) -> usize {
    v.as_u64().unwrap() as usize
}

fn three(v: &Value) -> [usize; 3] {
    [int(&v[0]), int(&v[1]), int(&v[2])]
}

fn close(got: f64, want: f64) -> bool {
    (got - want).abs() <= 1e-8 * want.abs().max(1.0)
}

#[test]
fn matches_the_reference() {
    let cases: Vec<Value> = serde_json::from_str(include_str!("data/reference.json")).unwrap();
    let (mut singles, mut decoys) = (0, 0);
    for (i, c) in cases.iter().enumerate() {
        match c["kind"].as_str().unwrap() {
            "single" => {
                let sec = Security {
                    max_qber: num(&c["qtol"]),
                    eps_sec: num(&c["epsSec"]),
                    eps_cor: num(&c["epsCor"]),
                };
                assert_eq!(
                    single_photon_length(int(&c["n"]), int(&c["k"]), int(&c["leak"]), &sec),
                    int(&c["key"]),
                    "case {i}"
                );
                singles += 1;
            }
            "decoy" => {
                let d = DecoyParams {
                    mu: [num(&c["mu"][0]), num(&c["mu"][1]), num(&c["mu"][2])],
                    p: [num(&c["p"][0]), num(&c["p"][1])],
                };
                let sec = Security {
                    max_qber: 1.0,
                    eps_sec: num(&c["epsSec"]),
                    eps_cor: num(&c["epsCor"]),
                };
                let counts = Counts {
                    key: three(&c["nX"]),
                    test: three(&c["nZ"]),
                    errors: three(&c["mZ"]),
                };
                for (name, bound) in [
                    ("conservative", Bound::Conservative),
                    ("paper", Bound::Paper),
                    ("sharp", Bound::Sharp),
                ] {
                    let e = estimate(&counts, &d, &sec, bound);
                    let want = &c[name];
                    assert_eq!(e.failure.is_none(), !want.is_null(), "case {i} {name}: {:?}", e.failure);
                    if want.is_null() {
                        continue;
                    }
                    assert!(
                        close(e.single.lo, num(&want["s1X"])),
                        "case {i} {name}: s1 {} {}",
                        e.single.lo,
                        num(&want["s1X"])
                    );
                    assert!(
                        close(e.phase.hi, num(&want["phi"])),
                        "case {i} {name}: phi {} {}",
                        e.phase.hi,
                        num(&want["phi"])
                    );
                    let (got, key) = (e.key_length(int(&c["leak"]), sec.eps_cor), int(&want["key"]));
                    assert!(got <= key && key - got <= 8, "case {i} {name}: key {got} {key}");
                    decoys += 1;
                }
            }
            other => panic!("unknown kind {other}"),
        }
    }
    assert!(singles > 0 && decoys > 100, "{singles} {decoys}");
}
