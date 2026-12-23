//! `qkd`: run simulated sessions and see how the link affects the key.

use qkd_rust::error::Error;
use qkd_rust::mdi;
use qkd_rust::protocol::{Alice, Auth, Bob, Config, Outcome, Reconciliation};
use qkd_rust::psk::Pool;
use qkd_rust::sim::{simulate, simulate_bbm92, simulate_six_state, Link};
use std::process::ExitCode;

const HELP: &str = "Simulated QKD experiments. Nothing here uses real hardware.

  qkd run   [options]   one session; prints what happened
  qkd sweep [options]   one session per distance; prints a CSV table
  qkd mdi   [options]   expected MDI-QKD result (experimental, makes no key)

Options for run and sweep (defaults in brackets):
  --protocol NAME     bb84 | decoy | six-state | bbm92   [bb84]
  --pulses N          pulses, or pairs for bbm92         [200000; decoy 4194304]
  --test-prob P       chance of each test basis          [0.3; six-state 0.2]
  --km D              fibre length (run)                 [10]
  --noise P           chance the fibre flips a bit       [0.01]
  --loss DB           fibre loss in dB per km            [0.2]
  --efficiency P      detector efficiency                [1]
  --dark P            dark counts per detector and slot  [0]
  --ldpc              one-message error correction instead of Cascade
Options for run:
  --key-out FILE      add the key to FILE.a and FILE.b (for trying qkd-kme)
Options for sweep:
  --from D --to D --step D   distances in km             [0 100 10]
Options for mdi:
  --pulses N          pulse pairs                        [1e12]
  --transmittance P   from each side to the relay        [0.3]
";

struct Args(Vec<String>);

impl Args {
    fn flag(&mut self, name: &str) -> bool {
        let found = self.0.iter().position(|a| a == name);
        if let Some(i) = found {
            self.0.remove(i);
        }
        found.is_some()
    }

    fn value<T: std::str::FromStr>(&mut self, name: &str, default: T) -> Result<T, String> {
        let Some(i) = self.0.iter().position(|a| a == name) else {
            return Ok(default);
        };
        if i + 1 >= self.0.len() {
            return Err(format!("{name} needs a value"));
        }
        let text = self.0.remove(i + 1);
        self.0.remove(i);
        text.parse().map_err(|_| format!("bad value for {name}: {text}"))
    }

    /// Whole numbers, also written like 1e12.
    fn count(&mut self, name: &str, default: f64) -> Result<u64, String> {
        let n: f64 = self.value(name, default)?;
        if (1.0..=1e18).contains(&n) && n.fract() == 0.0 {
            Ok(n as u64)
        } else {
            Err(format!("{name} must be a whole number of at least 1"))
        }
    }

    fn done(self) -> Result<(), String> {
        match self.0.first() {
            None => Ok(()),
            Some(a) => Err(format!("unknown argument: {a}")),
        }
    }
}

struct Setup {
    cfg: Config,
    pulses: usize,
    test_prob: f64,
    link: Link,
}

impl Setup {
    fn parse(args: &mut Args) -> Result<Setup, String> {
        let name: String = args.value("--protocol", "bb84".into())?;
        let (mut cfg, pulses, test_prob) = match name.as_str() {
            "bb84" => (Config::single(), 200_000.0, 0.3),
            "decoy" => (Config::decoy(), f64::from(1 << 22), 0.3),
            "six-state" => (Config::six_state(), 200_000.0, 0.2),
            "bbm92" => (Config::bbm92(), 200_000.0, 0.3),
            other => return Err(format!("unknown protocol: {other}")),
        };
        if args.flag("--ldpc") {
            cfg.reconciliation = Reconciliation::Ldpc;
        }
        let pulses = args.count("--pulses", pulses)?;
        let test_prob: f64 = args.value("--test-prob", test_prob)?;
        let link = Link {
            distance_km: args.value("--km", 10.0)?,
            noise: args.value("--noise", 0.01)?,
            loss_db_per_km: args.value("--loss", 0.2)?,
            efficiency: args.value("--efficiency", 1.0)?,
            dark_count: args.value("--dark", 0.0)?,
        };
        let probability = |p: f64| (0.0..=1.0).contains(&p);
        if ![link.noise, link.efficiency, link.dark_count, test_prob]
            .into_iter()
            .all(probability)
            || !(link.distance_km >= 0.0 && link.loss_db_per_km >= 0.0)
        {
            return Err("probabilities must be 0 to 1, lengths and loss not negative".into());
        }
        if pulses > qkd_rust::protocol::MAX_PULSES as u64 {
            return Err(format!("at most {} pulses", qkd_rust::protocol::MAX_PULSES));
        }
        Ok(Setup {
            cfg,
            pulses: pulses as usize,
            test_prob,
            link,
        })
    }

    /// Both sides of one session, in memory.
    fn run(&self) -> Result<(Outcome, Outcome), Error> {
        let (sent, measured) = match self.cfg.protocol {
            qkd_rust::protocol::Protocol::Bb84 => simulate(
                self.pulses,
                self.test_prob,
                self.cfg.source,
                &self.cfg.decoy,
                &self.link,
            ),
            qkd_rust::protocol::Protocol::SixState => simulate_six_state(self.pulses, self.test_prob, &self.link),
            qkd_rust::protocol::Protocol::Bbm92 => simulate_bbm92(self.pulses, self.test_prob, &self.link),
        };
        let pool = Pool::generate(1024);
        let mut alice = Alice::new(self.cfg.clone(), Auth::Psk(pool.clone()), sent)?;
        let mut bob = Bob::new(self.cfg.clone(), Auth::Psk(pool), measured)?;
        let mut to_bob = alice.start()?;
        while !to_bob.is_empty() {
            let mut to_alice = Vec::new();
            for frame in &to_bob {
                to_alice.extend(bob.handle(frame)?);
            }
            to_bob.clear();
            for frame in &to_alice {
                to_bob.extend(alice.handle(frame)?);
            }
        }
        match (alice.outcome(), bob.outcome()) {
            (Some(a), Some(b)) => Ok((a.clone(), b.clone())),
            _ => Err(Error::Protocol("the session stalled".into())),
        }
    }
}

/// Appends to a file that only its owner may read.
fn append_secret(path: &str, bytes: &[u8]) -> std::io::Result<()> {
    let mut options = std::fs::OpenOptions::new();
    options.append(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    std::io::Write::write_all(&mut options.open(path)?, bytes)
}

fn run(mut args: Args) -> Result<(), String> {
    let key_out: String = args.value("--key-out", String::new())?;
    let setup = Setup::parse(&mut args)?;
    args.done()?;
    let (alice, bob) = setup.run().map_err(|e| format!("no key: {e}"))?;
    if !key_out.is_empty() {
        for (side, outcome) in [("a", &alice), ("b", &bob)] {
            append_secret(&format!("{key_out}.{side}"), &outcome.key).map_err(|e| e.to_string())?;
        }
    }
    let s = &bob.stats;
    println!("pulses:           {}", s.pulses);
    println!("detected:         {}", s.detected);
    println!("key bits:         {}", s.key_bits);
    println!("test bits:        {}", s.test_bits);
    println!("test error rate:  {:.2}%", 100.0 * s.qber);
    if s.phase_error > 0.0 {
        println!("phase error:      at most {:.2}%", 100.0 * s.phase_error);
    }
    println!("errors corrected: {}", s.corrected);
    println!("parities shown:   {}", s.leaked);
    println!("secret key:       {} bits", s.secret_bits);
    println!("same key on both: {}", alice.key == bob.key);
    Ok(())
}

fn sweep(mut args: Args) -> Result<(), String> {
    let from: f64 = args.value("--from", 0.0)?;
    let to: f64 = args.value("--to", 100.0)?;
    let step: f64 = args.value("--step", 10.0)?;
    let mut setup = Setup::parse(&mut args)?;
    args.done()?;
    if !(from >= 0.0 && to >= from && step > 0.0 && (to - from) / step <= 1000.0) {
        return Err("need 0 <= --from <= --to, --step > 0 and at most 1000 steps".into());
    }
    println!("km,secret_bits,qber,result");
    for i in 0..=((to - from) / step + 1e-9) as u32 {
        setup.link.distance_km = from + f64::from(i) * step;
        match setup.run() {
            Ok((_, b)) => println!(
                "{},{},{:.4},ok",
                setup.link.distance_km, b.stats.secret_bits, b.stats.qber
            ),
            Err(e) => println!("{},0,,{}", setup.link.distance_km, e.to_string().replace(',', ";")),
        }
    }
    Ok(())
}

fn mdi_command(mut args: Args) -> Result<(), String> {
    let pulses = args.count("--pulses", 1e12)?;
    let eta: f64 = args.value("--transmittance", 0.3)?;
    args.done()?;
    let p = mdi::Params {
        pulses,
        eta_a: eta,
        eta_b: eta,
        ..mdi::Params::default()
    };
    let text = |e: Error| e.to_string();
    let counts = mdi::expected(&p, &mdi::HonestRelay::default()).map_err(text)?;
    let sample = counts.n[mdi::Z][0][0] / 2;
    let r = mdi::estimate(&counts, &p, &mdi::Security::default(), sample).map_err(text)?;
    println!("EXPERIMENTAL estimate from average counts. No key is made.");
    println!("phase error:  at most {:.2}%", 100.0 * r.phase_error);
    println!("key length:   {} bits", r.key_bits);
    if let Some(why) = r.failure {
        println!("no key:       {why}");
    }
    Ok(())
}

fn main() -> ExitCode {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    let command = if args.is_empty() { String::new() } else { args.remove(0) };
    let args = Args(args);
    let result = match command.as_str() {
        "run" => run(args),
        "sweep" => sweep(args),
        "mdi" => mdi_command(args),
        "" | "help" | "--help" | "-h" => {
            print!("{HELP}");
            Ok(())
        }
        other => Err(format!("unknown command: {other}\n\n{HELP}")),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    }
}
