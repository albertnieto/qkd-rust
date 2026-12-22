//! Python bindings for qkd-rust.

use pyo3::create_exception;
use pyo3::exceptions::{PyException, PyValueError};
use pyo3::prelude::*;
use pyo3::types::PyDict;
use qkd_rust::error::Error;
use qkd_rust::protocol::{self, AliceData, Auth, BobData, Config, Outcome, Protocol, Reconciliation, Source};
use qkd_rust::psk::Pool;
use qkd_rust::sim::{self, Link};
use std::path::PathBuf;

create_exception!(qkd_rust, QkdError, PyException, "No key was made.");

fn fail(e: Error) -> PyErr {
    QkdError::new_err(e.to_string())
}

fn config(protocol: &str, ldpc: bool) -> PyResult<Config> {
    let mut cfg = match protocol {
        "bb84" => Config::single(),
        "decoy" => Config::decoy(),
        "six-state" => Config::six_state(),
        "bbm92" => Config::bbm92(),
        other => return Err(PyValueError::new_err(format!("unknown protocol: {other}"))),
    };
    if ldpc {
        cfg.reconciliation = Reconciliation::Ldpc;
    }
    Ok(cfg)
}

/// No path means no authentication, which must be asked for by name.
fn auth(pool: Option<PathBuf>, insecure: bool) -> PyResult<Auth> {
    match pool {
        Some(path) => Ok(Auth::Psk(Pool::load(&path).map_err(fail)?)),
        None if insecure => Ok(Auth::Insecure),
        None => Err(PyValueError::new_err(
            "give a pool file, or insecure=True to run without authentication (tests only)",
        )),
    }
}

fn result<'py>(py: Python<'py>, o: &Outcome) -> PyResult<Bound<'py, PyDict>> {
    let s = &o.stats;
    let d = PyDict::new(py);
    d.set_item("key", pyo3::types::PyBytes::new(py, &o.key))?;
    d.set_item("pulses", s.pulses)?;
    d.set_item("detected", s.detected)?;
    d.set_item("key_bits", s.key_bits)?;
    d.set_item("test_bits", s.test_bits)?;
    d.set_item("qber", s.qber)?;
    d.set_item("phase_error", s.phase_error)?;
    d.set_item("leaked", s.leaked)?;
    d.set_item("corrected", s.corrected)?;
    d.set_item("secret_bits", s.secret_bits)?;
    d.set_item("authenticated", s.authenticated)?;
    Ok(d)
}

/// Creates a new pre-shared key file of `size` random bytes.
#[pyfunction]
fn create_pool(path: PathBuf, size: usize) -> PyResult<()> {
    if path.exists() {
        return Err(PyValueError::new_err("the file already exists"));
    }
    Pool::generate(size).save_as(&path).map_err(fail)
}

/// The sending side. Data is one byte per pulse.
#[pyclass]
struct Alice(protocol::Alice);

#[pymethods]
impl Alice {
    #[new]
    #[pyo3(signature = (protocol, pool, bits, bases, *, intensities=None, detected=None, ldpc=false, insecure=false))]
    #[allow(clippy::too_many_arguments)]
    fn new(
        protocol: &str,
        pool: Option<PathBuf>,
        bits: Vec<u8>,
        bases: Vec<u8>,
        intensities: Option<Vec<u8>>,
        detected: Option<Vec<u8>>,
        ldpc: bool,
        insecure: bool,
    ) -> PyResult<Alice> {
        let cfg = config(protocol, ldpc)?;
        // AliceData has a destructor, so it is filled field by field.
        let mut data = AliceData::default();
        data.bits = bits;
        data.bases = bases;
        data.intensities = intensities.unwrap_or_default();
        data.detected = detected.unwrap_or_default();
        protocol::Alice::new(cfg, auth(pool, insecure)?, data)
            .map(Alice)
            .map_err(fail)
    }

    /// The frames that open the session.
    fn start(&mut self, py: Python<'_>) -> PyResult<Vec<Py<pyo3::types::PyBytes>>> {
        Ok(frames(py, self.0.start().map_err(fail)?))
    }

    /// Takes a frame from Bob, returns the frames to send back.
    fn handle(&mut self, py: Python<'_>, frame: &[u8]) -> PyResult<Vec<Py<pyo3::types::PyBytes>>> {
        Ok(frames(py, self.0.handle(frame).map_err(fail)?))
    }

    /// The result, or None while the session runs.
    fn outcome<'py>(&self, py: Python<'py>) -> PyResult<Option<Bound<'py, PyDict>>> {
        self.0.outcome().map(|o| result(py, o)).transpose()
    }
}

/// The receiving side. Data is one byte per time slot.
#[pyclass]
struct Bob(protocol::Bob);

#[pymethods]
impl Bob {
    #[new]
    #[pyo3(signature = (protocol, pool, detected, bases, bits, *, ldpc=false, insecure=false))]
    fn new(
        protocol: &str,
        pool: Option<PathBuf>,
        detected: Vec<u8>,
        bases: Vec<u8>,
        bits: Vec<u8>,
        ldpc: bool,
        insecure: bool,
    ) -> PyResult<Bob> {
        let cfg = config(protocol, ldpc)?;
        let mut data = BobData::default();
        data.detected = detected;
        data.bases = bases;
        data.bits = bits;
        protocol::Bob::new(cfg, auth(pool, insecure)?, data)
            .map(Bob)
            .map_err(fail)
    }

    /// Takes a frame from Alice, returns the frames to send back.
    fn handle(&mut self, py: Python<'_>, frame: &[u8]) -> PyResult<Vec<Py<pyo3::types::PyBytes>>> {
        Ok(frames(py, self.0.handle(frame).map_err(fail)?))
    }

    /// The result, or None while the session runs.
    fn outcome<'py>(&self, py: Python<'py>) -> PyResult<Option<Bound<'py, PyDict>>> {
        self.0.outcome().map(|o| result(py, o)).transpose()
    }
}

fn frames(py: Python<'_>, v: Vec<Vec<u8>>) -> Vec<Py<pyo3::types::PyBytes>> {
    v.iter().map(|f| pyo3::types::PyBytes::new(py, f).unbind()).collect()
}

fn session(mut alice: protocol::Alice, mut bob: protocol::Bob) -> Result<(Outcome, Outcome), Error> {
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

/// Simulates a quantum channel and runs both sides on it.
#[pyfunction]
#[pyo3(signature = (protocol="bb84", *, pulses=None, test_prob=None, distance_km=10.0, noise=0.01,
    loss_db_per_km=0.2, efficiency=1.0, dark_count=0.0, ldpc=false))]
#[allow(clippy::too_many_arguments)]
fn simulate<'py>(
    py: Python<'py>,
    protocol: &str,
    pulses: Option<usize>,
    test_prob: Option<f64>,
    distance_km: f64,
    noise: f64,
    loss_db_per_km: f64,
    efficiency: f64,
    dark_count: f64,
    ldpc: bool,
) -> PyResult<Bound<'py, PyDict>> {
    let cfg = config(protocol, ldpc)?;
    let pulses = pulses.unwrap_or(if cfg.source == Source::Decoy { 1 << 22 } else { 200_000 });
    let test_prob = test_prob.unwrap_or(if cfg.protocol == Protocol::SixState { 0.2 } else { 0.3 });
    let probability = |p: f64| (0.0..=1.0).contains(&p);
    if pulses > protocol::MAX_PULSES
        || ![test_prob, noise, efficiency, dark_count].into_iter().all(probability)
        || !(distance_km >= 0.0 && loss_db_per_km >= 0.0)
    {
        return Err(PyValueError::new_err("a number is out of range"));
    }
    let link = Link {
        distance_km,
        loss_db_per_km,
        noise,
        efficiency,
        dark_count,
    };
    let (a, b) = py
        .detach(|| {
            let (sent, measured) = match cfg.protocol {
                Protocol::Bb84 => sim::simulate(pulses, test_prob, cfg.source, &cfg.decoy, &link),
                Protocol::SixState => sim::simulate_six_state(pulses, test_prob, &link),
                Protocol::Bbm92 => sim::simulate_bbm92(pulses, test_prob, &link),
            };
            let pool = Pool::generate(1024);
            let alice = protocol::Alice::new(cfg.clone(), Auth::Psk(pool.clone()), sent)?;
            let bob = protocol::Bob::new(cfg.clone(), Auth::Psk(pool), measured)?;
            session(alice, bob)
        })
        .map_err(fail)?;
    let out = result(py, &a)?;
    out.set_item("keys_match", a.key == b.key)?;
    Ok(out)
}

#[pymodule(name = "qkd_rust")]
fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add("QkdError", m.py().get_type::<QkdError>())?;
    m.add_class::<Alice>()?;
    m.add_class::<Bob>()?;
    m.add_function(wrap_pyfunction!(create_pool, m)?)?;
    m.add_function(wrap_pyfunction!(simulate, m)?)?;
    Ok(())
}
