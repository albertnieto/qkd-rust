//! A small ETSI GS QKD 014 server. It only speaks HTTPS with client
//! certificates: the certificate says which application is asking.
//!
//! One server, one key file, one application on each side. The two servers do
//! not talk to each other; they hold the same key file (see [`store`]).

#![forbid(unsafe_code)]

mod api;
mod store;

pub use api::Names;
pub use store::Side;

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::WebPkiClientVerifier;
use rustls::{RootCertStore, ServerConfig, ServerConnection, StreamOwned};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const MAX_HEAD: usize = 8 * 1024;
const MAX_BODY: usize = 64 * 1024;
const MAX_CONNECTIONS: usize = 64;

/// What the server needs.
pub struct Settings {
    pub keys: PathBuf,
    pub side: Side,
    /// The server's certificate (chain) and private key, PEM files.
    pub cert: PathBuf,
    pub key: PathBuf,
    /// The authority that signed the application's certificate.
    pub client_ca: PathBuf,
    /// The one certificate allowed to ask for keys.
    pub sae_cert: PathBuf,
    pub names: Names,
}

pub struct Server {
    tls: Arc<ServerConfig>,
    sae_cert: CertificateDer<'static>,
    names: Names,
    store: Mutex<store::Store>,
}

type Failure = Box<dyn std::error::Error + Send + Sync>;

impl Server {
    pub fn new(s: Settings) -> Result<Server, Failure> {
        let certs = CertificateDer::pem_file_iter(&s.cert)?.collect::<Result<Vec<_>, _>>()?;
        let key = PrivateKeyDer::from_pem_file(&s.key)?;
        let mut roots = RootCertStore::empty();
        for cert in CertificateDer::pem_file_iter(&s.client_ca)? {
            roots.add(cert?)?;
        }
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider.clone()).build()?;
        let tls = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()?
            .with_client_cert_verifier(verifier)
            .with_single_cert(certs, key)?;
        Ok(Server {
            tls: Arc::new(tls),
            sae_cert: CertificateDer::from_pem_file(&s.sae_cert)?,
            store: Mutex::new(store::Store::open(&s.keys, s.side)?),
            names: s.names,
        })
    }

    /// Serves until the listener fails.
    pub fn run(self, listener: TcpListener) -> std::io::Result<()> {
        let server = Arc::new(self);
        let open = Arc::new(AtomicUsize::new(0));
        for stream in listener.incoming() {
            let Ok(stream) = stream else { continue };
            if open.fetch_add(1, Ordering::SeqCst) >= MAX_CONNECTIONS {
                open.fetch_sub(1, Ordering::SeqCst);
                continue;
            }
            let (server, open) = (server.clone(), open.clone());
            std::thread::spawn(move || {
                // A bad client only loses its own connection.
                let _ = server.serve(stream);
                open.fetch_sub(1, Ordering::SeqCst);
            });
        }
        Ok(())
    }

    /// One request per connection.
    fn serve(&self, stream: TcpStream) -> Result<(), Failure> {
        stream.set_read_timeout(Some(Duration::from_secs(10)))?;
        stream.set_write_timeout(Some(Duration::from_secs(10)))?;
        let mut tls = StreamOwned::new(ServerConnection::new(self.tls.clone())?, stream);
        let request = read_request(&mut tls)?;
        let allowed = tls
            .conn
            .peer_certificates()
            .and_then(|c| c.first())
            .is_some_and(|c| *c == self.sae_cert);
        let (status, body) = if allowed {
            let mut store = self.store.lock().map_err(|_| "poisoned")?;
            api::handle(&self.names, &mut store, &request.method, &request.target, &request.body)
        } else {
            (401, serde_json::json!({ "message": "unknown application" }))
        };
        let body = zeroize::Zeroizing::new(body.to_string());
        write!(
            tls,
            "HTTP/1.1 {status} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n{}",
            if status == 200 { "OK" } else { "Error" },
            body.len(),
            body.as_str()
        )?;
        tls.conn.send_close_notify();
        tls.flush()?;
        Ok(())
    }
}

struct Request {
    method: String,
    target: String,
    body: Vec<u8>,
}

fn read_request(stream: &mut impl Read) -> Result<Request, Failure> {
    let mut data = Vec::new();
    let mut chunk = [0; 1024];
    let head_end = loop {
        if let Some(i) = data.windows(4).position(|w| w == b"\r\n\r\n") {
            break i + 4;
        }
        let n = stream.read(&mut chunk)?;
        if n == 0 || data.len() + n > MAX_HEAD + MAX_BODY {
            return Err("incomplete request".into());
        }
        data.extend_from_slice(&chunk[..n]);
    };
    let head = std::str::from_utf8(&data[..head_end])?;
    let mut lines = head.split("\r\n");
    let mut first = lines.next().unwrap_or_default().split(' ');
    let (Some(method), Some(target)) = (first.next(), first.next()) else {
        return Err("bad request line".into());
    };
    let mut length = 0;
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            if name.eq_ignore_ascii_case("content-length") {
                length = value.trim().parse::<usize>()?;
            }
        }
    }
    if head_end > MAX_HEAD || length > MAX_BODY {
        return Err("request too large".into());
    }
    let (method, target) = (method.to_string(), target.to_string());
    let mut body = data.split_off(head_end);
    while body.len() < length {
        let n = stream.read(&mut chunk)?;
        if n == 0 {
            return Err("incomplete body".into());
        }
        body.extend_from_slice(&chunk[..n]);
    }
    body.truncate(length);
    Ok(Request { method, target, body })
}
