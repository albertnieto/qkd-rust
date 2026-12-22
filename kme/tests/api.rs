//! Two servers over real TLS with client certificates.

use base64::Engine;
use qkd_kme::{Names, Server, Settings, Side};
use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;

struct Cert {
    der: CertificateDer<'static>,
    key: Vec<u8>,
    pem: PathBuf,
    key_pem: PathBuf,
}

struct Pki {
    ca: CertificateDer<'static>,
    ca_pem: PathBuf,
    issuer: Issuer<'static, KeyPair>,
    dir: PathBuf,
}

impl Pki {
    fn new(name: &str) -> Pki {
        let dir = std::env::temp_dir().join(format!("qkd-kme-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let mut params = CertificateParams::new(Vec::new()).unwrap();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let key = KeyPair::generate().unwrap();
        let cert = params.self_signed(&key).unwrap();
        let ca_pem = dir.join("ca.pem");
        std::fs::write(&ca_pem, cert.pem()).unwrap();
        Pki {
            ca: cert.der().clone(),
            ca_pem,
            issuer: Issuer::new(params, key),
            dir,
        }
    }

    fn issue(&self, name: &str) -> Cert {
        let mut params = CertificateParams::new(vec!["localhost".to_string()]).unwrap();
        params.distinguished_name.push(rcgen::DnType::CommonName, name);
        let key = KeyPair::generate().unwrap();
        let cert = params.signed_by(&key, &self.issuer).unwrap();
        let pem = self.dir.join(format!("{name}.pem"));
        let key_pem = self.dir.join(format!("{name}.key"));
        std::fs::write(&pem, cert.pem()).unwrap();
        std::fs::write(&key_pem, key.serialize_pem()).unwrap();
        Cert {
            der: cert.der().clone(),
            key: key.serialize_der(),
            pem,
            key_pem,
        }
    }
}

fn start(pki: &Pki, keys: &Path, side: Side, sae: &Cert, me: &str, peer: &str) -> SocketAddr {
    let host = pki.issue(&format!("server-{me}"));
    let server = Server::new(Settings {
        keys: keys.into(),
        side,
        cert: host.pem,
        key: host.key_pem,
        client_ca: pki.ca_pem.clone(),
        sae_cert: sae.pem.clone(),
        names: Names {
            sae: me.into(),
            peer_sae: peer.into(),
            kme: format!("kme-{me}"),
            peer_kme: format!("kme-{peer}"),
        },
    })
    .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    std::thread::spawn(move || server.run(listener));
    address
}

fn call(
    pki: &Pki,
    who: Option<&Cert>,
    to: SocketAddr,
    method: &str,
    path: &str,
    body: &str,
) -> std::io::Result<(u16, Value)> {
    let mut roots = RootCertStore::empty();
    roots.add(pki.ca.clone()).unwrap();
    let builder = ClientConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots);
    let config = match who {
        Some(c) => builder
            .with_client_auth_cert(vec![c.der.clone()], PrivateKeyDer::try_from(c.key.clone()).unwrap())
            .unwrap(),
        None => builder.with_no_client_auth(),
    };
    let connection = ClientConnection::new(Arc::new(config), ServerName::try_from("localhost").unwrap()).unwrap();
    let mut tls = StreamOwned::new(connection, TcpStream::connect(to)?);
    write!(
        tls,
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )?;
    let mut reply = String::new();
    tls.read_to_string(&mut reply)?;
    let status = reply[9..12].parse().unwrap();
    let json = reply.split_once("\r\n\r\n").unwrap().1;
    Ok((status, serde_json::from_str(json).unwrap()))
}

#[test]
fn delivers_the_same_key_once() {
    let pki = Pki::new("once");
    let material: Vec<u8> = (0..4000u32).map(|i| (i * 131 % 251) as u8 + 1).collect();
    let (file_a, file_b) = (pki.dir.join("a.keys"), pki.dir.join("b.keys"));
    std::fs::write(&file_a, &material).unwrap();
    std::fs::write(&file_b, &material).unwrap();
    let (alice, bob) = (pki.issue("alice"), pki.issue("bob"));
    let kme_a = start(&pki, &file_a, Side::A, &alice, "alice", "bob");
    let kme_b = start(&pki, &file_b, Side::B, &bob, "bob", "alice");

    let (status, body) = call(&pki, Some(&alice), kme_a, "GET", "/api/v1/keys/bob/status", "").unwrap();
    assert_eq!((status, &body["stored_key_count"]), (200, &json!(2000 / 40)));

    let (status, made) = call(
        &pki,
        Some(&alice),
        kme_a,
        "POST",
        "/api/v1/keys/bob/enc_keys",
        r#"{"number": 2, "size": 128}"#,
    )
    .unwrap();
    assert_eq!(status, 200, "{made}");
    let ids: Vec<Value> = made["keys"]
        .as_array()
        .unwrap()
        .iter()
        .map(|k| json!({ "key_ID": k["key_ID"] }))
        .collect();
    let ask = json!({ "key_IDs": ids }).to_string();
    let (status, got) = call(&pki, Some(&bob), kme_b, "POST", "/api/v1/keys/alice/dec_keys", &ask).unwrap();
    assert_eq!(status, 200, "{got}");
    assert_eq!(got, made);
    let engine = base64::engine::general_purpose::STANDARD;
    assert_eq!(
        engine.decode(got["keys"][0]["key"].as_str().unwrap()).unwrap().len(),
        16
    );

    // A second time there is nothing, and the bytes are gone from both files.
    let (status, _) = call(&pki, Some(&bob), kme_b, "POST", "/api/v1/keys/alice/dec_keys", &ask).unwrap();
    assert_eq!(status, 400);
    for file in [&file_a, &file_b] {
        let data = std::fs::read(file).unwrap();
        assert!(data[..2 * 24].iter().all(|&b| b == 0) && data[2 * 24] != 0);
    }

    // The other direction uses the other half.
    let (_, made) = call(&pki, Some(&bob), kme_b, "GET", "/api/v1/keys/alice/enc_keys", "").unwrap();
    let id = made["keys"][0]["key_ID"].as_str().unwrap().to_string();
    // The maker cannot redeem its own key, and a changed ID is refused.
    let own = format!("/api/v1/keys/alice/dec_keys?key_ID={id}");
    assert_eq!(call(&pki, Some(&bob), kme_b, "GET", &own, "").unwrap().0, 400);
    let mut forged = id.clone();
    let last = if forged.ends_with('0') { "1" } else { "0" };
    forged.replace_range(forged.len() - 1.., last);
    let path = format!("/api/v1/keys/bob/dec_keys?key_ID={forged}");
    assert_eq!(call(&pki, Some(&alice), kme_a, "GET", &path, "").unwrap().0, 400);
    let path = format!("/api/v1/keys/bob/dec_keys?key_ID={id}");
    let (status, got) = call(&pki, Some(&alice), kme_a, "GET", &path, "").unwrap();
    assert_eq!((status, got), (200, made));
}

#[test]
fn strangers_and_bad_requests_get_nothing() {
    let pki = Pki::new("stranger");
    let file = pki.dir.join("a.keys");
    std::fs::write(&file, [7u8; 100]).unwrap();
    let (alice, mallory) = (pki.issue("alice"), pki.issue("mallory"));
    let kme = start(&pki, &file, Side::A, &alice, "alice", "bob");
    let enc = "/api/v1/keys/bob/enc_keys";

    // Signed by the same authority, but not the allowed certificate.
    assert_eq!(call(&pki, Some(&mallory), kme, "GET", enc, "").unwrap().0, 401);
    // No certificate at all: the connection is refused.
    assert!(call(&pki, None, kme, "GET", enc, "").is_err());
    let alice = Some(&alice);
    for (method, path, body, status) in [
        ("GET", "/api/v1/keys/carol/enc_keys", "", 401),
        ("GET", "/api/v1/keys/bob/enc_keys?size=12", "", 400),
        ("GET", "/api/v1/keys/bob/enc_keys?number=99", "", 400),
        ("GET", "/api/v1/keys/bob/enc_keys?size=8192", "", 503),
        ("POST", "/api/v1/keys/bob/enc_keys", "nonsense", 400),
        ("GET", "/elsewhere", "", 404),
    ] {
        assert_eq!(call(&pki, alice, kme, method, path, body).unwrap().0, status, "{path}");
    }
    assert_eq!(std::fs::read(&file).unwrap(), [7u8; 100]);
}
