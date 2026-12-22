use qkd_kme::{Names, Server, Settings, Side};
use std::collections::HashMap;
use std::net::TcpListener;
use std::process::ExitCode;

const HELP: &str = "ETSI GS QKD 014 key delivery over HTTPS with client certificates.

qkd-kme --keys FILE --side a|b --cert PEM --key PEM --client-ca PEM \\
        --sae-cert PEM --sae NAME --peer-sae NAME \\
        [--kme NAME] [--peer-kme NAME] [--listen 127.0.0.1:8443]

FILE holds secret key bytes; both servers need the same copy, one with side a
and one with side b. Used keys are erased from it. Run one server per file.
";

fn start() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut flags = HashMap::new();
    for pair in args.chunks(2) {
        match pair {
            [name, value] if name.starts_with("--") => flags.insert(name.as_str(), value.clone()),
            _ => return Err(HELP.into()),
        };
    }
    let mut take = |name: &str, default: Option<&str>| {
        flags
            .remove(name)
            .or(default.map(String::from))
            .ok_or_else(|| format!("{name} is missing\n\n{HELP}"))
    };
    let listen = take("--listen", Some("127.0.0.1:8443"))?;
    let side = match take("--side", None)?.as_str() {
        "a" => Side::A,
        "b" => Side::B,
        _ => return Err("--side must be a or b".into()),
    };
    let settings = Settings {
        keys: take("--keys", None)?.into(),
        side,
        cert: take("--cert", None)?.into(),
        key: take("--key", None)?.into(),
        client_ca: take("--client-ca", None)?.into(),
        sae_cert: take("--sae-cert", None)?.into(),
        names: Names {
            sae: take("--sae", None)?,
            peer_sae: take("--peer-sae", None)?,
            kme: take("--kme", Some("kme"))?,
            peer_kme: take("--peer-kme", Some("peer-kme"))?,
        },
    };
    if let Some(name) = flags.keys().next() {
        return Err(format!("unknown flag {name}\n\n{HELP}").into());
    }
    let server = Server::new(settings)?;
    let listener = TcpListener::bind(&listen)?;
    println!("listening on https://{}", listener.local_addr()?);
    server.run(listener)?;
    Ok(())
}

fn main() -> ExitCode {
    match start() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    }
}
