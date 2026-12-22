//! The three calls of ETSI GS QKD 014.

use crate::store::{Key, Store};
use base64::Engine;
use serde::Deserialize;
use serde_json::{json, Value};

const DEFAULT_BITS: usize = 256;
const MIN_BITS: usize = 64;
const MAX_BITS: usize = 8192;
const MAX_PER_REQUEST: usize = 16;

/// Names of this link: one application on each side.
pub struct Names {
    pub kme: String,
    pub peer_kme: String,
    pub sae: String,
    pub peer_sae: String,
}

#[derive(Deserialize, Default)]
struct KeyRequest {
    number: Option<usize>,
    size: Option<usize>,
    #[serde(default, rename = "additional_slave_SAE_IDs")]
    additional: Vec<String>,
    #[serde(default)]
    extension_mandatory: Vec<Value>,
}

#[derive(Deserialize)]
struct KeyIds {
    #[serde(rename = "key_IDs")]
    ids: Vec<KeyId>,
}

#[derive(Deserialize)]
struct KeyId {
    #[serde(rename = "key_ID")]
    id: String,
}

pub type Reply = (u16, Value);

fn error(status: u16, message: &str) -> Reply {
    (status, json!({ "message": message }))
}

fn keys(v: Vec<Key>) -> Reply {
    let engine = base64::engine::general_purpose::STANDARD;
    let list: Vec<Value> = v
        .iter()
        .map(|k| json!({ "key_ID": k.id, "key": engine.encode(&*k.bytes) }))
        .collect();
    (200, json!({ "keys": list }))
}

/// Reads `number=2&size=256` or `key_ID=...`.
fn query<'a>(q: &'a str, name: &str) -> Option<&'a str> {
    q.split('&')
        .filter_map(|p| p.split_once('='))
        .find(|(k, _)| *k == name)
        .map(|(_, v)| v)
}

/// Answers one request from the local application, already identified by its
/// certificate. `target` is the path with its query.
pub fn handle(names: &Names, store: &mut Store, method: &str, target: &str, body: &[u8]) -> Reply {
    let (path, q) = target.split_once('?').unwrap_or((target, ""));
    let Some((other, call)) = path.strip_prefix("/api/v1/keys/").and_then(|p| p.split_once('/')) else {
        return error(404, "unknown path");
    };
    if method != "GET" && method != "POST" {
        return error(405, "use GET or POST");
    }
    if other != names.peer_sae {
        return error(401, "this application has no keys with that SAE_ID");
    }
    match call {
        "status" if method == "GET" => (
            200,
            json!({
                "source_KME_ID": names.kme,
                "target_KME_ID": names.peer_kme,
                "master_SAE_ID": names.sae,
                "slave_SAE_ID": names.peer_sae,
                "key_size": DEFAULT_BITS,
                "stored_key_count": store.available(DEFAULT_BITS / 8),
                "max_key_count": store.available(DEFAULT_BITS / 8),
                "max_key_per_request": MAX_PER_REQUEST,
                "max_key_size": MAX_BITS,
                "min_key_size": MIN_BITS,
                "max_SAE_ID_count": 0,
            }),
        ),
        "enc_keys" => {
            let request = if method == "POST" {
                match serde_json::from_slice::<KeyRequest>(body) {
                    Ok(r) => r,
                    Err(_) => return error(400, "the body is not a key request"),
                }
            } else {
                let number = query(q, "number").map(str::parse).transpose();
                let size = query(q, "size").map(str::parse).transpose();
                let (Ok(number), Ok(size)) = (number, size) else {
                    return error(400, "number and size must be numbers");
                };
                KeyRequest {
                    number,
                    size,
                    ..KeyRequest::default()
                }
            };
            if !request.additional.is_empty() {
                return error(400, "keys for more than one SAE are not supported");
            }
            if !request.extension_mandatory.is_empty() {
                return error(400, "no extension is supported");
            }
            let number = request.number.unwrap_or(1);
            let bits = request.size.unwrap_or(DEFAULT_BITS);
            if number == 0 || number > MAX_PER_REQUEST {
                return error(400, "number is out of range");
            }
            if !(MIN_BITS..=MAX_BITS).contains(&bits) || bits % 8 != 0 {
                return error(400, "size is out of range or not a multiple of 8");
            }
            match store.take(number, bits / 8) {
                Ok(Some(v)) => keys(v),
                Ok(None) => error(503, "not enough keys left"),
                Err(_) => error(503, "cannot update the key file"),
            }
        }
        "dec_keys" => {
            let ids = if method == "POST" {
                match serde_json::from_slice::<KeyIds>(body) {
                    Ok(r) => r.ids.into_iter().map(|k| k.id).collect(),
                    Err(_) => return error(400, "the body is not a list of key IDs"),
                }
            } else {
                query(q, "key_ID").map(|id| vec![id.to_string()]).unwrap_or_default()
            };
            if ids.is_empty() || ids.len() > MAX_PER_REQUEST {
                return error(400, "give 1 to 16 key IDs");
            }
            match store.redeem(&ids) {
                Ok(Some(v)) => keys(v),
                Ok(None) => error(400, "a key ID is unknown or already used"),
                Err(_) => error(503, "cannot update the key file"),
            }
        }
        _ => error(404, "unknown path"),
    }
}
