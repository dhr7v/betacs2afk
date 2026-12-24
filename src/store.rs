//! Persistent state: config, TLS identity, enrolled devices, pairing code,
//! button template, and the append-only audit log.
//!
//! All state lives under `%APPDATA%\betacs2afk` on Windows
//! (`$XDG_DATA_HOME/betacs2afk` or `~/.local/share/betacs2afk` elsewhere).

use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::sync::{Mutex, MutexGuard};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

pub fn sha256_hex(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    hex_encode(&h.finalize())
}

/// Constant-time equality for byte slices (avoids leaking match position).
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

// ---------------------------------------------------------------------------

const HEX: &[u8; 16] = b"0123456789abcdef";

fn hex_encode(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0F) as usize] as char);
    }
    s
}

/// Base64 (standard alphabet) encode, no padding line breaks.
#[allow(clippy::manual_div_ceil)]
pub fn base64_encode(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let a = chunk[0];
        let b = chunk.get(1).copied().unwrap_or(0);
        let c = chunk.get(2).copied().unwrap_or(0);
        let n = ((a as u32) << 16) | ((b as u32) << 8) | (c as u32);
        out.push(TABLE[((n >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3F) as usize] as char);
        out.push(if chunk.len() > 1 { TABLE[((n >> 6) & 0x3F) as usize] as char } else { '=' });
        out.push(if chunk.len() > 2 { TABLE[(n & 0x3F) as usize] as char } else { '=' });
    }
    out
}

pub fn base64_decode(s: &str) -> Option<Vec<u8>> {
    fn val(c: u8) -> Option<u32> {
        match c {
            b'A'..=b'Z' => Some((c - b'A') as u32),
            b'a'..=b'z' => Some((c - b'a' + 26) as u32),
            b'0'..=b'9' => Some((c - b'0' + 52) as u32),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let s = s.trim();
    let mut out = Vec::new();
    for chunk in s.as_bytes().chunks(4) {
        if chunk.len() < 4 {
            return None;
        }
        let mut n = 0u32;
        let mut valid = 4usize;
        for (i, &c) in chunk.iter().enumerate() {
            match val(c) {
                Some(v) => n = (n << 6) | v,
                None if c == b'=' => valid = i,
                None => return None,
            }
        }
        if valid < 2 {
            return None;
        }
        out.push((n >> 16) as u8);
        if valid > 2 {
            out.push((n >> 8) as u8);
        }
        if valid > 3 {
            out.push(n as u8);
        }
    }
    Some(out)
}

mod b64 {
    use super::{base64_decode, base64_encode};
    use serde::{de, Deserialize, Deserializer, Serializer};

    pub fn serialize<S>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&base64_encode(bytes))
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Vec<u8>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let s = String::deserialize(deserializer)?;
        base64_decode(&s).ok_or_else(|| de::Error::custom("invalid base64"))
    }
}

// ---------------------------------------------------------------------------

pub fn data_dir() -> PathBuf {
    if let Ok(appdata) = std::env::var("APPDATA") {
        return PathBuf::from(appdata).join("betacs2afk");
    }
    if let Ok(xdg) = std::env::var("XDG_DATA_HOME") {
        return PathBuf::from(xdg).join("betacs2afk");
    }
    let home = std::env::var("HOME").unwrap_or_else(|_| ".".to_string());
    PathBuf::from(home).join(".local/share/betacs2afk")
}

/// Best-effort LAN IP for the QR balloon / printed URL (UDP connect sends no packets).
pub fn lan_ip() -> Option<String> {
    let s = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
    s.connect("8.8.8.8:80").ok()?;
    s.local_addr().ok().map(|a| a.ip().to_string())
}

fn default_port() -> u16 {
    8777
}
fn default_title() -> String {
    "Counter-Strike 2".to_string()
}
fn default_interval() -> u64 {
    750
}
fn default_ttl() -> u64 {
    60_000
}
fn default_true() -> bool {
    true
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Webhook {
    pub url: String,
    #[serde(default)]
    pub bearer: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Config {
    #[serde(default = "default_port")]
    pub port: u16,
    #[serde(default = "default_title")]
    pub expected_title: String,
    #[serde(default = "default_interval")]
    pub sample_interval_ms: u64,
    #[serde(default = "default_ttl")]
    pub alert_ttl_ms: u64,
    #[serde(default)]
    pub webhook: Option<Webhook>,
    #[serde(default = "default_true")]
    pub lan_only: bool,
    #[serde(default)]
    pub dry_run: bool,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            port: default_port(),
            expected_title: default_title(),
            sample_interval_ms: default_interval(),
            alert_ttl_ms: default_ttl(),
            webhook: None,
            lan_only: true,
            dry_run: false,
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Device {
    pub name: String,
    pub token_hash: String,
    pub enrolled_at: u64,
    #[serde(default)]
    pub last_seen: Option<u64>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Pairing {
    pub code: String,
    pub created_ms: u64,
}

/// Pairing codes are single-use and expire after 10 minutes.
pub const PAIRING_TTL_MS: u64 = 600_000;

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Template {
    pub width: u32,
    pub height: u32,
    pub x: i32,
    pub y: i32,
    pub w: i32,
    pub h: i32,
    #[serde(with = "b64")]
    pub bgra: Vec<u8>,
}

pub struct Store {
    pub dir: PathBuf,
    pub config: Config,
    pub cert_der: Vec<u8>,
    pub key_der: Vec<u8>,
    pub fingerprint: String,
    devices: Mutex<Vec<Device>>,
    pairing: Mutex<Pairing>,
    template: Mutex<Option<Template>>,
}

fn generate_code() -> String {
    const ALPHABET: &[u8] = b"23456789ABCDEFGHJKMNPQRSTVWXYZ"; // 32 chars, ambiguous removed
    use rand::Rng;
    let mut rng = rand::thread_rng();
    (0..8).map(|_| ALPHABET[rng.gen_range(0..ALPHABET.len())] as char).collect()
}

pub fn generate_identity() -> Result<(Vec<u8>, Vec<u8>, String), String> {
    let key_pair = rcgen::KeyPair::generate().map_err(|e| format!("rcgen key: {e}"))?;
    let mut params = rcgen::CertificateParams::new(vec!["localhost".to_string()])
        .map_err(|e| format!("rcgen params: {e}"))?;
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "betacs2afk");
    params.subject_alt_names.push(rcgen::SanType::DnsName(
        rcgen::Ia5String::try_from("localhost".to_string()).unwrap(),
    ));
    if let Some(ip) = lan_ip() {
        if let Ok(ip_addr) = ip.parse::<std::net::IpAddr>() {
            params.subject_alt_names.push(rcgen::SanType::IpAddress(ip_addr));
        }
    }
    let cert = params
        .self_signed(&key_pair)
        .map_err(|e| format!("rcgen cert: {e}"))?;
    let cert_der = cert.der().to_vec();
    let key_der = key_pair.serialize_der();
    let fingerprint = sha256_hex(&cert_der);
    Ok((cert_der, key_der, fingerprint))
}

impl Store {
    pub fn load_or_init() -> Result<Store, String> {
        let dir = data_dir();
        fs::create_dir_all(dir.join("identity"))
            .map_err(|e| format!("create {}: {e}", dir.display()))?;
        fs::create_dir_all(dir.join("logs")).map_err(|e| e.to_string())?;

        let config = {
            let p = dir.join("config.toml");
            if p.exists() {
                let s = fs::read_to_string(&p).map_err(|e| e.to_string())?;
                toml::from_str(&s).unwrap_or_default()
            } else {
                Config::default()
            }
        };

        let identity = dir.join("identity");
        let cert_path = identity.join("tls.crt");
        let key_path = identity.join("tls.key");
        let (cert_der, key_der, fingerprint) = if cert_path.exists() && key_path.exists() {
            let cert = fs::read(&cert_path).map_err(|e| e.to_string())?;
            let fp = sha256_hex(&cert);
            let key = fs::read(&key_path).map_err(|e| e.to_string())?;
            (cert, key, fp)
        } else {
            let (cert, key, fp) = generate_identity()?;
            fs::write(&cert_path, &cert).map_err(|e| e.to_string())?;
            fs::write(&key_path, &key).map_err(|e| e.to_string())?;
            (cert, key, fp)
        };

        let devices: Vec<Device> = {
            let p = dir.join("devices.json");
            if p.exists() {
                let s = fs::read_to_string(&p).map_err(|e| e.to_string())?;
                serde_json::from_str(&s).unwrap_or_default()
            } else {
                Vec::new()
            }
        };

        let pairing: Pairing = {
            let p = dir.join("pairing.json");
            if p.exists() {
                let s = fs::read_to_string(&p).map_err(|e| e.to_string())?;
                serde_json::from_str(&s).unwrap_or(Pairing {
                    code: generate_code(),
                    created_ms: now_ms(),
                })
            } else {
                Pairing {
                    code: generate_code(),
                    created_ms: now_ms(),
                }
            }
        };

        let template: Option<Template> = {
            let p = dir.join("template.json");
            if p.exists() {
                fs::read_to_string(&p)
                    .ok()
                    .and_then(|s| serde_json::from_str(&s).ok())
            } else {
                None
            }
        };

        Ok(Store {
            dir,
            config,
            cert_der,
            key_der,
            fingerprint,
            devices: Mutex::new(devices),
            pairing: Mutex::new(pairing),
            template: Mutex::new(template),
        })
    }

    pub fn config(&self) -> &Config {
        &self.config
    }

    pub fn cert_der(&self) -> &[u8] {
        &self.cert_der
    }

    pub fn key_der(&self) -> &[u8] {
        &self.key_der
    }

    pub fn fingerprint(&self) -> &str {
        &self.fingerprint
    }

    pub fn devices_len(&self) -> usize {
        self.devices.lock().unwrap().len()
    }

    pub fn find_device(&self, token_hash: &str) -> Option<Device> {
        self.devices
            .lock()
            .unwrap()
            .iter()
            .find(|d| d.token_hash == token_hash)
            .cloned()
    }

    fn persist_devices(&self) {
        let devices = self.devices.lock().unwrap();
        if let Ok(json) = serde_json::to_string(&*devices) {
            let tmp = self.dir.join("devices.json.tmp");
            if let Ok(mut f) = fs::File::create(&tmp) {
                let _ = f.write_all(json.as_bytes());
                let _ = f.sync_all();
            }
            let _ = fs::rename(&tmp, self.dir.join("devices.json"));
        }
    }

    pub fn add_device(&self, name: &str, token_hash: &str) {
        let mut devices = self.devices.lock().unwrap();
        devices.push(Device {
            name: name.to_string(),
            token_hash: token_hash.to_string(),
            enrolled_at: now_ms(),
            last_seen: None,
        });
        drop(devices);
        self.persist_devices();
    }

    pub fn touch_device(&self, token_hash: &str) {
        let mut devices = self.devices.lock().unwrap();
        if let Some(d) = devices.iter_mut().find(|d| d.token_hash == token_hash) {
            d.last_seen = Some(now_ms());
        }
        drop(devices);
        self.persist_devices();
    }

    pub fn rotate_pairing(&self) -> String {
        let mut p = self.pairing.lock().unwrap();
        p.code = generate_code();
        p.created_ms = now_ms();
        let _ = fs::write(
            self.dir.join("pairing.json"),
            serde_json::to_string(&*p).unwrap_or_default(),
        );
        p.code.clone()
    }

    pub fn pairing_state(&self) -> (String, u64) {
        let p = self.pairing.lock().unwrap();
        (p.code.clone(), p.created_ms)
    }

    /// Validate and consume a pairing code (single use, 10 min TTL).
    pub fn consume_pairing(&self, code: &str) -> bool {
        let mut p = self.pairing.lock().unwrap();
        if p.code.is_empty() {
            return false;
        }
        let ok = ct_eq(p.code.as_bytes(), code.as_bytes())
            && now_ms().saturating_sub(p.created_ms) < PAIRING_TTL_MS;
        if ok {
            p.code.clear();
            let _ = fs::write(
                self.dir.join("pairing.json"),
                serde_json::to_string(&*p).unwrap_or_default(),
            );
        }
        ok
    }

    pub fn save_template(&self, t: &Template) {
        let _ = fs::write(
            self.dir.join("template.json"),
            serde_json::to_vec_pretty(t).unwrap_or_default(),
        );
        *self.template.lock().unwrap() = Some(t.clone());
    }

    pub fn template(&self) -> MutexGuard<'_, Option<Template>> {
        self.template.lock().unwrap()
    }

    /// Append one JSON line to the audit log (rotates at 1 MB, keeps 5 files).
    pub fn append_event(&self, ev: serde_json::Value) {
        let log_dir = self.dir.join("logs");
        let path = log_dir.join("events.jsonl");
        if let Ok(meta) = fs::metadata(&path) {
            if meta.len() > 1_000_000 {
                for i in (1..5).rev() {
                    let from = log_dir.join(format!("events.{i}.jsonl"));
                    let to = log_dir.join(format!("events.{}.jsonl", i + 1));
                    if from.exists() {
                        let _ = fs::rename(&from, &to);
                    }
                }
                let _ = fs::rename(&path, log_dir.join("events.1.jsonl"));
            }
        }
        if let Ok(mut f) = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
        {
            let _ = writeln!(f, "{ev}");
        }
    }
}
