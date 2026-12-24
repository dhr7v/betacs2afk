//! Authentication: bearer device tokens, constant-time comparison, per-IP
//! rate limiting and lockout.

use std::collections::HashMap;
use std::time::Duration;

use crate::server;
use crate::store;

pub const MAX_FAILED_ATTEMPTS: u32 = 10;
pub const LOCKOUT_FOR: Duration = Duration::from_secs(60);

#[derive(Default)]
pub struct FailState {
    pub fails: u32,
    pub locked_until: u64,
}

pub fn authenticate(app: &server::App, headers: &HashMap<String, String>, ip: std::net::IpAddr) -> Result<String, u16> {
    {
        let fails = app.fails.lock().unwrap();
        if let Some(f) = fails.get(&ip) {
            if f.locked_until > store::now_ms() {
                return Err(429u16);
            }
        }
    }
    let auth = headers.get("authorization").cloned().unwrap_or_default();
    let token = auth
        .strip_prefix("Bearer ")
        .ok_or(401u16)?
        .to_string();
    if token.is_empty() {
        note_failure(app, ip);
        return Err(401u16);
    }
    let hash = store::sha256_hex(token.as_bytes());
    match app.store().find_device(&hash) {
        Some(d) => {
            app.fails.lock().unwrap().remove(&ip);
            app.store().touch_device(&hash);
            Ok(d.name)
        }
        None => {
            note_failure(app, ip);
            Err(401u16)
        }
    }
}

fn note_failure(app: &server::App, ip: std::net::IpAddr) {
    let mut fails = app.fails.lock().unwrap();
    let f = fails
        .entry(ip)
        .or_insert(FailState {
            fails: 0,
            locked_until: 0,
        });
    f.fails += 1;
    if f.fails >= MAX_FAILED_ATTEMPTS {
        f.locked_until = store::now_ms() + LOCKOUT_FOR.as_millis() as u64;
        f.fails = 0;
        app.store().append_event(serde_json::json!({
            "ts": store::now_ms(),
            "ev": "lockout",
            "ip": ip.to_string(),
        }));
    }
}
