# betacs2afk

`betacs2afk` is a single, static, Windows-only binary that watches the
Counter-Strike 2 accept button on the PC screen and lets you accept the match
from your phone over the LAN. No game memory reading, no cloud relay, no
console window: it lives in the system tray and pairs through a persistent QR
balloon.

```
PC (tray icon + QR balloon)  <-- LAN -->  phone (browser, SSE, Accept button)
```

## Build

Requires Rust 1.75+. The Windows target is the release target:

```sh
cargo build --release --target x86_64-pc-windows-msvc
```

`ring` (rustls TLS provider) contains C sources, so cross-compiling from a
non-Windows host needs a Windows C toolchain on `PATH`, e.g.
`CC_x86_64_pc_windows_msvc=x86_64-w64-mingw32-gcc`.

## Usage

```sh
betacs2afk [--port N] [--interval MS] [--dry-run]
    tray icon + detection + HTTPS server (default; no console window)
betacs2afk enroll            rotate the pairing code and start
betacs2afk status            print config / state
betacs2afk calibrate         save the current Accept button as a template
betacs2afk reset-key         rotate the persistent TLS identity
betacs2afk autostart enable|disable   HKCU Run (no admin)
```

The first time you run it, a persistent QR balloon appears above the taskbar
(and can be re-shown from the tray menu). Your phone scans the QR, enters the
8-character pairing code, and is enrolled with a per-device bearer token.
Subsequent alerts pop up on the phone over SSE: beep, vibration, notification,
and an **ACCEPT MATCH** button that sends one click to the CS2 button after a
foreground + position recheck.

State lives in `%APPDATA%\betacs2afk`:
- `config.toml` — port, sample interval, alert TTL, webhook, dry-run, lan-only
- `identity/` — persistent TLS certificate + key (generated once at first start)
- `devices.json` — enrolled phones (tokens stored as SHA-256 hashes)
- `template.json` — calibrated Accept-button template (optional)
- `logs/events.jsonl` — append-only audit log (rotated at 1 MB)

## Design highlights

- **Tray-first:** `Shell_NotifyIcon` icon in the taskbar overflow area; the
  pairing balloon is a persistent topmost popup, dismissible and re-showable
  from the tray menu. `#![windows_subsystem = "windows"]` means no console
  window ever appears.
- **Detection:** GDI BitBlt of the foreground CS2 client area, green-mask
  connected components with the same shape/centering heuristics as the
  original Python tool, optional calibrated template confirmation, and the
  proven VisualGate (2 stable observations → arm; 2 absences → disarm; one
  click per event; pre-click recheck before the click).
- **Security:** TLS 1.3 only (rustls + ring), persistent self-signed identity
  trusted on first enroll, per-device bearer tokens hashed server-side,
  `Authorization: Bearer` (no CSRF), 10 failed attempts/min per IP → 60 s
  lockout, request bodies ≤ 256 B, strict path allowlist, no CORS headers,
  append-only audited event log.
- **Alerts:** push (SSE), not poll — zero idle requests; unacked alerts
  re-push after 30 s, max 3 times; desktop fallback popup + beep when no
  phone is paired.
- **Lightweight:** `windows-sys` bindings only, hand-rolled HTTP/1.1, no
  tokio/axum, release build targets ≤ 4 MB stripped, ≤ 20 MB RSS idle, ≤ 0.5 %
  idle CPU.

## Modules

```
src/main.rs     CLI dispatch + single-instance guard
src/backend.rs  CaptureBackend trait + GDI BitBlt capture + mouse click
src/detect.rs   green-mask connected components + VisualGate state machine
src/store.rs    %APPDATA% state: config, identity, devices, pairing, template, audit log
src/auth.rs     bearer tokens, constant-time compare, per-IP rate limit/lockout
src/server.rs   hand-rolled HTTP/1.1 + rustls TLS 1.3 + SSE, routes, game loop
src/tray.rs     tray icon + persistent pairing balloon + autostart registry
src/spa.rs      embedded phone.html (single file, no build step)
```

Phone pairing is a single embedded HTML file (`phone.html`, bundled via
`include_str!`) — no build step, no frontend toolchain.

## Footprint budgets (CI-enforced)

| Metric | Budget |
|---|---|
| release EXE (stripped, LTO) | ≤ 4 MB |
| idle RSS (tray only) | ≤ 20 MB |
| idle CPU | ≤ 0.5 % |
| detect → click latency | ≤ 1.5 s |

## Non-goals

- No game memory reading or injection (pixel + input level only).
- No cross-platform builds: Windows only.
- No account system or cloud relay: LAN-first; an optional outbound webhook
  (Telegram/Discord/ntfy) is the only egress.

## License

MIT.
