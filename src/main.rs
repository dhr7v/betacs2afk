//! betacs2afk CLI.
//!
//!   betacs2afk [--port N] [--interval MS] [--dry-run]   tray + detection + HTTPS server (default)
//!   betacs2afk enroll                                   rotate pairing code and start
//!   betacs2afk status                                   print config / state
//!   betacs2afk calibrate                                save current Accept button as template
//!   betacs2afk reset-key                                rotate TLS identity
//!   betacs2afk autostart enable|disable                 HKCU Run (no admin)
//!
//! Windows-only. Default run shows no console window: tray icon + detection +
//! HTTPS server run in the background; all configuration lives under
//! %APPDATA%\betacs2afk.

#![windows_subsystem = "windows"]

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::panic;
use std::sync::Arc;

mod auth;
mod backend;
mod detect;
mod server;
mod spa;
mod store;
mod tray;

use backend::default_backend;
use server::App;
use store::Store;
use tray::{is_autostart_on, run_ui_loop, set_autostart, single_instance, show_startup_error};

const VERSION: &str = env!("CARGO_PKG_VERSION");

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if let Err(e) = run(&args) {
        show_startup_error(&e);
        std::process::exit(1);
    }
}

fn run(args: &[String]) -> Result<(), String> {
    match args.first().map(String::as_str) {
        None | Some("run") => cmd_run(&args[1..]),
        Some("enroll") => {
            let store = Store::load_or_init()?;
            store.rotate_pairing();
            cmd_run(&args[1..])
        }
        Some("status") => cmd_status(),
        Some("calibrate") => cmd_calibrate(),
        Some("reset-key") => cmd_reset_key(),
        Some("autostart") => cmd_autostart(&args[1..]),
        Some("--help") | Some("-h") | Some("help") => {
            print_help();
            Ok(())
        }
        Some(other) => {
            eprintln!("unknown command: {other}");
            print_help();
            std::process::exit(2);
        }
    }
}

fn cmd_run(flags: &[String]) -> Result<(), String> {
    // Single instance: a second launch quietly exits (the tray is already up).
    // The kernel mutex outlives this value (we never CloseHandle it), so it
    // guards for the whole process lifetime.
    if single_instance().is_none() {
        return Ok(());
    }

    let store = Arc::new(Store::load_or_init()?);
    let mut cfg = store.config().clone();
    let mut dirty = false;

    let mut i = 0;
    while i < flags.len() {
        match flags[i].as_str() {
            "--port" => {
                if let Some(v) = flags.get(i + 1) {
                    if let Ok(p) = v.parse::<u16>() {
                        cfg.port = p;
                        dirty = true;
                    }
                    i += 2;
                    continue;
                }
            }
            "--interval" => {
                if let Some(v) = flags.get(i + 1) {
                    if let Ok(iv) = v.parse::<u64>() {
                        cfg.sample_interval_ms = iv;
                        dirty = true;
                    }
                    i += 2;
                    continue;
                }
            }
            "--dry-run" => {
                cfg.dry_run = true;
                dirty = true;
            }
            _ => {}
        }
        i += 1;
    }
    if dirty {
        let s = toml::to_string(&cfg).map_err(|e| e.to_string())?;
        std::fs::write(store.dir.join("config.toml"), s).map_err(|e| e.to_string())?;
    }

    let backend = default_backend();
    let app = App::new(Arc::clone(&store), backend);
    app.start_loop();

    let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), cfg.port);
    let app_server = Arc::clone(&app);
    std::thread::spawn(move || {
        if let Err(e) = server::serve(app_server, addr, true) {
            eprintln!("betacs2afk server: {e}");
        }
    });

    // Blocking UI thread: tray icon + pairing balloon. Never returns on Windows.
    // Catch panics here so they surface as a visible MessageBox instead of
    // dying silently (no console with windows_subsystem = "windows").
    let ui_result = panic::catch_unwind(panic::AssertUnwindSafe(|| {
        run_ui_loop(store)
    }));
    match ui_result {
        Err(err) => {
            let msg = if let Some(s) = err.downcast_ref::<&str>() {
                s.to_string()
            } else if let Some(s) = err.downcast_ref::<String>() {
                s.clone()
            } else {
                "betacs2afk UI thread panicked".to_string()
            };
            show_startup_error(&msg);
            std::process::exit(1);
        }
        Ok(_) => unreachable!("run_ui_loop never returns"),
    }
}

fn cmd_status() -> Result<(), String> {
    let store = Store::load_or_init()?;
    let cfg = store.config();
    let (code, created) = store.pairing_state();
    let now = store::now_ms();
    println!("betacs2afk {VERSION}");
    println!("data dir: {}", store.dir.display());
    println!("fingerprint: {}", store.fingerprint());
    println!("devices: {}", store.devices_len());
    println!("port: {}", cfg.port);
    println!("expected title: {}", cfg.expected_title);
    println!("sample interval ms: {}", cfg.sample_interval_ms);
    println!("alert ttl ms: {}", cfg.alert_ttl_ms);
    println!("dry run: {}", cfg.dry_run);
    println!("lan only: {}", cfg.lan_only);
    if code.is_empty() {
        println!("pairing: none (run `betacs2afk enroll`)");
    } else {
        let age_s = now.saturating_sub(created) / 1000;
        println!("pairing: {code} (age {age_s}s, single use, 10 min TTL)");
    }
    println!("autostart: {} (toggle with `betacs2afk autostart enable|disable`)", if is_autostart_on() { "on" } else { "off" });
    Ok(())
}

fn cmd_calibrate() -> Result<(), String> {
    let store = Store::load_or_init()?;
    let backend = default_backend();
    let frame = backend
        .capture()
        .ok_or("no frame captured (no foreground window or unsupported platform)")?;
    let rect = detect::find_button(&frame, store.template().as_ref())
        .ok_or("no Accept button found - put the CS2 window in the foreground and retry")?;
    let tpl = store::Template {
        width: frame.width,
        height: frame.height,
        x: rect.x,
        y: rect.y,
        w: rect.w,
        h: rect.h,
        bgra: frame.bgra,
    };
    store.save_template(&tpl);
    println!("template saved: {}x{} at ({},{})", rect.w, rect.h, rect.x, rect.y);
    Ok(())
}

fn cmd_reset_key() -> Result<(), String> {
    let (cert, key, fingerprint) = store::generate_identity()?;
    let dir = Store::load_or_init()?.dir.join("identity");
    std::fs::write(dir.join("tls.crt"), &cert).map_err(|e| e.to_string())?;
    std::fs::write(dir.join("tls.key"), &key).map_err(|e| e.to_string())?;
    println!("new TLS fingerprint: {fingerprint}");
    println!("restart betacs2afk to serve the new certificate");
    Ok(())
}

fn cmd_autostart(args: &[String]) -> Result<(), String> {
    match args.first().map(String::as_str) {
        Some("enable") => {
            set_autostart(true);
            println!("autostart enabled (HKCU Run, no admin)");
        }
        Some("disable") => {
            set_autostart(false);
            println!("autostart disabled");
        }
        _ => return Err("usage: betacs2afk autostart enable|disable".into()),
    }
    Ok(())
}

fn print_help() {
    println!("betacs2afk {VERSION} - accept CS2 match prompts from your phone over LAN");
    println!();
    println!("USAGE:");
    println!("  betacs2afk [--port N] [--interval MS] [--dry-run]");
    println!("             tray icon + detection + HTTPS server (default, no console window)");
    println!("  betacs2afk enroll                          rotate pairing code and start");
    println!("  betacs2afk status                          print config / state");
    println!("  betacs2afk calibrate                       save current Accept button as template");
    println!("  betacs2afk reset-key                       rotate TLS identity");
    println!("  betacs2afk autostart enable|disable        HKCU Run (no admin)");
    println!();
    println!("State: %APPDATA%\\betacs2afk");
    println!("  config.toml   port, sample interval, alert TTL, webhook, dry-run, lan-only");
    println!("  identity/     persistent TLS certificate + key (generated once at first start)");
    println!("  devices.json  enrolled phones (tokens stored as SHA-256 hashes)");
    println!("  template.json calibrated Accept-button template (optional)");
    println!("  logs/         append-only audit log (events.jsonl, rotated at 1 MB)");
    println!();
    println!("The phone pairs by scanning the persistent tray QR balloon (or opening the");
    println!("printed URL) and entering the single-use pairing code shown on the PC.");
}
