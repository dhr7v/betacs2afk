//! System tray icon + persistent pairing "balloon" popup (Windows-only).
//!
//! Both live on a single message thread:
//!   * a hidden message-only window hosts the Shell_NotifyIcon tray icon
//!     (taskbar overflow area, no console window),
//!   * a small topmost popup shows the pairing QR code and stays visible until
//!     dismissed ("persistent QR balloon").
//!
//! The detection thread posts WM_SHOW_ALERT to surface a standalone alert
//! popup when no phone is paired (desktop fallback per the rewrite plan).

#[cfg(not(windows))]
use std::sync::Arc;
#[cfg(not(windows))]
use crate::store::Store;

#[cfg(windows)]
mod imp {
    use std::sync::{Arc, Mutex, OnceLock};

    use windows_sys::Win32::Foundation::{
        HWND, HINSTANCE, HANDLE, CloseHandle, POINT, RECT, LPARAM, WPARAM, LRESULT,
        ERROR_ALREADY_EXISTS, GetLastError,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::*;
    use windows_sys::Win32::UI::HiDpi::{
    SetProcessDpiAwarenessContext, DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2,
};
    use windows_sys::Win32::System::Threading::CreateMutexW;
    use windows_sys::Win32::System::Registry::*;
    use windows_sys::Win32::System::Registry::REG_OPTION_NON_VOLATILE;
    use windows_sys::Win32::Graphics::Gdi::*;
    use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows_sys::Win32::UI::Shell::{
        NOTIFYICONDATAW, Shell_NotifyIconW, NIF_MESSAGE, NIF_ICON, NIF_TIP, NIM_ADD, NIM_MODIFY,
    };
    use windows_sys::Win32::UI::Input::KeyboardAndMouse::VK_ESCAPE;

    use crate::store::Store;

    const WM_TRAY_CALLBACK: u32 = WM_APP + 1;
    const WM_SHOW_ALERT: u32 = WM_APP + 10;
    const TIMER_ALERT_HIDE: u32 = 1;

    const ID_TRAY: u32 = 1;
    const IDM_SHOW_QR: u32 = 100;
    const IDM_HIDE_QR: u32 = 101;
    const IDM_AUTOSTART: u32 = 102;
    const IDM_QUIT: u32 = 103;

    const RUN_KEY: &str = "Software\\Microsoft\\Windows\\CurrentVersion\\Run";
    const VALUE_NAME: &str = "betacs2afk";
    const MUTEX_NAME: &str = "betacs2afk-singleton";

    struct Handles {
        tray: HWND,
        balloon: HWND,
    }

    // A window handle is an opaque integer value, not a pointer to thread-local
    // data, so it is safe to share between threads.
    unsafe impl Send for Handles {}
    unsafe impl Sync for Handles {}

    enum BalloonKind {
        Qr { code: String, matrix: Vec<bool>, qr_w: usize },
        Alert,
    }

    struct BalloonState {
        visible: bool,
        kind: Option<BalloonKind>,
    }

    static WINDOWS: OnceLock<Mutex<Handles>> = OnceLock::new();
    static BALLOON: OnceLock<Mutex<BalloonState>> = OnceLock::new();
    static STORE: OnceLock<Mutex<Arc<Store>>> = OnceLock::new();

    fn handles() -> &'static Mutex<Handles> {
        WINDOWS.get_or_init(|| {
            Mutex::new(Handles {
                tray: std::ptr::null_mut() as HWND,
                balloon: std::ptr::null_mut() as HWND,
            })
        })
    }

    fn balloon() -> &'static Mutex<BalloonState> {
        BALLOON.get_or_init(|| {
            Mutex::new(BalloonState {
                visible: false,
                kind: None,
            })
        })
    }

    fn store_handle() -> &'static Mutex<Arc<Store>> {
        STORE.get_or_init(|| {
            Mutex::new(Arc::new(
                Store::load_or_init().expect("betacs2afk state dir"),
            ))
        })
    }

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    pub fn show_startup_error(msg: &str) {
        unsafe {
            MessageBoxW(
                std::ptr::null_mut() as HWND,
                wide(msg).as_ptr(),
                wide("betacs2afk").as_ptr(),
                MB_ICONERROR | MB_OK,
            );
        }
    }

    pub fn is_autostart_on() -> bool {
        unsafe {
            let mut key: HKEY = std::ptr::null_mut() as HKEY;
            if RegOpenKeyExW(
                HKEY_CURRENT_USER,
                wide(RUN_KEY).as_ptr(),
                0,
                KEY_READ,
                &mut key,
            ) != 0
            {
                return false;
            }
            let mut buf = [0u16; 512];
            let mut size: u32 = (buf.len() * 2) as u32;
            let rc = RegQueryValueExW(
                key,
                wide(VALUE_NAME).as_ptr(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                buf.as_mut_ptr().cast(),
                &mut size,
            );
            RegCloseKey(key);
            rc == 0
        }
    }

    pub fn set_autostart(on: bool) {
        unsafe {
            let mut key: HKEY = std::ptr::null_mut() as HKEY;
            if RegCreateKeyExW(
                HKEY_CURRENT_USER,
                wide(RUN_KEY).as_ptr(),
                0,
                std::ptr::null(),
                REG_OPTION_NON_VOLATILE,
                KEY_SET_VALUE,
                std::ptr::null(),
                &mut key,
                std::ptr::null_mut(),
            ) != 0
            {
                return;
            }
            if on {
                let exe = std::env::current_exe()
                    .map(|p| format!("\"{}\"", p.display()))
                    .unwrap_or_default();
                let exe_w = wide(&exe);
                RegSetValueExW(
                    key,
                    wide(VALUE_NAME).as_ptr(),
                    0,
                    REG_SZ,
                    exe_w.as_ptr().cast(),
                    (exe_w.len() * 2) as u32,
                );
            } else {
                RegDeleteValueW(key, wide(VALUE_NAME).as_ptr());
            }
            RegCloseKey(key);
        }
    }

    fn create_icon() -> HICON {
        unsafe {
            let size: i32 = 32;
            let hdc = GetDC(std::ptr::null_mut() as HWND);
            let mem = CreateCompatibleDC(hdc);
            let bmp = CreateCompatibleBitmap(hdc, size, size);
            let old = SelectObject(mem, bmp as HGDIOBJ);

            let bg = CreateSolidBrush(0x1C1510); // BGR: dark slate
            let rect = RECT {
                left: 0,
                top: 0,
                right: size,
                bottom: size,
            };
            FillRect(mem, &rect, bg);
            DeleteObject(bg as HGDIOBJ);

            let pen = CreatePen(PS_SOLID, 3, 0x00CC44); // green
            SelectObject(mem, pen as HGDIOBJ);
            Ellipse(mem, 4, 4, size - 4, size - 4);
            DeleteObject(pen as HGDIOBJ);

            SelectObject(mem, old);
            DeleteDC(mem);
            ReleaseDC(std::ptr::null_mut() as HWND, hdc);

            // Mask: everything opaque.
            let mask = CreateBitmap(size, size, 1, 1, std::ptr::null_mut());
            let info = ICONINFO {
                fIcon: 1,
                xHotspot: 0,
                yHotspot: 0,
                hbmMask: mask,
                hbmColor: bmp,
            };
            let icon = CreateIconIndirect(&info);
            DeleteObject(bmp as HGDIOBJ);
            DeleteObject(mask as HGDIOBJ);
            icon
        }
    }

    fn show_balloon(code: &str, matrix: &[bool], qr_w: usize) {
        let hinstance = unsafe { GetModuleHandleW(std::ptr::null()) };
        let hwnd = ensure_balloon_window(hinstance);

        let st = balloon();
        let mut s = st.lock().unwrap();
        s.visible = true;
        s.kind = Some(BalloonKind::Qr {
            code: code.to_string(),
            matrix: matrix.to_vec(),
            qr_w,
        });
        drop(s);

        let scale: i32 = 3;
        let pad: i32 = 16;
        let qr_px = (qr_w as i32) * scale;
        let width = qr_px.max(240) + 2 * pad;
        let height = qr_px + 100;
        unsafe {
            let (sw, sh) = (GetSystemMetrics(SM_CXSCREEN), GetSystemMetrics(SM_CYSCREEN));
            let x = sw - width - 16;
            let y = sh - height - 16;
            SetWindowPos(
                hwnd,
                HWND_TOPMOST,
                x,
                y,
                width,
                height,
                SWP_NOSIZE | SWP_SHOWWINDOW,
            );
            ShowWindow(hwnd, SW_SHOW);
            UpdateWindow(hwnd);
        }
        set_tray_tooltip(&format!("betacs2afk — pairing code: {code}"));
    }

    fn show_alert_popup() {
        let hinstance = unsafe { GetModuleHandleW(std::ptr::null()) };
        let hwnd = ensure_balloon_window(hinstance);

        let st = balloon();
        let mut s = st.lock().unwrap();
        s.visible = true;
        s.kind = Some(BalloonKind::Alert);
        drop(s);
        unsafe {
            SetWindowPos(
                hwnd,
                HWND_TOPMOST,
                0,
                0,
                320,
                150,
                SWP_NOMOVE | SWP_SHOWWINDOW,
            );
            ShowWindow(hwnd, SW_SHOW);
            UpdateWindow(hwnd);
            SetTimer(hwnd, TIMER_ALERT_HIDE as usize, 10_000, None);
        }
        set_tray_tooltip("CS2 match — Accept available!");
    }

    pub fn hide_balloon() {
        let hwnd = handles().lock().unwrap().balloon;
        unsafe {
            KillTimer(hwnd, TIMER_ALERT_HIDE as usize);
            ShowWindow(hwnd, SW_HIDE);
        }
        let mut s = balloon().lock().unwrap();
        s.visible = false;
        s.kind = None;
        set_tray_tooltip("betacs2afk — CS2 match accept");
    }

    fn set_tray_tooltip(tip: &str) {
        unsafe {
            let h = handles().lock().unwrap();
            let mut nid: NOTIFYICONDATAW = std::mem::zeroed();
            nid.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
            nid.hWnd = h.tray;
            nid.uID = ID_TRAY;
            nid.uFlags = NIF_TIP;
            let w = wide(tip);
            nid.szTip[..w.len().min(128)].copy_from_slice(&w);
            Shell_NotifyIconW(NIM_MODIFY, &nid);
        }
    }

    fn show_pairing_from_tray() {
        let st = store_handle();
        let s = st.lock().unwrap();
        let port = s.config().port;
        let (code, created) = s.pairing_state();
        drop(s);
        let now = crate::store::now_ms();
        let code = if code.is_empty() || now.saturating_sub(created) > crate::store::PAIRING_TTL_MS {
            let st = store_handle();
            st.lock().unwrap().rotate_pairing()
        } else {
            code
        };
        let ip = crate::store::lan_ip().unwrap_or_else(|| "127.0.0.1".to_string());
        let url = format!("https://{ip}:{port}/#{code}");
        let qr = qrcode::QrCode::new(&url);
        let (matrix, qr_w) = match &qr {
            Ok(q) => {
                let w = q.width();
                let m: Vec<bool> = q.to_colors().iter().map(|c| *c == qrcode::Color::Dark).collect();
                (m, w)
            }
            Err(_) => (Vec::new(), 0),
        };
        show_balloon(&code, &matrix, qr_w);
    }

    fn show_tray_menu(tray: HWND) {
        let on = is_autostart_on();
        unsafe {
            let menu = CreatePopupMenu();
            AppendMenuW(
                menu,
                MF_STRING,
                IDM_SHOW_QR as usize,
                wide("Show pairing QR").as_ptr(),
            );
            AppendMenuW(
                menu,
                MF_STRING,
                IDM_HIDE_QR as usize,
                wide("Hide pairing QR").as_ptr(),
            );
            AppendMenuW(menu, MF_SEPARATOR, 0, std::ptr::null());
            AppendMenuW(
                menu,
                MF_STRING,
                IDM_AUTOSTART as usize,
                wide(if on { "Disable autostart" } else { "Enable autostart" }).as_ptr(),
            );
            AppendMenuW(menu, MF_SEPARATOR, 0, std::ptr::null());
            AppendMenuW(menu, MF_STRING, IDM_QUIT as usize, wide("Quit").as_ptr());

            let mut pt = POINT { x: 0, y: 0 };
            GetCursorPos(&mut pt);
            SetForegroundWindow(tray);
            let cmd = TrackPopupMenu(
                menu,
                TPM_LEFTALIGN | TPM_RIGHTBUTTON | TPM_RETURNCMD,
                pt.x,
                pt.y,
                0,
                tray,
                std::ptr::null(),
            );
            DestroyMenu(menu);
            match cmd as u32 {
                IDM_QUIT => PostQuitMessage(0),
                IDM_AUTOSTART => set_autostart(!on),
                IDM_SHOW_QR => show_pairing_from_tray(),
                IDM_HIDE_QR => hide_balloon(),
                _ => {}
            }
        }
    }

    unsafe extern "system" fn wnd_proc(
        hwnd: HWND,
        msg: u32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        let h = handles();
        let is_balloon = h.lock().unwrap().balloon == hwnd;

        match msg {
            WM_DESTROY if is_balloon => {
                h.lock().unwrap().balloon = std::ptr::null_mut() as HWND;
                0
            }
            WM_DESTROY => {
                PostQuitMessage(0);
                0
            }
            WM_TRAY_CALLBACK => match lparam as u32 {
                WM_LBUTTONUP => {
                    let st = store_handle();
                    if st.lock().unwrap().devices_len() == 0 {
                        show_pairing_from_tray();
                    }
                    0
                }
                WM_RBUTTONUP => {
                    show_tray_menu(tray_window());
                    0
                }
                _ => DefWindowProcW(hwnd, msg, wparam, lparam),
            },
            WM_SHOW_ALERT => {
                show_alert_popup();
                0
            }
            WM_TIMER if wparam as u32 == TIMER_ALERT_HIDE => {
                hide_balloon();
                0
            }
            WM_PAINT if is_balloon => {
                paint_balloon(hwnd);
                0
            }
            WM_ERASEBKGND if is_balloon => 1,
            WM_KEYDOWN if is_balloon && wparam as u32 == VK_ESCAPE as u32 => {
                hide_balloon();
                0
            }
            _ => DefWindowProcW(hwnd, msg, wparam, lparam),
        }
    }

    fn tray_window() -> HWND {
        handles().lock().unwrap().tray
    }

    fn ensure_balloon_window(hinstance: HINSTANCE) -> HWND {
        {
            let h = handles();
            if !h.lock().unwrap().balloon.is_null() {
                return h.lock().unwrap().balloon;
            }
        }
        let class = wide("Betacs2afkBalloon");
        unsafe {
            let wc = WNDCLASSEXW {
                cbSize: std::mem::size_of::<WNDCLASSEXW>() as u32,
                style: 0,
                lpfnWndProc: Some(wnd_proc),
                cbClsExtra: 0,
                cbWndExtra: 0,
                hInstance: hinstance,
                hIcon: std::ptr::null_mut() as HICON,
                hCursor: LoadCursorW(std::ptr::null_mut(), IDC_ARROW),
                hbrBackground: std::ptr::null_mut() as HBRUSH,
                lpszMenuName: std::ptr::null(),
                lpszClassName: class.as_ptr(),
                hIconSm: std::ptr::null_mut() as HICON,
            };
            let _ = RegisterClassExW(&wc);
            let hwnd = CreateWindowExW(
                WS_EX_TOOLWINDOW | WS_EX_TOPMOST | WS_EX_NOACTIVATE,
                class.as_ptr(),
                wide("betacs2afk").as_ptr(),
                WS_POPUP,
                0,
                0,
                1,
                1,
                std::ptr::null_mut() as HWND,
                std::ptr::null_mut() as HMENU,
                hinstance,
                std::ptr::null(),
            );
            handles().lock().unwrap().balloon = hwnd;
            hwnd
        }
    }

    fn paint_balloon(hwnd: HWND) {
        let st = balloon();
        let s = st.lock().unwrap();
        let Some(ref kind) = s.kind else {
            return;
        };
        unsafe {
            let mut ps: PAINTSTRUCT = std::mem::zeroed();
            let hdc = BeginPaint(hwnd, &mut ps);
            let mut rect: RECT = std::mem::zeroed();
            GetClientRect(hwnd, &mut rect);

            let bg = CreateSolidBrush(0x14100B);
            FillRect(hdc, &rect, bg);
            DeleteObject(bg as HGDIOBJ);

            SelectObject(hdc, GetStockObject(DEFAULT_GUI_FONT));
            SetTextColor(hdc, 0xE8EEF5);
            SetBkMode(hdc, 1); // TRANSPARENT

            let pad: i32 = 16;
            let mut y: i32 = 10;

            match kind {
                BalloonKind::Qr { code, matrix, qr_w } => {
                    let title = wide("betacs2afk — pair your phone");
                    let mut r = RECT {
                        left: pad,
                        top: y,
                        right: rect.right - pad,
                        bottom: y + 24,
                    };
                    DrawTextW(
                        hdc,
                        title.as_ptr(),
                        (title.len() - 1) as i32,
                        &mut r,
                        DT_CENTER | DT_SINGLELINE,
                    );
                    y += 30;

                    let code_w = wide(code);
                    let mut r = RECT {
                        left: pad,
                        top: y,
                        right: rect.right - pad,
                        bottom: y + 24,
                    };
                    DrawTextW(
                        hdc,
                        code_w.as_ptr(),
                        (code_w.len() - 1) as i32,
                        &mut r,
                        DT_CENTER | DT_SINGLELINE,
                    );
                    y += 30;

                    let scale: i32 = 3;
                    let qr_px = (*qr_w as i32) * scale;
                    let x0 = ((rect.right - rect.left) - qr_px) / 2;
                    let brush = CreateSolidBrush(0x000000);
                    for (i, &dark) in matrix.iter().enumerate() {
                        if !dark {
                            continue;
                        }
                        let mx = (i % *qr_w) as i32 * scale;
                        let my = (i / *qr_w) as i32 * scale;
                        let mrect = RECT {
                            left: x0 + mx,
                            top: y + my,
                            right: x0 + mx + scale,
                            bottom: y + my + scale,
                        };
                        FillRect(hdc, &mrect, brush);
                        }
                        DeleteObject(brush as HGDIOBJ);
                    y += qr_px + 14;

                    let hint = wide("Scan with your phone on the same Wi-Fi  ·  Esc to dismiss");
                    let mut r = RECT {
                        left: pad,
                        top: y,
                        right: rect.right - pad,
                        bottom: y + 20,
                    };
                    DrawTextW(
                        hdc,
                        hint.as_ptr(),
                        (hint.len() - 1) as i32,
                        &mut r,
                        DT_CENTER | DT_SINGLELINE,
                    );
                }
                BalloonKind::Alert => {
                    let title = wide("CS2 match accept available");
                    let mut r = RECT {
                        left: pad,
                        top: y,
                        right: rect.right - pad,
                        bottom: y + 28,
                    };
                    DrawTextW(
                        hdc,
                        title.as_ptr(),
                        (title.len() - 1) as i32,
                        &mut r,
                        DT_CENTER | DT_SINGLELINE,
                    );
                    y += 36;
                    let body = wide("Pair your phone to accept, or dismiss this alert.");
                    let mut r = RECT {
                        left: pad,
                        top: y,
                        right: rect.right - pad,
                        bottom: y + 60,
                    };
                    DrawTextW(
                        hdc,
                        body.as_ptr(),
                        (body.len() - 1) as i32,
                        &mut r,
                        DT_CENTER | DT_WORDBREAK,
                    );
                }
            }

            EndPaint(hwnd, &ps);
        }
    }

    fn register_classes(hinstance: HINSTANCE) {
        for name in ["Betacs2afkTray", "Betacs2afkBalloon"] {
            let class = wide(name);
            unsafe {
                let wc = WNDCLASSEXW {
                    cbSize: std::mem::size_of::<WNDCLASSEXW>() as u32,
                    style: 0,
                    lpfnWndProc: Some(wnd_proc),
                    cbClsExtra: 0,
                    cbWndExtra: 0,
                    hInstance: hinstance,
                    hIcon: std::ptr::null_mut() as HICON,
                    hCursor: LoadCursorW(std::ptr::null_mut(), IDC_ARROW),
                    hbrBackground: std::ptr::null_mut() as HBRUSH,
                    lpszMenuName: std::ptr::null(),
                    lpszClassName: class.as_ptr(),
                    hIconSm: std::ptr::null_mut() as HICON,
                };
                let _ = RegisterClassExW(&wc);
            }
        }
    }

    /// Single-instance guard: returns `None` when another instance is running.
    pub fn single_instance() -> Option<HANDLE> {
        unsafe {
            let m = CreateMutexW(std::ptr::null_mut(), 0, wide(MUTEX_NAME).as_ptr());
            if m.is_null() {
                return None;
            }
            if GetLastError() == ERROR_ALREADY_EXISTS {
                CloseHandle(m);
                return None;
            }
            Some(m)
        }
    }

    /// Blocking UI thread: tray icon + pairing balloon message loop. Never returns.
    pub fn run_ui_loop(store: Arc<Store>) -> ! {
        unsafe {
            let _ = SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
            }
            let hinstance = unsafe { GetModuleHandleW(std::ptr::null()) };
            STORE.get_or_init(|| Mutex::new(store));
        register_classes(hinstance);

        let tray = unsafe {
            let class = wide("Betacs2afkTray");
            let hwnd = CreateWindowExW(
                0,
                class.as_ptr(),
                wide("betacs2afk").as_ptr(),
                0,
                0,
                0,
                0,
                0,
                HWND_MESSAGE,
                std::ptr::null_mut() as HMENU,
                hinstance,
                std::ptr::null(),
            );
            if hwnd.is_null() {
                panic!("CreateWindowExW failed: cannot create tray message window");
            }
            handles().lock().unwrap().tray = hwnd;
            hwnd
        };

        let icon = create_icon();
        if icon.is_null() {
            panic!("create_icon failed: cannot create tray icon");
        }
        unsafe {
            let mut nid: NOTIFYICONDATAW = std::mem::zeroed();
            nid.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
            nid.hWnd = tray;
            nid.uID = ID_TRAY;
            nid.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
            nid.uCallbackMessage = WM_TRAY_CALLBACK;
            nid.hIcon = icon;
            let tip = wide("betacs2afk — CS2 match accept");
            nid.szTip[..tip.len().min(128)].copy_from_slice(&tip);
            if Shell_NotifyIconW(NIM_ADD, &nid) == 0 {
                panic!("Shell_NotifyIconW(NIM_ADD) failed: tray icon not added");
            }
        }

        if store_handle().lock().unwrap().devices_len() == 0 {
            show_pairing_from_tray();
        }

        let mut msg: MSG = unsafe { std::mem::zeroed() };
        loop {
            let ret = unsafe { GetMessageW(&mut msg, std::ptr::null_mut() as HWND, 0, 0) };
            if ret == 0 {
                break; // WM_QUIT
            }
            if ret == -1 {
                break;
            }
            unsafe {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        }
        std::process::exit(0);
    }
}

#[cfg(windows)]
pub use imp::{run_ui_loop, single_instance, show_startup_error, is_autostart_on, set_autostart};

#[cfg(not(windows))]
pub fn run_ui_loop(_store: Arc<Store>) -> ! {
    loop {
        std::thread::park();
    }
}

#[cfg(not(windows))]
pub fn single_instance() -> Option<()> {
    None
}

#[cfg(not(windows))]
pub fn show_startup_error(msg: &str) {
    eprintln!("{msg}");
}

#[cfg(not(windows))]
pub fn is_autostart_on() -> bool {
    false
}

#[cfg(not(windows))]
pub fn set_autostart(_on: bool) {}
