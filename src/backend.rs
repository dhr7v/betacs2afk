//! Capture backends.
//!
//! The trait keeps the detection/gate logic testable with synthetic frames and
//! lets the server run on non-Windows platforms (capture returns None there).
//!
//! Windows path: GDI BitBlt of the foreground window's client area, a direct
//! port of the proven Python implementation. DXGI Desktop Duplication is the
//! documented upgrade path for lower idle CPU (dirty-rect-only updates) and can
//! be added as a second `CaptureBackend` impl behind `--capture dxgi`.


/// A rectangle in client-area pixel coordinates.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rect {
    pub x: i32,
    pub y: i32,
    pub w: i32,
    pub h: i32,
}

impl Rect {
    pub fn center(&self) -> (i32, i32) {
        (self.x + self.w / 2, self.y + self.h / 2)
    }

    /// True when the two rects intersect within `tol` pixels on every side.
    pub fn overlaps_tolerance(&self, other: &Rect, tol: i32) -> bool {
        self.x - tol <= other.x
            && other.x <= self.x + self.w + tol
            && self.y - tol <= other.y
            && other.y <= self.y + self.h + tol
    }
}

/// A captured frame: BGRA, top-down rows, client area of the foreground window.
#[derive(Clone)]
pub struct Frame {
    pub width: u32,
    pub height: u32,
    pub bgra: Vec<u8>,
    pub hwnd: usize,
    pub title: String,
}

pub trait CaptureBackend: Send + Sync {
    fn capture(&self) -> Option<Frame>;
    /// Click at client-area coordinates (x, y) of the window `hwnd`.
    fn click(&self, hwnd: usize, x: i32, y: i32) -> bool;
}

#[cfg(windows)]
pub struct GdiBackend;

#[cfg(windows)]
impl GdiBackend {
    pub fn new() -> Self {
        // Per-monitor DPI awareness so BitBlt returns real pixels.
        unsafe {
            let _ = windows_sys::Win32::UI::HiDpi::SetProcessDpiAwarenessContext(
                windows_sys::Win32::UI::HiDpi::DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2,
            );
        }
        GdiBackend
    }
}

#[cfg(windows)]
impl Default for GdiBackend {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(windows)]
impl CaptureBackend for GdiBackend {
    fn capture(&self) -> Option<Frame> {
        unsafe { capture_gdi() }
    }

    fn click(&self, hwnd: usize, x: i32, y: i32) -> bool {
        unsafe { click_gdi(hwnd, x, y) }
    }
}

#[cfg(windows)]
unsafe fn capture_gdi() -> Option<Frame> {
    use windows_sys::Win32::Foundation::RECT;
    use windows_sys::Win32::Graphics::Gdi::{
        BitBlt, CreateCompatibleBitmap, CreateCompatibleDC, DeleteDC, DeleteObject, GetDC,
        GetDIBits, ReleaseDC, SelectObject, BITMAPINFO, BITMAPINFOHEADER, BI_RGB, DIB_RGB_COLORS,
        SRCCOPY,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        GetClientRect, GetForegroundWindow, GetWindowTextW, IsIconic,
    };

    let hwnd = GetForegroundWindow();
    if hwnd.is_null() || IsIconic(hwnd) != 0 {
        return None; // no foreground, or minimized
    }

    let mut title_buf = [0u16; 512];
    let n = GetWindowTextW(hwnd, title_buf.as_mut_ptr(), 512);
    if n <= 0 {
        return None;
    }
    let title = String::from_utf16_lossy(&title_buf[..n as usize]);

    let mut rect = RECT {
        left: 0,
        top: 0,
        right: 0,
        bottom: 0,
    };
    if GetClientRect(hwnd, &mut rect) == 0 {
        return None;
    }
    let w = rect.right - rect.left;
    let h = rect.bottom - rect.top;
    if w < 400 || h < 300 || w > 10_000 || h > 10_000 {
        return None; // unsupported window size
    }

    let screen_dc = GetDC(hwnd);
    if screen_dc.is_null() {
        return None;
    }
    let mem_dc = CreateCompatibleDC(screen_dc);
    let bmp = CreateCompatibleBitmap(screen_dc, w, h);
    let old = SelectObject(mem_dc, bmp);

    let mut bgra: Vec<u8> = Vec::new();
    let mut ok = false;
    if BitBlt(mem_dc, 0, 0, w, h, screen_dc, 0, 0, SRCCOPY) != 0 {
        let mut bmi: BITMAPINFO = unsafe { std::mem::zeroed() };
        bmi.bmiHeader.biSize = std::mem::size_of::<BITMAPINFOHEADER>() as u32;
        bmi.bmiHeader.biWidth = w;
        bmi.bmiHeader.biHeight = -h; // top-down rows
        bmi.bmiHeader.biPlanes = 1;
        bmi.bmiHeader.biBitCount = 32;
        bmi.bmiHeader.biCompression = BI_RGB;
        bgra = vec![0u8; (w as usize) * (h as usize) * 4];
        ok = GetDIBits(
            mem_dc,
            bmp,
            0,
            h as u32,
            bgra.as_mut_ptr().cast(),
            &mut bmi,
            DIB_RGB_COLORS,
        ) != 0;
    }
    SelectObject(mem_dc, old);
    DeleteObject(bmp);
    DeleteDC(mem_dc);
    ReleaseDC(hwnd, screen_dc);

    if !ok {
        return None;
    }
    Some(Frame {
        width: w as u32,
        height: h as u32,
        bgra,
        hwnd: hwnd as usize,
        title,
    })
}

#[cfg(windows)]
unsafe fn click_gdi(hwnd: usize, x: i32, y: i32) -> bool {
    use windows_sys::Win32::Foundation::{HWND, RECT};
    use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
        mouse_event, MOUSEEVENTF_LEFTDOWN, MOUSEEVENTF_LEFTUP,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        GetForegroundWindow, GetWindowRect, SetCursorPos,
    };

    if GetForegroundWindow() as usize != hwnd {
        return false;
    }
    let hwnd = hwnd as HWND;
    let mut rect = RECT {
        left: 0,
        top: 0,
        right: 0,
        bottom: 0,
    };
    if GetWindowRect(hwnd, &mut rect) == 0 {
        return false;
    }
    if SetCursorPos(rect.left + x, rect.top + y) == 0 {
        return false;
    }
    mouse_event(MOUSEEVENTF_LEFTDOWN, 0, 0, 0, 0);
    mouse_event(MOUSEEVENTF_LEFTUP, 0, 0, 0, 0);
    true
}

/// Non-Windows (and any unsupported platform): no frames, no clicks.
#[allow(dead_code)]
pub struct UnavailableBackend;

impl CaptureBackend for UnavailableBackend {
    fn capture(&self) -> Option<Frame> {
        None
    }

    fn click(&self, _hwnd: usize, _x: i32, _y: i32) -> bool {
        false
    }
}

pub fn default_backend() -> Box<dyn CaptureBackend> {
    #[cfg(windows)]
    {
        Box::new(GdiBackend::new())
    }
    #[cfg(not(windows))]
    {
        Box::new(UnavailableBackend)
    }
}