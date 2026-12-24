//! Button detection and the VisualGate state machine.
//!
//! Detection: HSV-style green mask + connected components over the captured BGRA
//! frame (same heuristic band as the Python original), optionally confirmed
//! against a calibrated template. Gate: two stable observations arm an alert,
//! two absences disarm it, exactly one click per event, pre-click recheck and
//! click happen in the server handler.

use crate::backend::{Frame, Rect};
use crate::store::Template;

const GREEN_MIN_R: u8 = 35;
const GREEN_MAX_R: u8 = 80;
const GREEN_MIN_G: u8 = 150;
const GREEN_MAX_G: u8 = 215;
const GREEN_MIN_B: u8 = 50;
const GREEN_MAX_B: u8 = 115;

/// How far the Accept button may move between observations before the alert
/// is considered stale (parity with the Python tool: 20 px).
pub const TARGET_TOL_PX: i32 = 20;

fn is_green(b: u8, g: u8, r: u8) -> bool {
    (GREEN_MIN_R..=GREEN_MAX_R).contains(&r)
        && (GREEN_MIN_G..=GREEN_MAX_G).contains(&g)
        && (GREEN_MIN_B..=GREEN_MAX_B).contains(&b)
}

fn new_event_id() -> String {
    use rand::RngCore;
    let mut b = [0u8; 8];
    rand::thread_rng().fill_bytes(&mut b);
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Find the Accept button: largest plausible green component with a center bias.
pub fn find_button(frame: &Frame, template: Option<&Template>) -> Option<Rect> {
    let w = frame.width as usize;
    let h = frame.height as usize;
    if w == 0 || h == 0 || frame.bgra.len() < w * h * 4 {
        return None;
    }

    // Green mask (BGRA byte order: B, G, R, A).
    let mask: Vec<bool> = (0..w * h)
        .map(|i| {
            let j = i * 4;
            is_green(frame.bgra[j], frame.bgra[j + 1], frame.bgra[j + 2])
        })
        .collect();

    let mut visited = vec![false; mask.len()];
    let mut best: Option<Rect> = None;
    let mut best_area: u32 = 0;

    for start in 0..mask.len() {
        if !mask[start] || visited[start] {
            continue;
        }
        let mut stack = vec![start];
        visited[start] = true;
        let (mut min_x, mut min_y) = (usize::MAX, usize::MAX);
        let (mut max_x, mut max_y) = (0usize, 0usize);
        let mut area: u32 = 0;

        while let Some(p) = stack.pop() {
            let x = p % w;
            let y = p / w;
            area += 1;
            min_x = min_x.min(x);
            max_x = max_x.max(x);
            min_y = min_y.min(y);
            max_y = max_y.max(y);

            if x > 0 {
                let q = p - 1;
                if mask[q] && !visited[q] {
                    visited[q] = true;
                    stack.push(q);
                }
            }
            if x + 1 < w {
                let q = p + 1;
                if mask[q] && !visited[q] {
                    visited[q] = true;
                    stack.push(q);
                }
            }
            if y > 0 {
                let q = p - w;
                if mask[q] && !visited[q] {
                    visited[q] = true;
                    stack.push(q);
                }
            }
            if y + 1 < h {
                let q = p + w;
                if mask[q] && !visited[q] {
                    visited[q] = true;
                    stack.push(q);
                }
            }
        }

        let bw = (max_x - min_x + 1) as i32;
        let bh = (max_y - min_y + 1) as i32;
        if area < 400 || bw < 24 || bh < 12 {
            continue;
        }
        // Button-like shape, on screen, centered (same bounds as the Python tool).
        let fw = frame.width as i32;
        let fh = frame.height as i32;
        if bw < fw / 10 || bw > fw * 3 / 4 {
            continue;
        }
        if bh < fh / 50 || bh > fh * 22 / 100 {
            continue;
        }
        let ratio = bw as f64 / bh as f64;
        if !(2.0..=12.0).contains(&ratio) {
            continue;
        }
        let fill = area as f64 / ((bw * bh) as f64);
        if fill < 0.68 {
            continue;
        }
        let cx = (min_x + max_x) as f64 / 2.0;
        if (cx - w as f64 / 2.0).abs() > w as f64 * 0.16 {
            continue;
        }
        if area > best_area {
            best_area = area;
            best = Some(Rect {
                x: min_x as i32,
                y: min_y as i32,
                w: bw,
                h: bh,
            });
        }
    }

    let rect = best?;

    if let Some(tpl) = template {
        // If the calibrated region still matches, trust its exact position.
        if region_similarity(frame, tpl) >= 0.8 {
            return Some(Rect {
                x: tpl.x,
                y: tpl.y,
                w: tpl.w,
                h: tpl.h,
            });
        }
    }
    Some(rect)
}

/// Mean absolute difference over the template region, as a 0..=1 similarity.
fn region_similarity(frame: &Frame, tpl: &Template) -> f64 {
    if frame.width != tpl.width || frame.height != tpl.height {
        return 0.0;
    }
    let n = (tpl.w as usize) * (tpl.h as usize) * 4;
    if n == 0 || tpl.bgra.len() < n {
        return 0.0;
    }
    let base = ((tpl.y as usize) * frame.width as usize + tpl.x as usize) * 4;
    if base + n > frame.bgra.len() {
        return 0.0;
    }
    let mut diff: u64 = 0;
    for i in 0..n {
        let a = tpl.bgra[i] as u32;
        let b = frame.bgra[base + i] as u32;
        diff += (a as i32 - b as i32).unsigned_abs() as u64;
    }
    let mean = diff as f64 / n as f64;
    (1.0 - mean / 255.0).clamp(0.0, 1.0)
}

// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
pub struct ActiveAlert {
    pub event_id: String,
    pub rect: Rect,
    pub hwnd: usize,
    pub title: String,
    pub created_ms: u64,
    pub consumed: bool,
}

pub struct Gate {
    expected_title: String,
    stable_needed: u32,
    absent_needed: u32,
    window: Option<usize>,
    last_rect: Option<Rect>,
    stable: u32,
    absent: u32,
    active: Option<ActiveAlert>,
}

impl Gate {
    pub fn new(expected_title: String) -> Self {
        Gate {
            expected_title,
            stable_needed: 2,
            absent_needed: 2,
            window: None,
            last_rect: None,
            stable: 0,
            absent: 0,
            active: None,
        }
    }

    pub fn active(&self) -> Option<&ActiveAlert> {
        self.active.as_ref()
    }

    /// Feed one observation. Returns `Some(alert)` the moment it arms.
    pub fn observe(
        &mut self,
        frame: Option<&Frame>,
        rect: Option<&Rect>,
        now: u64,
    ) -> Option<ActiveAlert> {
        let detected = rect.filter(|_| frame.is_some_and(|f| f.title == self.expected_title));
        let hwnd = frame.map(|f| f.hwnd);

        if let Some(a) = self.active.as_mut() {
            if a.consumed {
                if detected.is_none() {
                    self.absent += 1;
                    if self.absent >= self.absent_needed {
                        self.reset();
                    }
                } else {
                    self.absent = 0;
                }
                return None;
            }
            match detected {
                None => {
                    self.absent += 1;
                    if self.absent >= self.absent_needed {
                        self.active = None;
                        self.stable = 0;
                        self.last_rect = None;
                        self.window = None;
                        self.absent = 0;
                    }
                    None
                }
                Some(r) => {
                    self.absent = 0;
                    if self.window == hwnd {
                        // Same window: keep armed, refresh the rect (button may move).
                        a.rect = *r;
                        self.last_rect = Some(*r);
                    } else {
                        // Different window: disarm and re-arm from scratch.
                        self.active = None;
                        self.window = hwnd;
                        self.last_rect = Some(*r);
                        self.stable = 1;
                    }
                    None
                }
            }
        } else {
            match detected {
                None => {
                    self.stable = 0;
                    self.last_rect = None;
                    self.window = None;
                    self.absent = 0;
                    None
                }
                Some(r) => {
                    let same = self.window == hwnd
                        && self
                            .last_rect
                            .as_ref()
                            .is_some_and(|l| l.overlaps_tolerance(r, TARGET_TOL_PX));
                    if same {
                        self.stable += 1;
                    } else {
                        self.window = hwnd;
                        self.last_rect = Some(*r);
                        self.stable = 1;
                    }
                    if self.stable >= self.stable_needed {
                        let alert = ActiveAlert {
                            event_id: new_event_id(),
                            rect: *r,
                            hwnd: hwnd.unwrap_or(0),
                            title: frame.map(|f| f.title.clone()).unwrap_or_default(),
                            created_ms: now,
                            consumed: false,
                        };
                        self.active = Some(alert.clone());
                        Some(alert)
                    } else {
                        None
                    }
                }
            }
        }
    }

    pub fn mark_consumed(&mut self, event_id: &str) {
        if let Some(a) = &mut self.active {
            if a.event_id == event_id {
                a.consumed = true;
            }
        }
    }

    pub fn disarm(&mut self) {
        self.reset();
    }

    fn reset(&mut self) {
        self.active = None;
        self.stable = 0;
        self.absent = 0;
        self.window = None;
        self.last_rect = None;
    }
}

// ---------------------------------------------------------------------------
// Tests (run on any host; synthetic frames).

#[cfg(test)]
mod tests {
    use super::*;

    fn green_frame(w: u32, h: u32, rect: Rect) -> Frame {
        let mut bgra = vec![0u8; (w * h * 4) as usize];
        for y in rect.y..(rect.y + rect.h) {
            for x in rect.x..(rect.x + rect.w) {
                let i = ((y as usize) * w as usize + x as usize) * 4;
                bgra[i] = 80;     // B
                bgra[i + 1] = 200; // G
                bgra[i + 2] = 60;  // R
            }
        }
        Frame {
            width: w,
            height: h,
            bgra,
            hwnd: 1,
            title: "Counter-Strike 2".to_string(),
        }
    }

    #[test]
    fn gate_starts_disarmed() {
        let gate = Gate::new("Counter-Strike 2".to_string());
        assert!(gate.active().is_none());
    }

    #[test]
    fn two_stable_observations_arm() {
        let mut gate = Gate::new("Counter-Strike 2".to_string());
        let frame = green_frame(1920, 1080, Rect { x: 900, y: 500, w: 120, h: 44 });
        let rect = Rect { x: 900, y: 500, w: 120, h: 44 };
        assert!(gate.observe(Some(&frame), Some(&rect), 1000).is_none());
        assert!(gate.observe(Some(&frame), Some(&rect), 2000).is_some());
        let alert = gate.active().unwrap();
        assert_eq!(alert.rect.x, 900);
        assert_eq!(alert.rect.y, 500);
    }

    #[test]
    fn moved_target_rearms_with_new_event() {
        let mut gate = Gate::new("Counter-Strike 2".to_string());
        let frame_a = green_frame(1920, 1080, Rect { x: 900, y: 500, w: 240, h: 60 });
        let mut frame_b = green_frame(1920, 1080, Rect { x: 1100, y: 500, w: 240, h: 60 });
        frame_b.hwnd = 2; // different window: gate must re-arm from scratch
        let rect_a = Rect { x: 900, y: 500, w: 240, h: 60 };
        let rect_b = Rect { x: 1100, y: 500, w: 240, h: 60 };
        gate.observe(Some(&frame_a), Some(&rect_a), 1000);
        let first = gate.observe(Some(&frame_a), Some(&rect_a), 2000).unwrap();
        let id1 = first.event_id.clone();
        // Button appeared on a different window: disarm, then re-arm needs two observations.
        assert!(gate.observe(Some(&frame_b), Some(&rect_b), 3000).is_none());
        let second = gate.observe(Some(&frame_b), Some(&rect_b), 4000).unwrap();
        assert_ne!(id1, second.event_id);
    }

    #[test]
    fn target_moved_within_tolerance_stays_armed() {
        let mut gate = Gate::new("Counter-Strike 2".to_string());
        let frame = green_frame(1920, 1080, Rect { x: 900, y: 500, w: 120, h: 44 });
        let rect_a = Rect { x: 900, y: 500, w: 120, h: 44 };
        let rect_b = Rect { x: 910, y: 505, w: 120, h: 44 }; // within 20 px tolerance
        gate.observe(Some(&frame), Some(&rect_a), 1000);
        let first = gate.observe(Some(&frame), Some(&rect_a), 2000).unwrap();
        let id1 = first.event_id.clone();
        assert!(gate.observe(Some(&frame), Some(&rect_b), 3000).is_none());
        assert_eq!(gate.active().unwrap().event_id, id1);
    }

    #[test]
    fn two_absences_disarm() {
        let mut gate = Gate::new("Counter-Strike 2".to_string());
        let frame = green_frame(1920, 1080, Rect { x: 900, y: 500, w: 120, h: 44 });
        let rect = Rect { x: 900, y: 500, w: 120, h: 44 };
        gate.observe(Some(&frame), Some(&rect), 1000);
        gate.observe(Some(&frame), Some(&rect), 2000); // armed
        assert!(gate.observe(None, None, 3000).is_none());
        assert!(gate.observe(None, None, 4000).is_none());
        assert!(gate.active().is_none());
    }

    #[test]
    fn consumed_then_absent_twice_disarms() {
        let mut gate = Gate::new("Counter-Strike 2".to_string());
        let frame = green_frame(1920, 1080, Rect { x: 900, y: 500, w: 120, h: 44 });
        let rect = Rect { x: 900, y: 500, w: 120, h: 44 };
        gate.observe(Some(&frame), Some(&rect), 1000);
        let alert = gate.observe(Some(&frame), Some(&rect), 2000).unwrap();
        gate.mark_consumed(&alert.event_id);
        // Still detected after consume: does not count as absence.
        assert!(gate.observe(Some(&frame), Some(&rect), 3000).is_none());
        assert!(gate.active().is_some());
        // Gone for two samples: disarmed.
        assert!(gate.observe(None, None, 4000).is_none());
        assert!(gate.observe(None, None, 5000).is_none());
        assert!(gate.active().is_none());
    }

    #[test]
    fn wrong_title_never_detects() {
        let mut gate = Gate::new("Counter-Strike 2".to_string());
        let mut frame = green_frame(1920, 1080, Rect { x: 900, y: 500, w: 120, h: 44 });
        frame.title = "Some other window".to_string();
        let rect = Rect { x: 900, y: 500, w: 120, h: 44 };
        assert!(gate.observe(Some(&frame), Some(&rect), 1000).is_none());
        assert!(gate.observe(Some(&frame), Some(&rect), 2000).is_none());
        assert!(gate.active().is_none());
    }

    #[test]
    fn find_button_accepts_centered_button() {
        let frame = green_frame(1920, 1080, Rect { x: 840, y: 510, w: 240, h: 60 });
        let rect = find_button(&frame, None).unwrap();
        assert_eq!(rect.x, 840);
        assert_eq!(rect.y, 510);
        assert_eq!(rect.w, 240);
        assert_eq!(rect.h, 60);
    }

    #[test]
    fn find_button_rejects_off_center_blob() {
        let frame = green_frame(1920, 1080, Rect { x: 100, y: 510, w: 240, h: 60 }); // far left
        assert!(find_button(&frame, None).is_none());
    }

    #[test]
    fn find_button_rejects_tiny_blob() {
        let frame = green_frame(1920, 1080, Rect { x: 900, y: 500, w: 10, h: 10 });
        assert!(find_button(&frame, None).is_none());
    }
}
