//! Optional local X11 extensions. All server resources belong to the capture connection.
use super::{RawCapture, RustConnection, Window};
use std::{
    fs::File,
    os::unix::fs::FileExt,
    sync::Arc,
    time::{Duration, Instant},
};
use x11rb::{
    connection::Connection,
    protocol::{
        damage::{ConnectionExt as _, ReportLevel},
        shm::ConnectionExt as _,
        xfixes::{ConnectionExt as _, GetCursorImageReply},
        xproto::{ImageFormat, Rectangle},
    },
};

struct Segment {
    id: u32,
    file: File,
    buffer: Vec<u8>,
}
impl Segment {
    fn new(c: &RustConnection, size: usize) -> Option<Self> {
        let v = c.shm_query_version().ok()?.reply().ok()?;
        if (v.major_version, v.minor_version) < (1, 2) {
            return None;
        }
        let id = c.generate_id().ok()?;
        let reply = c
            .shm_create_segment(id, size.try_into().ok()?, false)
            .ok()?
            .reply()
            .ok()?;
        Some(Self {
            id,
            file: reply.shm_fd.into(),
            buffer: Vec::new(),
        })
    }
    fn read(
        &mut self,
        c: &RustConnection,
        root: Window,
        r: Rectangle,
        limit: usize,
    ) -> Option<&[u8]> {
        let reply = c
            .shm_get_image(
                root,
                r.x,
                r.y,
                r.width,
                r.height,
                u32::MAX,
                ImageFormat::Z_PIXMAP.into(),
                self.id,
                0,
            )
            .ok()?
            .reply()
            .ok()?;
        let len = reply.size as usize;
        if len == 0 || len > limit {
            return None;
        }
        // A completed reply fences the X server write. Read the anonymous shared
        // file directly, without exposing a mutable server mapping to Rust.
        self.buffer.resize(len, 0);
        self.file.read_exact_at(&mut self.buffer, 0).ok()?;
        Some(&self.buffer)
    }
}

struct Damage {
    id: u32,
    region: u32,
}
impl Damage {
    fn new(c: &RustConnection, root: Window) -> Option<Self> {
        c.damage_query_version(1, 1).ok()?.reply().ok()?;
        let id = c.generate_id().ok()?;
        let region = c.generate_id().ok()?;
        c.xfixes_create_region(region, &[]).ok()?.check().ok()?;
        c.damage_create(id, root, ReportLevel::NON_EMPTY)
            .ok()?
            .check()
            .ok()?;
        Some(Self { id, region })
    }
    fn take(
        &self,
        c: &RustConnection,
        target: Option<(i16, i16)>,
    ) -> Option<(Option<Rectangle>, bool)> {
        // Drain old notifications before subtract. New damage arriving after
        // the subtraction must remain queued for the next event-driven wait.
        while c.poll_for_event().ok()?.is_some() {}
        // Subtract before capture so later writes remain pending for the next frame.
        let ack = c.damage_subtract(self.id, 0u32, self.region).ok()?;
        let parts = c.xfixes_fetch_region(self.region).ok()?.reply().ok()?;
        ack.check().ok()?;
        let hit = target.is_some_and(|p| parts.rectangles.iter().any(|r| near(p, *r)));
        Some(((!parts.rectangles.is_empty()).then_some(parts.extents), hit))
    }
}

// Check the actual region before cursor compositing and bounding-box union.
fn near((x, y): (i16, i16), r: Rectangle) -> bool {
    let dx = i32::from(x) - i32::from(r.x);
    let dy = i32::from(y) - i32::from(r.y);
    (-24..i32::from(r.width) + 24).contains(&dx) && (-24..i32::from(r.height) + 24).contains(&dy)
}

// A compositor may damage the whole screen during scrolling. Distinguish a
// newly repainted stable area from that background without a full image diff.
#[derive(Default)]
struct Grid {
    size: (u16, u16),
    cells: Vec<([u8; 3], u8, Instant)>,
    slow: bool,
}
impl Grid {
    fn update(
        &mut self,
        size: (u16, u16),
        r: Rectangle,
        rgb: &[u8],
        point: Option<(i16, i16)>,
    ) -> (bool, bool) {
        let (w, h) = (usize::from(size.0), usize::from(size.1));
        let (cols, rows) = (w.div_ceil(32).min(128), h.div_ceil(32).min(96));
        let now = Instant::now();
        if self.size != size {
            self.size = size;
            self.cells = vec![([0; 3], 0, now); cols * rows];
        }
        let mut fresh = 0;
        let mut cluster = false;
        let mut above = [None; 128];
        let mut local = false;
        for row in 0..rows {
            let y = (2 * row + 1) * h / (2 * rows);
            let dy = y as i32 - i32::from(r.y);
            if !(0..i32::from(r.height)).contains(&dy) {
                continue;
            }
            let mut previous = None;
            for (col, upper) in above.iter_mut().enumerate().take(cols) {
                let x = (2 * col + 1) * w / (2 * cols);
                let dx = x as i32 - i32::from(r.x);
                if !(0..i32::from(r.width)).contains(&dx) {
                    continue;
                }
                let offset = (dy as usize * usize::from(r.width) + dx as usize) * 3;
                let pixel = [rgb[offset], rgb[offset + 1], rgb[offset + 2]];
                let (old, still, since) = &mut self.cells[row * cols + col];
                if *old == pixel {
                    *still = still.saturating_add(1);
                    continue;
                }
                // Event-driven idle desktops can remain unchanged for seconds
                // without accumulating five samples. Age the pixel, not the frame.
                if (*still >= 5 || now.duration_since(*since) >= Duration::from_millis(300))
                    && pixel.iter().zip(*old).any(|(a, b)| a.abs_diff(b) > 24)
                {
                    // Widely spaced samples can alias a scrolling pattern.
                    // At low rates require a 2x2 block with the same
                    // transition before confirming a broad repaint.
                    if self.slow {
                        if *still >= 5 && previous == Some((col, *old, pixel)) {
                            let square = *upper == Some((row, *old, pixel));
                            *upper = Some((row + 1, *old, pixel));
                            cluster |= square;
                            local |= square
                                && point.is_some_and(|(px, py)| {
                                    x.abs_diff(px as usize) <= 32 && y.abs_diff(py as usize) <= 32
                                });
                        }
                        if *still >= 5 {
                            previous = Some((col + 1, *old, pixel));
                        }
                    } else {
                        fresh += 1;
                        local |= point.is_some_and(|(px, py)| {
                            x.abs_diff(px as usize) <= 32 && y.abs_diff(py as usize) <= 32
                        });
                    }
                }
                *since = now;
                *old = pixel;
                *still = 0;
            }
        }
        (local, cluster || fresh >= 2)
    }
}

type CursorKey = (u32, i16, i16);
fn cursor_rect(c: &GetCursorImageReply, w: u16, h: u16) -> Option<Rectangle> {
    let x = i32::from(c.x) - i32::from(c.xhot);
    let y = i32::from(c.y) - i32::from(c.yhot);
    let right = (x + i32::from(c.width)).min(i32::from(w));
    let bottom = (y + i32::from(c.height)).min(i32::from(h));
    let (x, y) = (x.max(0), y.max(0));
    if right <= x || bottom <= y {
        return None;
    }
    Some(Rectangle {
        x: x.try_into().ok()?,
        y: y.try_into().ok()?,
        width: (right - x) as u16,
        height: (bottom - y) as u16,
    })
}
fn union(a: Option<Rectangle>, b: Option<Rectangle>) -> Option<Rectangle> {
    let (Some(a), Some(b)) = (a, b) else {
        return a.or(b);
    };
    let (x, y) = (a.x.min(b.x), a.y.min(b.y));
    let right = |r: Rectangle| i32::from(r.x) + i32::from(r.width);
    let bottom = |r: Rectangle| i32::from(r.y) + i32::from(r.height);
    Some(Rectangle {
        x,
        y,
        width: (right(a).max(right(b)) - i32::from(x)) as u16,
        height: (bottom(a).max(bottom(b)) - i32::from(y)) as u16,
    })
}

fn overlay(rgb: &mut [u8], r: Rectangle, c: &GetCursorImageReply) {
    let left = i32::from(c.x) - i32::from(c.xhot) - i32::from(r.x);
    let top = i32::from(c.y) - i32::from(c.yhot) - i32::from(r.y);
    if c.width == 0 || c.cursor_image.len() != usize::from(c.width) * usize::from(c.height) {
        return;
    }
    for (i, &argb) in c.cursor_image.iter().enumerate() {
        let (x, y) = (
            left + (i % usize::from(c.width)) as i32,
            top + (i / usize::from(c.width)) as i32,
        );
        if x < 0 || y < 0 || x >= i32::from(r.width) || y >= i32::from(r.height) {
            continue;
        }
        let index = 3 * (y as usize * usize::from(r.width) + x as usize);
        // XFixes supplies premultiplied ARGB, independent of host byte order.
        let [a, red, green, blue] = argb.to_be_bytes();
        for (dst, src) in rgb[index..index + 3].iter_mut().zip([red, green, blue]) {
            *dst = src.saturating_add(((u16::from(*dst) * u16::from(255 - a) + 127) / 255) as u8);
        }
    }
}

#[derive(Clone, Copy, Default, serde::Serialize)]
pub(crate) struct Stats {
    pub association: &'static str,
    pub shm: bool,
    pub damage: bool,
    pub cursor: bool,
    pub partial: bool,
    pub serial: u64,
    pub rect: Option<[u16; 4]>,
    pub session_watch: bool,
    pub event_waits: u64,
    pub local_waits: u64,
    pub pointer_events: bool,
    pub damage_wakes: u64,
    pub idle_timeouts: u64,
    pub input_wakes: u64,
}

pub(super) struct Native {
    allow_shm: bool,
    segment: Option<Segment>,
    damage: Option<Damage>,
    cursor: bool,
    last_cursor: Option<(CursorKey, Option<Rectangle>)>,
    size: (u16, u16),
    full: Instant,
    pub quiet_timeout: bool,
    pub target: Option<(i16, i16)>,
    pub slow: bool,
    grid: Grid,
    pub local_feedback: bool,
    deferred: bool,
    region_check: Instant,
    pub mirror: Option<Arc<RawCapture>>,
    pub stats: Stats,
}
impl Native {
    pub fn new(c: &RustConnection, root: Window) -> Self {
        let enabled = |name| std::env::var_os(name).is_none();
        let fixes = if enabled("SUBTTY_DISABLE_XFIXES") {
            c.xfixes_query_version(5, 0)
                .ok()
                .and_then(|v| v.reply().ok())
                .map_or(0, |v| v.major_version)
        } else {
            0
        };
        let damage = if fixes >= 2 && enabled("SUBTTY_DISABLE_XDAMAGE") {
            Damage::new(c, root)
        } else {
            None
        };
        Self {
            allow_shm: enabled("SUBTTY_DISABLE_XSHM"),
            segment: None,
            damage,
            cursor: fixes >= 1 && enabled("SUBTTY_DISABLE_CURSOR"),
            last_cursor: None,
            size: (0, 0),
            full: Instant::now(),
            quiet_timeout: false,
            target: None,
            slow: false,
            grid: Grid::default(),
            local_feedback: false,
            deferred: false,
            region_check: Instant::now(),
            mirror: None,
            stats: Stats::default(),
        }
    }
    pub fn can_watch_pointer(&self) -> bool {
        self.damage.is_some() && self.cursor && std::env::var_os("SUBTTY_DISABLE_XEVENTS").is_none()
    }
    pub fn update(
        &mut self,
        c: &RustConnection,
        root: Window,
        pixels: &super::Pixels,
        w: u16,
        h: u16,
    ) -> Result<(), String> {
        let full = Rectangle {
            x: 0,
            y: 0,
            width: w,
            height: h,
        };
        let limit = usize::from(w)
            .checked_mul(usize::from(h))
            .and_then(|n| n.checked_mul(4))
            .ok_or("X11 screen too large")?;
        if self.size != (w, h) {
            self.mirror = None;
            self.last_cursor = None;
            self.size = (w, h);
            if let Some(old) = self.segment.take() {
                let _ = c.shm_detach(old.id);
            }
            if self.allow_shm {
                self.segment = Segment::new(c, limit);
            }
        }
        // A poll timeout carries no damage. Avoid two region requests on
        // that path, but continue cursor checks and periodic recovery.
        let idle = std::mem::take(&mut self.quiet_timeout)
            && self.mirror.is_some()
            && self.damage.is_some();
        self.stats.association = "unknown";
        let mut hit = false;
        let mut dirty = if idle && self.region_check.elapsed() < Duration::from_millis(500) {
            None
        } else {
            self.region_check = Instant::now();
            match self.damage.as_ref().and_then(|d| d.take(c, self.target)) {
                Some((r, matched)) => {
                    hit = matched;
                    r
                }
                None => {
                    self.damage = None;
                    Some(full)
                }
            }
        };
        let real = dirty;
        let periodic = verify_due(
            self.full.elapsed(),
            idle,
            self.local_feedback && self.damage.is_some(),
            &mut self.deferred,
        );
        if self.mirror.is_none()
            || periodic
            || dirty.is_some_and(|r| {
                r.x < 0
                    || r.y < 0
                    || r.width == 0
                    || r.height == 0
                    || u32::from(r.width) + r.x as u32 > u32::from(w)
                    || u32::from(r.height) + r.y as u32 > u32::from(h)
            })
        {
            dirty = Some(full)
        }
        let cursor = if self.cursor {
            c.xfixes_get_cursor_image()
                .ok()
                .and_then(|q| q.reply().ok())
        } else {
            None
        };
        self.cursor = cursor.is_some();
        let current = cursor
            .as_ref()
            .map(|p| ((p.cursor_serial, p.x, p.y), cursor_rect(p, w, h)));
        if current.as_ref().map(|v| v.0) != self.last_cursor.as_ref().map(|v| v.0) {
            dirty = union(
                union(dirty, self.last_cursor.and_then(|v| v.1)),
                current.and_then(|v| v.1),
            );
        }
        self.last_cursor = current;
        let Some(r) = dirty else { return Ok(()) };
        let shared = self
            .segment
            .as_mut()
            .and_then(|s| s.read(c, root, r, limit));
        let mut rgb = if let Some(data) = shared {
            pixels.rgb(data, r.width.into(), r.height.into())?
        } else {
            if let Some(old) = self.segment.take() {
                let _ = c.shm_detach(old.id);
            }
            let reply = x11rb::protocol::xproto::ConnectionExt::get_image(
                c,
                ImageFormat::Z_PIXMAP,
                root,
                r.x,
                r.y,
                r.width,
                r.height,
                u32::MAX,
            )
            .map_err(|e| format!("X11 GetImage failed: {e}"))?
            .reply()
            .map_err(|e| format!("X11 GetImage failed: {e}"))?
            .data;
            pixels.rgb(&reply, r.width.into(), r.height.into())?
        };
        if self.damage.is_some() {
            self.grid.slow = self.slow && !self.local_feedback;
            let (local, fresh) = self.grid.update((w, h), r, &rgb, self.target);
            if self.target.is_some() {
                self.stats.association = match real {
                    None => "cursor",
                    Some(rect)
                        if hit
                            && (local
                                || (u64::from(rect.width) * u64::from(rect.height) * 4
                                    < u64::from(w) * u64::from(h))) =>
                    {
                        "near"
                    }
                    Some(_) if fresh => "stable",
                    Some(_) => "ambiguous",
                };
            }
        }
        if let Some(cursor) = cursor.as_ref() {
            overlay(&mut rgb, r, cursor);
        }
        let partial = (r.width, r.height) != (w, h);
        if partial {
            let image = Arc::make_mut(self.mirror.as_mut().ok_or("X11 missing base")?);
            for (row, src) in rgb.chunks_exact(usize::from(r.width) * 3).enumerate() {
                let start = ((r.y as usize + row) * usize::from(w) + r.x as usize) * 3;
                image.rgb[start..start + src.len()].copy_from_slice(src);
            }
        } else {
            self.full = Instant::now();
            self.deferred = false;
            // A periodic XDamage recovery read need not invalidate the scaler.
            if self.damage.is_some() && self.mirror.as_ref().is_some_and(|old| old.rgb == rgb) {
                return Ok(());
            }
            self.mirror = Some(Arc::new(RawCapture {
                rgb,
                width: w,
                height: h,
                origin_x: 0,
                origin_y: 0,
                coord_scale_x: 1.,
                coord_scale_y: 1.,
                active_window: None,
            }));
        }
        Arc::make_mut(self.mirror.as_mut().unwrap()).active_window =
            super::active_window_title(c, root);
        self.stats = Stats {
            shm: self.segment.is_some(),
            damage: self.damage.is_some(),
            cursor: self.cursor,
            partial,
            serial: self.stats.serial.wrapping_add(1),
            rect: partial.then_some([r.x as u16, r.y as u16, r.width, r.height]),
            ..self.stats
        };
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn cursor(x: i16, y: i16) -> GetCursorImageReply {
        GetCursorImageReply {
            sequence: 0,
            length: 0,
            x,
            y,
            xhot: 1,
            yhot: 1,
            width: 2,
            height: 2,
            cursor_serial: 1,
            cursor_image: vec![0xff112233, 0, 0, 0x80800000],
        }
    }
    #[test]
    fn clips_cursor_at_hotspot_and_blends_premultiplied_argb() {
        let pointer = cursor(0, 0);
        let r = cursor_rect(&pointer, 5, 4).unwrap();
        assert_eq!((r.x, r.y, r.width, r.height), (0, 0, 1, 1));
        let mut pixel = [100, 200, 255];
        overlay(&mut pixel, r, &pointer);
        assert_eq!(pixel, [178, 100, 127]);
        assert!(cursor_rect(&cursor(-2, 0), 5, 4).is_none());
    }
    #[test]
    fn moved_pointer_covers_old_and_new_pixels_and_preserves_transparency() {
        let old = cursor_rect(&cursor(1, 1), 12, 8);
        let new = cursor_rect(&cursor(11, 7), 12, 8);
        let r = union(old, new).unwrap();
        assert_eq!((r.x, r.y, r.width, r.height), (0, 0, 12, 8));
        let mut pixels = [7; 12 * 8 * 3];
        overlay(&mut pixels, new.unwrap(), &cursor(11, 7));
        assert_eq!(&pixels[..6], &[17, 34, 51, 7, 7, 7]);
    }
}

// A periodic mirror verification may coincide with a tiny input repaint.
// Do the recovery read at the first non-feedback opportunity. Keep the
// five-second hard cap, and never defer invalid geometry or missing bases.
fn verify_due(age: Duration, idle: bool, feedback: bool, deferred: &mut bool) -> bool {
    if age >= Duration::from_secs(5) {
        return true;
    }
    if *deferred || (!idle && age >= Duration::from_secs(2)) {
        if feedback {
            *deferred = true;
            return false;
        }
        return true;
    }
    false
}

#[test]
fn periodic_read_moves_off_feedback_but_has_deadline() {
    let mut pending = false;
    let ms = Duration::from_millis;
    assert!(!verify_due(ms(2100), false, true, &mut pending));
    assert!(pending);
    assert!(verify_due(ms(2300), true, false, &mut pending));
    assert!(verify_due(ms(5000), false, true, &mut pending));
    pending = false;
    assert!(!verify_due(ms(3000), true, false, &mut pending));
    assert!(verify_due(ms(2100), false, false, &mut pending));
}

#[test]
fn distinguish_new_damage_from_repeated_motion() {
    let rect = Rectangle {
        x: 0,
        y: 0,
        width: 128,
        height: 64,
    };
    assert!(!near((160, 50), rect));
    assert!(near((128, 63), rect));
    let mut g = Grid::default();
    let mut rgb = vec![0; 128 * 64 * 3];
    for n in 0..8 {
        rgb[128 * 32 * 3..].fill(n * 31);
        assert_eq!(
            g.update((128, 64), rect, &rgb, Some((80, 56))),
            (false, false)
        );
    }
    rgb[..128 * 32 * 3].fill(255);
    assert_eq!(
        g.update((128, 64), rect, &rgb, Some((16, 16))),
        (true, true)
    );
    assert_eq!(g.update((128, 64), rect, &rgb, None), (false, false));
}

#[test]
fn sparse_repaint_after_idle_without_intermediate_captures() {
    let rect = Rectangle {
        x: 0,
        y: 0,
        width: 128,
        height: 64,
    };
    let mut g = Grid::default();
    let mut rgb = vec![0; 128 * 64 * 3];
    g.update((128, 64), rect, &rgb, None);
    for cell in &mut g.cells {
        cell.2 -= Duration::from_millis(500);
    }
    rgb[..128 * 32 * 3].fill(255);
    assert_eq!(
        g.update((128, 64), rect, &rgb, Some((120, 60))),
        (false, true)
    );
}

#[test]
fn slow_scroll_isolated_changes_do_not_confirm_a_repaint() {
    let rect = Rectangle {
        x: 0,
        y: 0,
        width: 128,
        height: 64,
    };
    let mut g = Grid {
        slow: true,
        ..Grid::default()
    };
    let mut rgb = vec![0; 128 * 64 * 3];
    for _ in 0..8 {
        g.update((128, 64), rect, &rgb, None);
    }
    for x in [16, 80] {
        rgb[(16 * 128 + x) * 3] = 255;
    }
    assert_eq!(
        g.update((128, 64), rect, &rgb, Some((16, 16))),
        (false, false)
    );
    rgb[128 * 32 * 3..].fill(255);
    assert_eq!(
        g.update((128, 64), rect, &rgb, Some((48, 48))),
        (false, false)
    );
    for _ in 0..8 {
        g.update((128, 64), rect, &rgb, None);
    }
    rgb.fill(0);
    for _ in 0..8 {
        g.update((128, 64), rect, &rgb, None);
    }
    rgb.fill(255);
    assert_eq!(
        g.update((128, 64), rect, &rgb, Some((48, 48))),
        (true, true)
    );
}
