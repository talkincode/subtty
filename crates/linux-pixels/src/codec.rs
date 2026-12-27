use std::{ffi::c_void, ptr::NonNull};
extern "C" {
    fn stream_open(w: i32, h: i32, fps: i32, kbps: i32, threads: i32) -> *mut c_void;
    fn stream_frame(s: *mut c_void, src: *mut u8, dst: *mut *const u8) -> i32;
    fn stream_free(s: *mut c_void);
}

pub struct Native {
    handle: NonNull<c_void>,
    size: usize,
}
impl Native {
    pub fn open(w: u16, h: u16, fps: u8, bps: u32, threads: u8) -> Option<Self> {
        if !(1..=3).contains(&threads)
            || w < 16
            || h < 16
            || w % 2 != 0
            || h % 2 != 0
            || !(1..=30).contains(&fps)
            || !(450_000..=12_000_000).contains(&bps)
        {
            return None;
        }
        let size = usize::from(w).checked_mul(h.into())?.checked_mul(3)? / 2;
        // SAFETY: the checked scalar arguments produce a uniquely owned context.
        let handle = NonNull::new(unsafe {
            stream_open(
                w.into(),
                h.into(),
                fps.into(),
                (bps / 1000) as i32,
                threads.into(),
            )
        })?;
        Some(Self { handle, size })
    }
    pub fn frame(&mut self, src: &mut [u8]) -> Option<Vec<u8>> {
        if src.len() != self.size {
            return None;
        }
        let mut dst = std::ptr::null();
        // SAFETY: the exclusive I420 slice contains all three planes for this
        // context and remains live throughout the synchronous call.
        let n = unsafe { stream_frame(self.handle.as_ptr(), src.as_mut_ptr(), &mut dst) };
        if dst.is_null() || !(1..=7 * 1024 * 1024).contains(&n) {
            return None;
        }
        // SAFETY: the contiguous output is copied before any subsequent call.
        Some(unsafe { std::slice::from_raw_parts(dst, n as usize) }.to_vec())
    }
}
impl Drop for Native {
    fn drop(&mut self) {
        // SAFETY: this context has a single owner and no borrowed output.
        unsafe { stream_free(self.handle.as_ptr()) }
    }
}
