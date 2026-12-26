//! A single duplication and D3D11 immediate context live on the producer thread.
use super::{active_window, virtual_screen_bounds};
use crate::screen::{
    regions::{Layout, Region},
    streaming::{Damage, View},
};
use ::windows::{
    core::{s, w, Interface, GUID, HRESULT},
    Win32::{
        Foundation::RECT,
        Graphics::{
            Direct3D11::*,
            Dxgi::{Common::*, *},
        },
        System::LibraryLoader::{GetProcAddress, LoadLibraryExW, LOAD_LIBRARY_SEARCH_SYSTEM32},
    },
};
use std::{
    ffi::c_void,
    sync::{Arc, OnceLock},
    time::Instant,
};

// Resolve only on demand. Keep module references for the lifetime of this process
// so COM vtables are valid even during cleanup on devices without duplication.
type FactoryFn = unsafe extern "system" fn(*const GUID, *mut *mut c_void) -> HRESULT;
type DeviceFn = unsafe extern "system" fn(
    *mut c_void,
    i32,
    *mut c_void,
    u32,
    *const i32,
    u32,
    u32,
    *mut *mut c_void,
    *mut i32,
    *mut *mut c_void,
) -> HRESULT;
fn api() -> Option<(FactoryFn, DeviceFn)> {
    static API: OnceLock<Option<(FactoryFn, DeviceFn)>> = OnceLock::new();
    *API.get_or_init(|| unsafe {
        let dxgi = LoadLibraryExW(w!("dxgi.dll"), None, LOAD_LIBRARY_SEARCH_SYSTEM32).ok()?;
        let d3d = LoadLibraryExW(w!("d3d11.dll"), None, LOAD_LIBRARY_SEARCH_SYSTEM32).ok()?;
        // ABI signatures match CreateDXGIFactory1 and D3D11CreateDevice.
        Some((
            std::mem::transmute::<unsafe extern "system" fn() -> isize, FactoryFn>(GetProcAddress(
                dxgi,
                s!("CreateDXGIFactory1"),
            )?),
            std::mem::transmute::<unsafe extern "system" fn() -> isize, DeviceFn>(GetProcAddress(
                d3d,
                s!("D3D11CreateDevice"),
            )?),
        ))
    })
}

#[derive(Clone)]
pub(crate) struct Image {
    pub(crate) nv12: Option<Arc<super::video::Scaler>>,
    scale: f32,
    pub(crate) pixels: Arc<Vec<u8>>,
    size: [usize; 2],
    real: [usize; 2],
    title: String,
    damage: Damage,
    scale_us: u64,
}
impl Image {
    pub fn recover(&self) -> Option<Arc<Vec<u8>>> {
        if self.damage.skipped_bgra {
            self.nv12.as_ref()?.recover(self.scale)
        } else {
            Some(self.pixels.clone())
        }
    }

    pub(crate) fn view(&self) -> View<'_> {
        View {
            pixels: &self.pixels,
            width: self.size[0] as u16,
            height: self.size[1] as u16,
            real_width: self.real[0] as u16,
            real_height: self.real[1] as u16,
            origin_x: 0,
            origin_y: 0,
            window: Some(self.title.clone()),
            scale_us: self.scale_us,
            dib_frame: None,
            damage: Some(self.damage),
        }
    }
}

pub(crate) struct Capture {
    dup: IDXGIOutputDuplication,
    ctx: ID3D11DeviceContext,
    staging: ID3D11Texture2D,
    scaler: Option<super::video::Scaler>,
    converter: Option<super::video::Pool>,
    sampler: Option<super::video::Scaler>,
    samples: Vec<u8>,
    pub fast: bool,
    rebuild: bool,
    layout: Layout,
    last: Image,
}
impl Capture {
    pub(crate) fn new(scale: f32, video: bool) -> Option<Self> {
        let (x, y, w, h) = virtual_screen_bounds();
        if x != 0
            || y != 0
            || w <= 0
            || h <= 0
            || w > 16384
            || h > 16384
            || w * h > 16 * 1024 * 1024
        {
            return None;
        }
        let (factory, device) = api()?;
        unsafe {
            let mut f = std::ptr::null_mut();
            factory(&IDXGIFactory1::IID, &mut f).ok().ok()?;
            let f = IDXGIFactory1::from_raw(f);
            for index in 0..32 {
                let Ok(adapter) = f.EnumAdapters1(index) else {
                    break;
                };
                for j in 0..32 {
                    let Ok(output) = adapter.EnumOutputs(j) else {
                        break;
                    };
                    let desc = output.GetDesc().ok()?;
                    let r = desc.DesktopCoordinates;
                    if !desc.AttachedToDesktop.as_bool()
                        || (r.left, r.top, r.right, r.bottom) != (0, 0, w, h)
                        || desc.Rotation != DXGI_MODE_ROTATION_IDENTITY
                    {
                        continue;
                    }
                    let output: IDXGIOutput1 = output.cast().ok()?;
                    let mut dev = std::ptr::null_mut();
                    let mut context = std::ptr::null_mut();
                    // Explicit adapter requires D3D_DRIVER_TYPE_UNKNOWN.
                    device(
                        adapter.as_raw(),
                        0,
                        std::ptr::null_mut(),
                        D3D11_CREATE_DEVICE_BGRA_SUPPORT.0,
                        std::ptr::null(),
                        0,
                        D3D11_SDK_VERSION,
                        &mut dev,
                        std::ptr::null_mut(),
                        &mut context,
                    )
                    .ok()
                    .ok()?;
                    let dev = ID3D11Device::from_raw(dev);
                    let ctx = ID3D11DeviceContext::from_raw(context);
                    let dup = output.DuplicateOutput(&dev).ok()?;
                    let mut texture = None;
                    dev.CreateTexture2D(
                        &D3D11_TEXTURE2D_DESC {
                            Width: w as u32,
                            Height: h as u32,
                            MipLevels: 1,
                            ArraySize: 1,
                            Format: DXGI_FORMAT_B8G8R8A8_UNORM,
                            SampleDesc: DXGI_SAMPLE_DESC {
                                Count: 1,
                                Quality: 0,
                            },
                            Usage: D3D11_USAGE_STAGING,
                            CPUAccessFlags: D3D11_CPU_ACCESS_READ.0 as u32,
                            ..Default::default()
                        },
                        None,
                        Some(&mut texture),
                    )
                    .ok()?;
                    let layout = Layout::new([w as usize, h as usize], scale);
                    let last = Image {
                        scale,
                        nv12: None,
                        pixels: Arc::new(vec![0; layout.dst[0] * layout.dst[1] * 4]),
                        size: layout.dst,
                        real: layout.src,
                        title: String::new(),
                        damage: Damage::default(),
                        scale_us: 0,
                    };
                    return Some(Self {
                        dup,
                        ctx: ctx.clone(),
                        staging: texture?,
                        scaler: super::video::Scaler::new(&dev, &ctx, &layout, false),
                        converter: (video
                            && adapter
                                .GetDesc1()
                                .ok()
                                .is_some_and(|a| a.VendorId == 0x8086)
                            && (128..=1920).contains(&layout.dst[0])
                            && (96..=1080).contains(&layout.dst[1])
                            && layout.dst.iter().all(|n| n.is_multiple_of(2)))
                        .then(super::video::Pool::default),
                        sampler: None,
                        samples: Vec::new(),
                        fast: false,
                        rebuild: false,
                        layout,
                        last,
                    });
                }
            }
        }
        None
    }

    fn regions(&self, bytes: u32) -> Option<(Vec<Region>, usize)> {
        if bytes == 0 || bytes > 65536 {
            return None;
        }
        let mut dirty = vec![RECT::default(); bytes as usize / size_of::<RECT>() + 1];
        let mut moves = vec![
            DXGI_OUTDUPL_MOVE_RECT::default();
            bytes as usize / size_of::<DXGI_OUTDUPL_MOVE_RECT>() + 1
        ];
        let (mut d, mut m) = (0, 0);
        unsafe {
            self.dup
                .GetFrameMoveRects(bytes, moves.as_mut_ptr(), &mut m)
                .ok()?;
            self.dup
                .GetFrameDirtyRects(bytes, dirty.as_mut_ptr(), &mut d)
                .ok()?;
        }
        if d > bytes || m > bytes {
            return None;
        }
        let n = m as usize / size_of::<DXGI_OUTDUPL_MOVE_RECT>();
        dirty.truncate(d as usize / size_of::<RECT>());
        dirty.extend(moves.iter().take(n).map(|r| r.DestinationRect));
        let mut rects = Vec::new();
        for r in dirty {
            if r.left < 0
                || r.top < 0
                || r.right <= r.left
                || r.bottom <= r.top
                || r.right as usize > self.layout.src[0]
                || r.bottom as usize > self.layout.src[1]
            {
                return None;
            }
            rects.push([
                r.left as usize,
                r.top as usize,
                r.right as usize,
                r.bottom as usize,
            ]);
        }
        Some((rects, n))
    }

    pub(crate) fn grab(&mut self) -> Option<Image> {
        let [w, h] = self.layout.src;
        if virtual_screen_bounds() != (0, 0, w as i32, h as i32) {
            return None;
        }
        let mut info = DXGI_OUTDUPL_FRAME_INFO::default();
        let mut resource = None;
        let first = self.last.damage.serial == 0;
        unsafe {
            if let Err(e) =
                self.dup
                    .AcquireNextFrame(if first { 250 } else { 4 }, &mut info, &mut resource)
            {
                if !first && e.code() == DXGI_ERROR_WAIT_TIMEOUT {
                    // No new DXGI surface. Restore the precise source held by the last
                    // lease before idle JPEG or a priority refresh can see it.
                    if self.last.damage.skipped_bgra {
                        self.last.pixels = self.last.recover()?;
                        self.last.damage.skipped_bgra = false;
                        self.last.damage.gpu_scale = false;
                        self.rebuild = true;
                    }
                    self.last.damage.sampled = false;
                    self.last.damage.reused = false;
                    self.last.scale_us = 0;
                    return Some(self.last.clone());
                }
                return None;
            }
            // Every successful acquisition is paired with ReleaseFrame, even on
            // invalid metadata or device loss. Never send mapped memory to another thread.
            let result = (|| {
                let tex: ID3D11Texture2D = resource?.cast().ok()?;
                let mut desc = D3D11_TEXTURE2D_DESC::default();
                tex.GetDesc(&mut desc);
                if desc.Width != w as u32
                    || desc.Height != h as u32
                    || desc.Format != DXGI_FORMAT_B8G8R8A8_UNORM
                    || desc.SampleDesc.Count != 1
                    || desc.ArraySize != 1
                    || desc.MipLevels != 1
                {
                    return None;
                }
                let (regions, moves) = self
                    .regions(info.TotalMetadataBufferSize)
                    .unwrap_or_default();
                let serial = self.last.damage.serial + 1;
                let full = first
                    || regions.is_empty()
                    || serial.is_multiple_of(120)
                    || regions
                        .iter()
                        .map(|[x, y, r, b]| (r - x) * (b - y))
                        .sum::<usize>()
                        >= w * h;
                let start = Instant::now();
                let mut reused = false;
                self.last.nv12 = self
                    .converter
                    .as_mut()
                    .and_then(|c| c.render(&self.ctx, &tex, &self.layout))
                    .map(|(surface, was_reused)| {
                        reused = was_reused;
                        surface
                    });
                if self.last.nv12.is_none() {
                    self.converter = None;
                }
                let mut sampled = false;
                if self.fast && self.last.nv12.is_some() {
                    if self.sampler.is_none() && self.samples.is_empty() {
                        let mut small = Layout::new(self.layout.src, 1.);
                        small.dst = [160, 90];
                        self.sampler = super::video::Scaler::new(
                            &self.ctx.GetDevice().ok()?,
                            &self.ctx,
                            &small,
                            false,
                        );
                    }
                    if let Some(sampler) = &self.sampler {
                        match sampler.sample(&self.ctx, &tex, &mut self.samples) {
                            Some(changed) => {
                                sampled = true;
                                if changed {
                                    self.rebuild = true;
                                    self.last.damage = Damage {
                                        serial,
                                        dirty: regions.len() - moves,
                                        moves,
                                        partial: false,
                                        gpu_scale: self.layout.src != self.layout.dst,
                                        skipped_bgra: true,
                                        sampled,
                                        reused,
                                    };
                                    self.last.scale_us = start.elapsed().as_micros() as u64;
                                    self.last.title = active_window();
                                    // No stale pixels may escape as a JPEG or a tile.
                                    let mut image = self.last.clone();
                                    image.pixels = Arc::default();
                                    return Some(image);
                                }
                            }
                            None => {
                                self.sampler = None;
                                self.samples.clear();
                            }
                        }
                    }
                } else {
                    self.samples.clear();
                }
                let full = full || std::mem::take(&mut self.rebuild);
                let mut map = D3D11_MAPPED_SUBRESOURCE::default();
                let gpu_scale = self.scaler.as_ref().is_some_and(|s| {
                    let Some(staging) = &s.staging else {
                        return false;
                    };
                    s.blit(&self.ctx, &tex)
                        && self
                            .ctx
                            .Map(staging, 0, D3D11_MAP_READ, 0, Some(&mut map))
                            .is_ok()
                });
                let mut full = full;
                let (layout, staging) = if gpu_scale {
                    let s = self.scaler.as_ref()?;
                    (&s.layout, s.staging.as_ref()?)
                } else {
                    // Never mix pixels from two different reconstruction filters.
                    full |= self.scaler.take().is_some();
                    self.ctx.CopyResource(&self.staging, &tex);
                    self.ctx
                        .Map(&self.staging, 0, D3D11_MAP_READ, 0, Some(&mut map))
                        .ok()?;
                    (&self.layout, &self.staging)
                };
                let [rw, rh] = layout.src;
                let entire = [[0, 0, rw, rh]];
                let scaled;
                let copy = if full {
                    &entire[..]
                } else if gpu_scale {
                    scaled = super::super::regions::project(&regions, [w, h], [rw, rh]);
                    &scaled
                } else {
                    &regions
                };
                let pitch = map.RowPitch as usize;
                let valid = !map.pData.is_null() && pitch >= rw * 4 && pitch <= 1 << 20;
                let cpu = Instant::now();
                if valid {
                    let input = std::slice::from_raw_parts(
                        map.pData.cast::<u8>(),
                        pitch * (rh - 1) + rw * 4,
                    );
                    layout.copy(
                        input,
                        pitch,
                        Arc::make_mut(&mut self.last.pixels).as_mut_slice(),
                        copy,
                    );
                }
                self.ctx.Unmap(staging, 0);
                if !valid {
                    return None;
                }
                self.last.scale_us = if self.layout.src == self.layout.dst {
                    0
                } else if gpu_scale {
                    start.elapsed().as_micros() as u64
                } else {
                    cpu.elapsed().as_micros() as u64
                };
                self.last.damage = Damage {
                    serial,
                    dirty: regions.len() - moves,
                    moves,
                    partial: !full,
                    skipped_bgra: false,
                    sampled,
                    reused,
                    gpu_scale,
                };
                self.last.title = active_window();
                Some(self.last.clone())
            })();
            self.dup.ReleaseFrame().ok()?;
            result
        }
    }
}
