//! Optional D3D11 video processor. Only immutable NV12 outputs leave the capture thread.
use crate::screen::regions::Layout;
use ::windows::{
    core::Interface,
    Win32::{
        Foundation::RECT,
        Graphics::{Direct3D11::*, Dxgi::Common::*},
    },
};
use std::{mem::ManuallyDrop, sync::Arc};

pub(crate) struct Scaler {
    video: ID3D11VideoContext,
    processor: ID3D11VideoProcessor,
    input: ID3D11Texture2D,
    pub output: ID3D11Texture2D,
    src: ID3D11VideoProcessorInputView,
    dst: ID3D11VideoProcessorOutputView,
    pub staging: Option<ID3D11Texture2D>,

    pub layout: Layout,
}

impl Scaler {
    pub fn new(
        dev: &ID3D11Device,
        ctx: &ID3D11DeviceContext,
        layout: &Layout,
        nv12: bool,
    ) -> Option<Self> {
        let [w, h] = layout.src;
        let [dw, dh] = layout.dst;
        if (!nv12 && layout.src == layout.dst) || dw % 2 != 0 || dh % 2 != 0 {
            return None;
        }
        unsafe {
            let api: ID3D11VideoDevice = dev.cast().ok()?;
            let video: ID3D11VideoContext = ctx.cast().ok()?;
            let rate = DXGI_RATIONAL {
                Numerator: 30,
                Denominator: 1,
            };
            let caps = api
                .CreateVideoProcessorEnumerator(&D3D11_VIDEO_PROCESSOR_CONTENT_DESC {
                    InputFrameFormat: D3D11_VIDEO_FRAME_FORMAT_PROGRESSIVE,
                    InputFrameRate: rate,
                    InputWidth: w as u32,
                    InputHeight: h as u32,
                    OutputFrameRate: rate,
                    OutputWidth: dw as u32,
                    OutputHeight: dh as u32,
                    Usage: D3D11_VIDEO_USAGE_PLAYBACK_NORMAL,
                })
                .ok()?;
            let fmt = DXGI_FORMAT_B8G8R8A8_UNORM;
            let target = if nv12 {
                let lock: ID3D11Multithread = ctx.cast().ok()?;
                let _ = lock.SetMultithreadProtected(true);
                if !lock.GetMultithreadProtected().as_bool() {
                    return None;
                }
                DXGI_FORMAT_NV12
            } else {
                fmt
            };
            if caps.CheckVideoProcessorFormat(fmt).ok()? & 1 == 0
                || caps.CheckVideoProcessorFormat(target).ok()? & 2 == 0
            {
                return None;
            }
            let processor = api.CreateVideoProcessor(&caps, 0).ok()?;
            let texture = |width, height, read, fmt| {
                let mut tex = None;
                dev.CreateTexture2D(
                    &D3D11_TEXTURE2D_DESC {
                        Width: width,
                        Height: height,
                        MipLevels: 1,
                        ArraySize: 1,
                        Format: fmt,
                        SampleDesc: DXGI_SAMPLE_DESC {
                            Count: 1,
                            Quality: 0,
                        },
                        Usage: if read {
                            D3D11_USAGE_STAGING
                        } else {
                            D3D11_USAGE_DEFAULT
                        },
                        BindFlags: if read {
                            0
                        } else {
                            D3D11_BIND_RENDER_TARGET.0 as u32
                        },
                        CPUAccessFlags: if read {
                            D3D11_CPU_ACCESS_READ.0 as u32
                        } else {
                            0
                        },
                        ..Default::default()
                    },
                    None,
                    Some(&mut tex),
                )
                .ok()?;
                tex
            };
            let input = texture(w as u32, h as u32, false, fmt)?;
            let output = texture(dw as u32, dh as u32, false, target)?;
            let staging = if nv12 {
                None
            } else {
                Some(texture(dw as u32, dh as u32, true, fmt)?)
            };
            let (mut src, mut dst) = (None, None);
            api.CreateVideoProcessorInputView(
                &input,
                &caps,
                &D3D11_VIDEO_PROCESSOR_INPUT_VIEW_DESC {
                    ViewDimension: D3D11_VPIV_DIMENSION_TEXTURE2D,
                    ..Default::default()
                },
                Some(&mut src),
            )
            .ok()?;
            api.CreateVideoProcessorOutputView(
                &output,
                &caps,
                &D3D11_VIDEO_PROCESSOR_OUTPUT_VIEW_DESC {
                    ViewDimension: D3D11_VPOV_DIMENSION_TEXTURE2D,
                    ..Default::default()
                },
                Some(&mut dst),
            )
            .ok()?;
            let rect = |w: usize, h: usize| RECT {
                left: 0,
                top: 0,
                right: w as i32,
                bottom: h as i32,
            };
            video.VideoProcessorSetStreamFrameFormat(
                &processor,
                0,
                D3D11_VIDEO_FRAME_FORMAT_PROGRESSIVE,
            );
            video.VideoProcessorSetStreamAutoProcessingMode(&processor, 0, false);
            video.VideoProcessorSetStreamSourceRect(&processor, 0, true, Some(&rect(w, h)));
            video.VideoProcessorSetStreamDestRect(&processor, 0, true, Some(&rect(dw, dh)));
            video.VideoProcessorSetOutputTargetRect(&processor, true, Some(&rect(dw, dh)));
            Some(Self {
                video,
                processor,
                input,
                output,
                src: src?,
                dst: dst?,
                staging,

                layout: Layout::new(layout.dst, 1.),
            })
        }
    }

    // The input texture is an immutable copy of the original desktop for
    // the lifetime of this lease. Only map it for recovery or an idle timeout.
    pub fn recover(&self, scale: f32) -> Option<Arc<Vec<u8>>> {
        unsafe {
            let dev = self.input.GetDevice().ok()?;
            let ctx = dev.GetImmediateContext().ok()?;
            let mut desc = D3D11_TEXTURE2D_DESC::default();
            self.input.GetDesc(&mut desc);
            desc.Usage = D3D11_USAGE_STAGING;
            desc.BindFlags = 0;
            desc.CPUAccessFlags = D3D11_CPU_ACCESS_READ.0 as u32;
            let mut staging = None;
            dev.CreateTexture2D(&desc, None, Some(&mut staging)).ok()?;
            let staging = staging?;
            ctx.CopyResource(&staging, &self.input);
            let layout = Layout::new([desc.Width as usize, desc.Height as usize], scale);
            let [w, h] = layout.src;
            let mut pixels = vec![0; layout.dst[0] * layout.dst[1] * 4];
            read(&ctx, &staging, w, h, |bytes, pitch| {
                layout.copy(bytes, pitch, &mut pixels, &[[0, 0, w, h]])
            })?;
            Some(Arc::new(pixels))
        }
    }

    pub fn sample(
        &self,
        ctx: &ID3D11DeviceContext,
        source: &ID3D11Texture2D,
        previous: &mut Vec<u8>,
    ) -> Option<bool> {
        let [w, h] = self.layout.dst;
        if !self.blit(ctx, source) {
            return None;
        }
        read(ctx, self.staging.as_ref()?, w, h, |bytes, pitch| {
            let first = previous.is_empty();
            previous.resize(w * h * 4, 0);
            let mut changed = 0;
            for (row, old) in bytes.chunks(pitch).zip(previous.chunks_exact_mut(w * 4)) {
                let current = &row[..w * 4];
                changed += current
                    .as_chunks::<4>()
                    .0
                    .iter()
                    .zip(old.as_chunks::<4>().0.iter())
                    .filter(|(a, b)| a[..3].iter().zip(b.iter()).any(|(x, y)| x.abs_diff(*y) > 5))
                    .count();
                old.copy_from_slice(current);
            }
            !first && changed >= w * h / 100
        })
    }

    pub fn blit(&self, ctx: &ID3D11DeviceContext, source: &ID3D11Texture2D) -> bool {
        unsafe {
            ctx.CopyResource(&self.input, source);
            let mut stream = D3D11_VIDEO_PROCESSOR_STREAM {
                Enable: true.into(),
                pInputSurface: ManuallyDrop::new(Some(self.src.clone())),
                ..Default::default()
            };
            let result = self.video.VideoProcessorBlt(
                &self.processor,
                &self.dst,
                0,
                std::slice::from_ref(&stream),
            );
            // The generated COM structure does not release its embedded input view.
            ManuallyDrop::drop(&mut stream.pInputSurface);
            if result.is_err() {
                return false;
            }
            if let Some(staging) = &self.staging {
                ctx.CopyResource(staging, &self.output);
            }
            true
        }
    }
}

fn read<T>(
    ctx: &ID3D11DeviceContext,
    tex: &ID3D11Texture2D,
    w: usize,
    h: usize,
    copy: impl FnOnce(&[u8], usize) -> T,
) -> Option<T> {
    unsafe {
        let mut map = D3D11_MAPPED_SUBRESOURCE::default();
        ctx.Map(tex, 0, D3D11_MAP_READ, 0, Some(&mut map)).ok()?;
        let pitch = map.RowPitch as usize;
        let result = (!map.pData.is_null() && (w * 4..=1 << 20).contains(&pitch)).then(|| {
            copy(
                std::slice::from_raw_parts(map.pData.cast(), pitch * (h - 1) + w * 4),
                pitch,
            )
        });
        ctx.Unmap(tex, 0);
        result
    }
}

// The pool owns one reference. Capture, pending output and the MF release
// callback each hold independent leases. Never recycle a driver-owned slot.
#[derive(Default)]
pub(super) struct Pool(Vec<Arc<Scaler>>);
impl Pool {
    pub fn render(
        &mut self,
        ctx: &ID3D11DeviceContext,
        tex: &ID3D11Texture2D,
        layout: &Layout,
    ) -> Option<(Arc<Scaler>, bool)> {
        let free = self.0.iter().position(|slot| Arc::strong_count(slot) == 1);
        let surface = if let Some(i) = free {
            self.0[i].clone()
        } else {
            let dev = unsafe { ctx.GetDevice().ok()? };
            let fresh = Arc::new(Scaler::new(&dev, ctx, layout, true)?);
            // Overflow surfaces are one-shot, never block on a busy slot.
            if self.0.len() < 4 {
                self.0.push(fresh.clone());
            }
            fresh
        };
        surface.blit(ctx, tex).then_some((surface, free.is_some()))
    }
}
