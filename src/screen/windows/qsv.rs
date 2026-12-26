//! Optional async Intel hardware MFT. A single stream owns all COM objects.
use super::video::Scaler;
use crate::screen::avc;
use std::sync::Arc;

#[windows_core::implement(IMFAsyncCallback)]
struct Lease {
    _surface: Arc<Scaler>,
}
#[allow(non_snake_case)]
impl IMFAsyncCallback_Impl for Lease_Impl {
    fn GetParameters(&self, _flags: *mut u32, _queue: *mut u32) -> windows_core::Result<()> {
        Err(::windows::Win32::Foundation::E_NOTIMPL.into())
    }
    fn Invoke(&self, _result: windows_core::Ref<'_, IMFAsyncResult>) -> windows_core::Result<()> {
        // The callback's final Release drops the Arc on the MF worker.
        Ok(())
    }
}

use ::windows::{
    core::{s, w, Interface, GUID, HRESULT},
    Win32::{
        Graphics::Direct3D11::ID3D11Texture2D,
        Media::MediaFoundation::*,
        System::{Com::*, LibraryLoader::*, Variant::VARIANT},
    },
};
use std::{
    ffi::c_void,
    mem::ManuallyDrop,
    sync::OnceLock,
    time::{Duration, Instant},
};

type NewObject = unsafe extern "system" fn(*mut *mut c_void) -> HRESULT;
type NewBuffer = unsafe extern "system" fn(u32, *mut *mut c_void) -> HRESULT;
type Enumerate = unsafe extern "system" fn(
    GUID,
    u32,
    *const MFT_REGISTER_TYPE_INFO,
    *const MFT_REGISTER_TYPE_INFO,
    *mut *mut Option<IMFActivate>,
    *mut u32,
) -> HRESULT;
type Manager = unsafe extern "system" fn(*mut u32, *mut *mut c_void) -> HRESULT;
type Surface =
    unsafe extern "system" fn(*const GUID, *mut c_void, u32, i32, *mut *mut c_void) -> HRESULT;
struct Api {
    tracked: Option<NewObject>,
    manager: Option<Manager>,
    surface: Option<Surface>,
    start: unsafe extern "system" fn(u32, u32) -> HRESULT,
    stop: unsafe extern "system" fn() -> HRESULT,
    enumerate: Enumerate,
    media: NewObject,
    sample: NewObject,
    buffer: NewBuffer,
}
// Keep MF optional even at process startup on Windows N / Server Core.
fn api() -> Option<&'static Api> {
    static API: OnceLock<Option<Api>> = OnceLock::new();
    API.get_or_init(|| unsafe {
        let lib = LoadLibraryExW(w!("mfplat.dll"), None, LOAD_LIBRARY_SEARCH_SYSTEM32).ok()?;
        macro_rules! entry {
            ($n:literal,$t:ty) => {
                std::mem::transmute::<unsafe extern "system" fn() -> isize, $t>(GetProcAddress(
                    lib,
                    s!($n),
                )?)
            };
        }
        Some(Api {
            tracked: GetProcAddress(lib, s!("MFCreateTrackedSample"))
                .map(|f| std::mem::transmute::<unsafe extern "system" fn() -> isize, NewObject>(f)),
            manager: GetProcAddress(lib, s!("MFCreateDXGIDeviceManager"))
                .map(|f| std::mem::transmute::<unsafe extern "system" fn() -> isize, Manager>(f)),
            surface: GetProcAddress(lib, s!("MFCreateDXGISurfaceBuffer"))
                .map(|f| std::mem::transmute::<unsafe extern "system" fn() -> isize, Surface>(f)),
            start: entry!("MFStartup", unsafe extern "system" fn(u32, u32) -> HRESULT),
            stop: entry!("MFShutdown", unsafe extern "system" fn() -> HRESULT),
            enumerate: entry!("MFTEnumEx", Enumerate),
            media: entry!("MFCreateMediaType", NewObject),
            sample: entry!("MFCreateSample", NewObject),
            buffer: entry!("MFCreateMemoryBuffer", NewBuffer),
        })
    })
    .as_ref()
}
struct Runtime(&'static Api);
impl Runtime {
    fn start() -> Option<Self> {
        let a = api()?;
        unsafe {
            CoInitializeEx(None, COINIT_MULTITHREADED).ok().ok()?;
            if (a.start)(MF_VERSION, MFSTARTUP_LITE).is_err() {
                CoUninitialize();
                return None;
            }
        }
        Some(Self(a))
    }
    fn find(&self) -> Option<IMFActivate> {
        let kind = |sub| MFT_REGISTER_TYPE_INFO {
            guidMajorType: MFMediaType_Video,
            guidSubtype: sub,
        };
        let mut items = std::ptr::null_mut();
        let mut count = 0;
        unsafe {
            (self.0.enumerate)(
                MFT_CATEGORY_VIDEO_ENCODER,
                MFT_ENUM_FLAG_HARDWARE.0 as u32,
                &kind(MFVideoFormat_NV12),
                &kind(MFVideoFormat_H264),
                &mut items,
                &mut count,
            )
            .ok()
            .ok()?;
            if items.is_null() {
                return None;
            }
            let mut selected = None;
            // MFTEnumEx transfers every activation reference and the array.
            for item in std::slice::from_raw_parts_mut(items, count as usize) {
                if let Some(act) = item.take() {
                    let mut name = [0; 256];
                    if act
                        .GetString(&MFT_FRIENDLY_NAME_Attribute, &mut name, None)
                        .is_ok()
                        && String::from_utf16_lossy(&name)
                            .to_ascii_lowercase()
                            .contains("intel")
                    {
                        selected = Some(act);
                    }
                }
            }
            CoTaskMemFree(Some(items.cast()));
            selected
        }
    }
    fn media(&self, w: u32, h: u32, fps: u32, sub: GUID) -> Option<IMFMediaType> {
        unsafe {
            let mut raw = std::ptr::null_mut();
            (self.0.media)(&mut raw).ok().ok()?;
            let t = IMFMediaType::from_raw(raw);
            t.SetGUID(&MF_MT_MAJOR_TYPE, &MFMediaType_Video).ok()?;
            t.SetGUID(&MF_MT_SUBTYPE, &sub).ok()?;
            t.SetUINT64(&MF_MT_FRAME_SIZE, ((w as u64) << 32) | h as u64)
                .ok()?;
            t.SetUINT64(&MF_MT_FRAME_RATE, ((fps as u64) << 32) | 1)
                .ok()?;
            t.SetUINT64(&MF_MT_PIXEL_ASPECT_RATIO, (1 << 32) | 1).ok()?;
            t.SetUINT32(&MF_MT_INTERLACE_MODE, MFVideoInterlace_Progressive.0 as u32)
                .ok()?;
            Some(t)
        }
    }
    fn sample(&self, n: u32) -> Option<(IMFSample, IMFMediaBuffer)> {
        unsafe {
            let mut raw = std::ptr::null_mut();
            (self.0.sample)(&mut raw).ok().ok()?;
            let sample = IMFSample::from_raw(raw);
            (self.0.buffer)(n, &mut raw).ok().ok()?;
            let buf = IMFMediaBuffer::from_raw(raw);
            sample.AddBuffer(&buf).ok()?;
            Some((sample, buf))
        }
    }
}
impl Drop for Runtime {
    fn drop(&mut self) {
        unsafe {
            let _ = (self.0.stop)();
            CoUninitialize();
        }
    }
}
struct Activation(IMFActivate);
impl Drop for Activation {
    fn drop(&mut self) {
        unsafe {
            let _ = self.0.ShutdownObject();
        }
    }
}
pub(crate) struct Encoder {
    transform: IMFTransform,
    events: IMFMediaEventGenerator,
    _activation: Activation,
    manager: Option<IMFDXGIDeviceManager>,
    rt: Runtime,
    received: i64,
    ready: bool,
    pub size: (u16, u16),
    pub bitrate: u32,
    interval: i64,
    time: i64,
    credits: u8,
}
impl Encoder {
    pub fn new(w: u16, h: u16, fps: u8, texture: Option<&ID3D11Texture2D>) -> Option<Self> {
        if !w.is_multiple_of(2)
            || !h.is_multiple_of(2)
            || !(128..=1920).contains(&w)
            || !(96..=1080).contains(&h)
        {
            return None;
        }
        let rt = Runtime::start()?;
        let act = Activation(rt.find()?);
        let fps = fps.clamp(1, 30) as u32;
        let bitrate = (w as u32 * h as u32 * fps / 9).clamp(800_000, 6_000_000);
        unsafe {
            let transform: IMFTransform = act.0.ActivateObject().ok()?;
            let attrs = transform.GetAttributes().ok()?;
            attrs.SetUINT32(&MF_TRANSFORM_ASYNC_UNLOCK, 1).ok()?;
            let _ = attrs.SetUINT32(&MF_LOW_LATENCY, 1);
            let manager = if let Some(tex) = texture {
                if attrs.GetUINT32(&MF_SA_D3D11_AWARE).ok()? == 0 {
                    return None;
                }
                let mut raw = std::ptr::null_mut();
                let mut token = 0;
                (rt.0.manager?)(&mut token, &mut raw).ok().ok()?;
                let manager = IMFDXGIDeviceManager::from_raw(raw);
                manager.ResetDevice(&tex.GetDevice().ok()?, token).ok()?;
                transform
                    .ProcessMessage(MFT_MESSAGE_SET_D3D_MANAGER, manager.as_raw() as usize)
                    .ok()?;
                Some(manager)
            } else {
                None
            };
            if let Ok(codec) = transform.cast::<ICodecAPI>() {
                let _ = codec.SetValue(&CODECAPI_AVLowLatencyMode, &VARIANT::from(true));
                let _ =
                    codec.SetValue(&CODECAPI_AVEncMPVDefaultBPictureCount, &VARIANT::from(0u32));
                let _ = codec.SetValue(&CODECAPI_AVEncMPVGOPSize, &VARIANT::from(fps * 2));
            }
            let out = rt.media(w.into(), h.into(), fps, MFVideoFormat_H264)?;
            out.SetUINT32(&MF_MT_AVG_BITRATE, bitrate).ok()?;
            out.SetUINT32(&MF_MT_MPEG2_PROFILE, eAVEncH264VProfile_Base.0 as u32)
                .ok()?;
            transform.SetOutputType(0, &out, 0).ok()?;
            let input = rt.media(w.into(), h.into(), fps, MFVideoFormat_NV12)?;
            input.SetUINT32(&MF_MT_DEFAULT_STRIDE, w.into()).ok()?;
            transform.SetInputType(0, &input, 0).ok()?;
            let events = transform.cast().ok()?;
            transform
                .ProcessMessage(MFT_MESSAGE_NOTIFY_BEGIN_STREAMING, 0)
                .ok()?;
            transform
                .ProcessMessage(MFT_MESSAGE_NOTIFY_START_OF_STREAM, 0)
                .ok()?;
            Some(Self {
                transform,
                events,
                _activation: act,
                manager,
                received: 0,
                ready: false,
                rt,
                size: (w, h),
                bitrate,
                interval: 10_000_000 / fps as i64,
                time: 0,
                credits: 0,
            })
        }
    }
    pub fn has_output(&self) -> bool {
        self.received > 0
    }
    pub fn gpu(&self) -> bool {
        self.manager.is_some()
    }
    pub fn credit(&self) -> bool {
        self.credits > 0
    }
    // Keep both kinds of event. An input request can arrive before output.
    fn wait(&mut self, output: bool, block: bool) -> Option<bool> {
        if output && self.ready {
            return Some(true);
        }
        let start = Instant::now();
        while start.elapsed() < Duration::from_millis(350) {
            unsafe {
                match self.events.GetEvent(MF_EVENT_FLAG_NO_WAIT) {
                    Ok(ev) => {
                        ev.GetStatus().ok()?.ok().ok()?;
                        let id = ev.GetType().ok()? as i32;
                        if id == METransformNeedInput.0 {
                            self.credits = self.credits.saturating_add(1);
                            if !output {
                                return Some(true);
                            }
                        } else if id == METransformHaveOutput.0 {
                            self.ready = true;
                            return output.then_some(true);
                        } else if id == MEError.0 {
                            return None;
                        }
                    }
                    Err(e) if e.code() == MF_E_NO_EVENTS_AVAILABLE => {
                        if !block {
                            return Some(false);
                        }
                        std::thread::sleep(Duration::from_micros(500))
                    }
                    Err(_) => return None,
                }
            }
        }
        None
    }
    pub fn submit(&mut self, bgra: &[u8], texture: Option<&Arc<Scaler>>) -> Option<()> {
        let (w, h) = (self.size.0 as usize, self.size.1 as usize);
        if !self.gpu() && bgra.len() != w * h * 4 {
            return None;
        }
        if self.credits == 0 {
            self.wait(false, true)?;
        }
        self.credits -= 1;
        let len = w * h * 3 / 2;
        unsafe {
            let sample = if self.gpu() {
                let slot = texture?;
                let tex = &slot.output;
                let mut raw = std::ptr::null_mut();
                (self.rt.0.surface?)(&ID3D11Texture2D::IID, tex.as_raw(), 0, 0, &mut raw)
                    .ok()
                    .ok()?;
                let buf = IMFMediaBuffer::from_raw(raw);
                buf.SetCurrentLength(buf.cast::<IMF2DBuffer>().ok()?.GetContiguousLength().ok()?)
                    .ok()?;
                (self.rt.0.tracked?)(&mut raw).ok().ok()?;
                let tracked = IMFTrackedSample::from_raw(raw);
                let sample: IMFSample = tracked.cast().ok()?;
                let callback: IMFAsyncCallback = Lease {
                    _surface: slot.clone(),
                }
                .into();
                tracked.SetAllocator(&callback, None).ok()?;
                sample.AddBuffer(&buf).ok()?;
                sample
            } else {
                let (sample, buf) = self.rt.sample(len as u32)?;
                let mut p = std::ptr::null_mut();
                buf.Lock(&mut p, None, None).ok()?;
                // The fresh MF buffer holds exactly the requested NV12 image.
                avc::nv12(bgra, w, h, std::slice::from_raw_parts_mut(p, len));
                buf.Unlock().ok()?;
                buf.SetCurrentLength(len as u32).ok()?;
                sample
            };
            sample.SetSampleTime(self.time).ok()?;
            sample.SetSampleDuration(self.interval).ok()?;
            self.transform.ProcessInput(0, &sample, 0).ok()?;
            self.time += self.interval;
            Some(())
        }
    }
    pub fn receive(&mut self, block: bool) -> Option<Option<Vec<u8>>> {
        if !self.wait(true, block)? {
            return Some(None);
        }
        let (w, h) = (self.size.0 as usize, self.size.1 as usize);
        unsafe {
            let mut p = std::ptr::null_mut();
            let mut changes = 0;
            let sample = loop {
                self.wait(true, true)?;
                self.ready = false;
                let info = self.transform.GetOutputStreamInfo(0).ok()?;
                let mut output = MFT_OUTPUT_DATA_BUFFER::default();
                if info.dwFlags & MFT_OUTPUT_STREAM_PROVIDES_SAMPLES.0 as u32 == 0 {
                    let n = info.cbSize.max((w * h * 2) as u32);
                    if n > 16 * 1024 * 1024 {
                        return None;
                    }
                    output.pSample = ManuallyDrop::new(Some(self.rt.sample(n)?.0));
                }
                let result =
                    self.transform
                        .ProcessOutput(0, std::slice::from_mut(&mut output), &mut 0);
                let sample = ManuallyDrop::take(&mut output.pSample);
                ManuallyDrop::drop(&mut output.pEvents);
                if result
                    .as_ref()
                    .is_err_and(|e| e.code() == MF_E_TRANSFORM_STREAM_CHANGE)
                    && changes < 2
                {
                    let ty = self.transform.GetOutputAvailableType(0, 0).ok()?;
                    if ty.GetGUID(&MF_MT_SUBTYPE).ok()? != MFVideoFormat_H264 {
                        return None;
                    }
                    self.transform.SetOutputType(0, &ty, 0).ok()?;
                    changes += 1;
                    continue;
                }
                result.ok()?;
                break sample?;
            };
            let bytes = sample.ConvertToContiguousBuffer().ok()?;
            let mut n = 0;
            bytes.Lock(&mut p, None, Some(&mut n)).ok()?;
            let mut data = if n > 0 && n < 8 * 1024 * 1024 {
                std::slice::from_raw_parts(p, n as usize).to_vec()
            } else {
                Vec::new()
            };
            bytes.Unlock().ok()?;
            if self.received == 0 && !avc::key(&data) {
                let mt = self.transform.GetOutputCurrentType(0).ok()?;
                let n = mt.GetBlobSize(&MF_MT_MPEG_SEQUENCE_HEADER).ok()?;
                if n > 65536 {
                    return None;
                }
                let mut prefix = vec![0; n as usize];
                mt.GetBlob(&MF_MT_MPEG_SEQUENCE_HEADER, &mut prefix, None)
                    .ok()?;
                prefix.extend(data);
                data = prefix;
                if !avc::key(&data) {
                    return None;
                }
            }
            if !avc::units(&data).any(|n| n == 1 || n == 5) {
                return None;
            }
            self.received += self.interval;
            Some(Some(data))
        }
    }
}
impl Drop for Encoder {
    fn drop(&mut self) {
        unsafe {
            let _ = self.transform.ProcessMessage(MFT_MESSAGE_COMMAND_FLUSH, 0);
            let _ = self
                .transform
                .ProcessMessage(MFT_MESSAGE_NOTIFY_END_STREAMING, 0);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn invalid_dimensions_skip_media_foundation() {
        for (w, h) in [(0, 0), (127, 96), (1442, 811), (1922, 1080), (1920, 1082)] {
            assert!(Encoder::new(w, h, 20, None).is_none());
        }
    }

    #[test]
    #[ignore = "Requires an Intel hardware transform and Media Foundation"]
    fn cpu_nv12_restarts_with_keyframe() {
        for (w, h) in [(1920, 1080), (1440, 810)] {
            let mut encoder = Encoder::new(w, h, 20, None).unwrap();
            assert!(!encoder.gpu());
            for i in 0..4 {
                let pixels = vec![i * 60; w as usize * h as usize * 4];
                encoder.submit(&pixels, None).unwrap();
                let bytes = encoder.receive(true).unwrap().unwrap();
                if i == 0 {
                    assert!(avc::key(&bytes));
                }
            }
        }
    }
}
