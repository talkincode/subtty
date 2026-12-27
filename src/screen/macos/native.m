// ARC owns the callback state. Rust owns one retained reference per opaque handle.
#import <ScreenCaptureKit/ScreenCaptureKit.h>
#import <VideoToolbox/VideoToolbox.h>

API_AVAILABLE(macos(12.3))
@interface STDesktop : NSObject <SCStreamOutput, SCStreamDelegate> {
@public
    SCStream *stream;
    CVPixelBufferRef latest;
    CGRect damage;
    uint64_t serial, dirty;
    BOOL failed, full;
    dispatch_semaphore_t first;
}
@end

@implementation STDesktop
- (void)dealloc {
    CVPixelBufferRelease(latest);
}
- (void)stream:(SCStream *)source didStopWithError:(NSError *)error {
    @synchronized(self) { failed = YES; }
    dispatch_semaphore_signal(first);
}
- (void)stream:(SCStream *)source didOutputSampleBuffer:(CMSampleBufferRef)sample
        ofType:(SCStreamOutputType)type {
    @autoreleasepool {
        if (!CMSampleBufferIsValid(sample)) return;
        NSArray *items = (__bridge NSArray *)CMSampleBufferGetSampleAttachmentsArray(sample, false);
        NSDictionary *info = items.firstObject;
        NSNumber *status = info[SCStreamFrameInfoStatus];
        if (!status || status.integerValue == SCFrameStatusIdle) return;
        CVPixelBufferRef buffer = CMSampleBufferGetImageBuffer(sample);
        @synchronized(self) {
            if (!buffer || (status.integerValue != SCFrameStatusComplete &&
                            status.integerValue != SCFrameStatusStarted)) {
                failed = YES;
            } else {
                // Union all changes since the consumer last acquired a surface.
                NSArray *rects = info[SCStreamFrameInfoDirtyRects];
                if (![rects isKindOfClass:NSArray.class]) rects = nil;
                if (!latest || !rects.count) full = YES;
                dirty += rects.count;
                for (id value in rects) {
                    // Some OS builds deliver serialized CGRect dictionaries.
                    CGRect r = CGRectZero;
                    if ([value isKindOfClass:NSDictionary.class]) {
                        if (!CGRectMakeWithDictionaryRepresentation((__bridge CFDictionaryRef)value, &r))
                            full = YES;
                    } else if ([value isKindOfClass:NSValue.class] &&
                               !strcmp([value objCType], @encode(CGRect))) {
                        [value getValue:&r size:sizeof(r)];
                    }
                    if (CGRectIsEmpty(r) || CGRectIsInfinite(r)) full = YES;
                    else damage = CGRectUnion(damage, r);
                }
                CVPixelBufferRelease(latest);
                latest = CVPixelBufferRetain(buffer);
                serial++;
            }
            if (failed || serial == 1) dispatch_semaphore_signal(first);
        }
    }
}
@end

static bool waitFor(dispatch_semaphore_t sem, int ms) {
    return dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, ms * (int64_t)NSEC_PER_MSEC)) == 0;
}

void *st_open(uint32_t display, int w, int h) {
    @autoreleasepool {
        if (@available(macOS 12.3, *)) {
            dispatch_semaphore_t ready = dispatch_semaphore_create(0);
            __block SCDisplay *screen;
            [SCShareableContent getShareableContentExcludingDesktopWindows:NO onScreenWindowsOnly:YES
                completionHandler:^(SCShareableContent *content, NSError *error) {
                    for (SCDisplay *d in content.displays)
                        if (d.displayID == display) screen = d;
                    dispatch_semaphore_signal(ready);
                }];
            if (!waitFor(ready, 2000) || !screen) return NULL;
            STDesktop *state = [STDesktop new];
            state->first = dispatch_semaphore_create(0);
            state->damage = CGRectNull;
            SCContentFilter *filter = [[SCContentFilter alloc] initWithDisplay:screen excludingWindows:@[]];
            SCStreamConfiguration *config = [SCStreamConfiguration new];
            config.width = w;
            config.height = h;
            config.pixelFormat = kCVPixelFormatType_32BGRA;
            config.colorSpaceName = kCGColorSpaceSRGB;
            config.showsCursor = NO;
            config.queueDepth = 5;
            config.minimumFrameInterval = CMTimeMake(1, 60);
            state->stream = [[SCStream alloc] initWithFilter:filter configuration:config delegate:state];
            dispatch_queue_t queue = dispatch_queue_create("subtty.capture", DISPATCH_QUEUE_SERIAL);
            if (![state->stream addStreamOutput:state type:SCStreamOutputTypeScreen
                    sampleHandlerQueue:queue error:NULL]) {
                state->stream = nil;
                return NULL;
            }
            dispatch_semaphore_t first = state->first;
            [state->stream startCaptureWithCompletionHandler:^(NSError *error) {
                if (error) dispatch_semaphore_signal(first);
            }];
            bool readyFrame = waitFor(first, 2000);
            @synchronized(state) { readyFrame = readyFrame && state->serial && !state->failed; }
            if (!readyFrame) {
                [state->stream stopCaptureWithCompletionHandler:nil];
                state->stream = nil;
                return NULL;
            }
            return (__bridge_retained void *)state;
        }
        return NULL;
    }
}

void st_stop(void *handle) {
    @autoreleasepool {
        if (@available(macOS 12.3, *)) {
            STDesktop *state = (__bridge_transfer STDesktop *)handle;
            [state->stream stopCaptureWithCompletionHandler:nil];
            state->stream = nil;
        }
    }
}

CVPixelBufferRef st_take(void *handle, uint64_t *serial, uint64_t *count, CGRect *rect) {
    if (@available(macOS 12.3, *)) {
        STDesktop *state = (__bridge STDesktop *)handle;
        @synchronized(state) {
            if (state->failed) return NULL;
            *serial = state->serial;
            *count = state->dirty;
            *rect = state->full ? CGRectZero : CGRectIntegral(state->damage);
            state->damage = CGRectNull;
            state->dirty = 0;
            state->full = NO;
            return CVPixelBufferRetain(state->latest);
        }
    }
    return NULL;
}

// Copy only the damaged rows into the JPEG / tile / motion detection mirror.
bool st_copy(CVPixelBufferRef b, uint8_t *dst, size_t w, size_t h, CGRect rect) {
    if (CVPixelBufferGetPixelFormatType(b) != kCVPixelFormatType_32BGRA ||
        CVPixelBufferGetWidth(b) != w || CVPixelBufferGetHeight(b) != h ||
        CVPixelBufferLockBaseAddress(b, kCVPixelBufferLock_ReadOnly)) return false;
    const uint8_t *src = CVPixelBufferGetBaseAddress(b);
    size_t stride = CVPixelBufferGetBytesPerRow(b);
    bool ok = src && stride >= w*4;
    if (ok) {
        size_t x = rect.origin.x, y = rect.origin.y;
        size_t end = y + rect.size.height;
        for (; y < end; y++)
            memcpy(dst + (y*w+x)*4, src + y*stride + x*4, rect.size.width*4);
    }
    CVPixelBufferUnlockBaseAddress(b, kCVPixelBufferLock_ReadOnly);
    return ok;
}

void st_encoder_close(VTCompressionSessionRef session) {
    VTCompressionSessionInvalidate(session);
    CFRelease(session);
}

VTCompressionSessionRef st_encoder(int w, int h, int fps, int bitrate) {
    @autoreleasepool {
        VTCompressionSessionRef session = NULL;
        NSDictionary *spec = @{
            (__bridge NSString *)kVTVideoEncoderSpecification_RequireHardwareAcceleratedVideoEncoder: @YES
        };
        if (VTCompressionSessionCreate(NULL, w, h, kCMVideoCodecType_H264,
                (__bridge CFDictionaryRef)spec, NULL, NULL, NULL, NULL, &session)) return NULL;
        NSDictionary *settings = @{
            (__bridge NSString *)kVTCompressionPropertyKey_RealTime: @YES,
            (__bridge NSString *)kVTCompressionPropertyKey_AllowFrameReordering: @NO,
            (__bridge NSString *)kVTCompressionPropertyKey_ProfileLevel:
                (__bridge NSString *)kVTProfileLevel_H264_Baseline_AutoLevel,
            (__bridge NSString *)kVTCompressionPropertyKey_AverageBitRate: @(bitrate),
            (__bridge NSString *)kVTCompressionPropertyKey_ExpectedFrameRate: @(fps),
            (__bridge NSString *)kVTCompressionPropertyKey_MaxKeyFrameInterval: @(fps * 2)
        };
        if (VTSessionSetProperties(session, (__bridge CFDictionaryRef)settings) ||
            VTCompressionSessionPrepareToEncodeFrames(session)) {
            st_encoder_close(session);
            return NULL;
        }
        return session;
    }
}

// VideoToolbox returns length-prefixed NAL units. The browser expects Annex B.
static NSData *annexB(CMSampleBufferRef sample) {
    CMFormatDescriptionRef desc = CMSampleBufferGetFormatDescription(sample);
    CMBlockBufferRef block = CMSampleBufferGetDataBuffer(sample);
    if (!desc || !block) return nil;
    size_t length = CMBlockBufferGetDataLength(block);
    if (!length || length > 8*1024*1024) return nil;
    NSMutableData *out = [NSMutableData dataWithCapacity:length + 128];
    const uint8_t start[] = {0, 0, 0, 1};
    NSArray *attachments = (__bridge NSArray *)CMSampleBufferGetSampleAttachmentsArray(sample, false);
    BOOL sync = ![attachments.firstObject[(__bridge NSString *)kCMSampleAttachmentKey_NotSync] boolValue];
    int prefix = 0;
    size_t sets = 0;
    if (CMVideoFormatDescriptionGetH264ParameterSetAtIndex(desc, 0, NULL, NULL, &sets, &prefix)
        || prefix != 4) return nil;
    if (sync) {
        for (size_t i = 0; i < sets; i++) {
            const uint8_t *ptr;
            size_t size;
            if (CMVideoFormatDescriptionGetH264ParameterSetAtIndex(desc, i, &ptr, &size, NULL, NULL))
                return nil;
            [out appendBytes:start length:4];
            [out appendBytes:ptr length:size];
        }
    }
    size_t base = out.length;
    out.length = base + length;
    uint8_t *bytes = (uint8_t *)out.mutableBytes + base;
    if (CMBlockBufferCopyDataBytes(block, 0, length, bytes)) return nil;
    for (size_t i = 0; i < length;) {
        if (length - i < 4) return nil;
        uint32_t n;
        memcpy(&n, bytes + i, 4);
        n = CFSwapInt32BigToHost(n);
        if (!n || n > length - i - 4) return nil;
        memcpy(bytes + i, start, 4);
        i += 4 + n;
    }
    return out;
}

CFDataRef st_encode(VTCompressionSessionRef session, CVPixelBufferRef buffer, int64_t pts, int fps) {
    @autoreleasepool {
        dispatch_semaphore_t done = dispatch_semaphore_create(0);
        __block NSData *result = nil;
        OSStatus status = VTCompressionSessionEncodeFrameWithOutputHandler(session, buffer,
            CMTimeMake(pts, fps), CMTimeMake(1, fps), NULL, NULL,
            ^(OSStatus error, VTEncodeInfoFlags flags, CMSampleBufferRef sample) {
                @autoreleasepool {
                    if (!error && sample && !(flags & kVTEncodeInfo_FrameDropped))
                        result = annexB(sample);
                    dispatch_semaphore_signal(done);
                }
            });
        if (status || !waitFor(done, 350) || !result.length) return NULL;
        return (__bridge_retained CFDataRef)result;
    }
}
