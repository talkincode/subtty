// Bind only the system ABI matching the build headers. Each stream owns
// its encoder, reference pictures and loader handle.
#include <stdint.h>
#include <stdlib.h>
#include <dlfcn.h>
#include <x264.h>
#define STR1(x) #x
#define STR(x) STR1(x)
struct stream {
    void *lib;
    x264_t *encoder;
    __typeof__(&x264_encoder_encode) encode;
    __typeof__(&x264_encoder_close) close;
    __typeof__(&x264_picture_init) init;
    int width, height;
    int64_t pts;
};

void stream_free(struct stream *s) {
    if (s->encoder) s->close(s->encoder);
    if (s->lib) dlclose(s->lib);
    free(s);
}

struct stream *stream_open(int w, int h, int fps, int kbps, int threads) {
    struct stream *s = calloc(1, sizeof(*s));
    if (!s) return NULL;
    s->lib = dlopen("libx264.so." STR(X264_BUILD), RTLD_NOW | RTLD_LOCAL);
    if (!s->lib) goto fail;
    __typeof__(&x264_param_default_preset) preset = dlsym(s->lib, "x264_param_default_preset");
    __typeof__(&x264_encoder_open) open_encoder = dlsym(s->lib, STR(x264_encoder_open));
    s->encode = dlsym(s->lib, "x264_encoder_encode");
    s->close = dlsym(s->lib, "x264_encoder_close");
    s->init = dlsym(s->lib, "x264_picture_init");
    if (!preset || !open_encoder || !s->encode || !s->close || !s->init) goto fail;
    x264_param_t p;
    if (preset(&p, "ultrafast", "zerolatency")) goto fail;
    p.i_width = s->width = w;
    p.i_height = s->height = h;
    p.i_csp = X264_CSP_I420;
    p.i_threads = threads;
    p.i_fps_num = p.i_timebase_den = fps;
    p.i_fps_den = p.i_timebase_num = 1;
    p.i_keyint_max = fps * 3;
    p.i_scenecut_threshold = p.i_bframe = 0;
    p.b_repeat_headers = p.b_annexb = 1;
    p.i_log_level = X264_LOG_NONE;
    p.rc.i_rc_method = X264_RC_ABR;
    p.rc.i_bitrate = kbps;
    p.rc.i_vbv_max_bitrate = kbps * 5 / 4;
    p.rc.i_vbv_buffer_size = kbps / 2;
    s->encoder = open_encoder(&p);
    if (s->encoder) return s;
fail:
    stream_free(s);
    return NULL;
}

// x264 consumes I420 synchronously. Its contiguous Annex B output is valid
// until the next encode or close, and is copied immediately by the caller.
int stream_frame(struct stream *s, uint8_t *src, const uint8_t **out) {
    x264_picture_t in, result;
    s->init(&in);
    in.i_pts = s->pts++;
    in.img.i_csp = X264_CSP_I420;
    in.img.i_plane = 3;
    in.img.i_stride[0] = s->width;
    in.img.i_stride[1] = in.img.i_stride[2] = s->width / 2;
    size_t y = (size_t)s->width * s->height;
    in.img.plane[0] = src;
    in.img.plane[1] = src + y;
    in.img.plane[2] = src + y + y/4;
    int count = 0;
    x264_nal_t *nal = NULL;
    int n = s->encode(s->encoder, &nal, &count, &in, &result);
    if (n <= 0 || count <= 0 || !nal || !nal->p_payload) return 0;
    *out = nal->p_payload;
    return n;
}
