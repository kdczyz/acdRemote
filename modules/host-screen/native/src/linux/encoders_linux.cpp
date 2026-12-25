#include "../common/encoder.hpp"

#include <dirent.h>
#include <stdint.h>
#include <unistd.h>

#include <algorithm>
#include <cstring>
#include <memory>
#include <string>
#include <vector>

extern "C" {
#include <libavcodec/avcodec.h>
#include <libavutil/hwcontext.h>
#include <libavutil/imgutils.h>
#include <libavutil/opt.h>
#include <libswscale/swscale.h>
#include <vpx/vp8cx.h>
#include <vpx/vpx_encoder.h>
#include <x264.h>
#include <x265.h>
}

namespace dsh::hostscreen {

namespace {

bool hasVaapiRenderNode() {
  DIR* dir = opendir("/dev/dri");
  if (!dir) return false;
  bool found = false;
  while (dirent* ent = readdir(dir)) {
    if (std::strncmp(ent->d_name, "renderD", 7) == 0) {
      std::string path = std::string("/dev/dri/") + ent->d_name;
      if (access(path.c_str(), R_OK | W_OK) == 0) {
        found = true;
        break;
      }
    }
  }
  closedir(dir);
  return found;
}

class VaapiEncoder final : public IVideoEncoder {
 public:
  explicit VaapiEncoder(std::string profile) : profile_(std::move(profile)) {}
  ~VaapiEncoder() override { cleanup(); }

  bool init(CodecId codec, int width, int height, int fps, int bitrateKbps, std::string& errOut) override {
    codec_ = codec;
    w_ = width;
    h_ = height;
    fps_ = std::max(1, fps);

    const char* avName = nullptr;
    switch (codec) {
      case CodecId::H265: avName = "hevc_vaapi"; break;
      case CodecId::H264: avName = "h264_vaapi"; break;
      case CodecId::VP9: avName = "vp9_vaapi"; break;
      case CodecId::VP8: avName = "vp8_vaapi"; break;
    }
    const AVCodec* avc = avcodec_find_encoder_by_name(avName);
    if (!avc) {
      errOut = std::string("VAAPI encoder not found: ") + avName;
      return false;
    }
    if (av_hwdevice_ctx_create(&hwDevCtx_, AV_HWDEVICE_TYPE_VAAPI, nullptr, nullptr, 0) < 0) {
      errOut = "av_hwdevice_ctx_create(VAAPI) failed";
      return false;
    }
    ctx_ = avcodec_alloc_context3(avc);
    if (!ctx_) {
      errOut = "avcodec_alloc_context3 failed";
      cleanup();
      return false;
    }
    ctx_->width = w_;
    ctx_->height = h_;
    ctx_->time_base = AVRational{1, fps_};
    ctx_->framerate = AVRational{fps_, 1};
    ctx_->pix_fmt = AV_PIX_FMT_VAAPI;
    ctx_->bit_rate = static_cast<int64_t>(bitrateKbps) * 1000LL;
    ctx_->gop_size = std::max(1, fps_);
    ctx_->max_b_frames = 0;

    AVBufferRef* framesRef = av_hwframe_ctx_alloc(hwDevCtx_);
    if (!framesRef) {
      errOut = "av_hwframe_ctx_alloc failed";
      cleanup();
      return false;
    }
    auto* framesCtx = reinterpret_cast<AVHWFramesContext*>(framesRef->data);
    framesCtx->format = AV_PIX_FMT_VAAPI;
    framesCtx->sw_format = AV_PIX_FMT_NV12;
    framesCtx->width = w_;
    framesCtx->height = h_;
    framesCtx->initial_pool_size = 8;
    if (av_hwframe_ctx_init(framesRef) < 0) {
      av_buffer_unref(&framesRef);
      errOut = "av_hwframe_ctx_init failed";
      cleanup();
      return false;
    }
    ctx_->hw_frames_ctx = framesRef;

    if (avcodec_open2(ctx_, avc, nullptr) < 0) {
      errOut = std::string("avcodec_open2 failed for ") + avName;
      cleanup();
      return false;
    }
    swFrame_ = av_frame_alloc();
    hwFrame_ = av_frame_alloc();
    pkt_ = av_packet_alloc();
    if (!swFrame_ || !hwFrame_ || !pkt_) {
      errOut = "av_frame/packet alloc failed";
      cleanup();
      return false;
    }
    swFrame_->format = AV_PIX_FMT_NV12;
    swFrame_->width = w_;
    swFrame_->height = h_;
    if (av_frame_get_buffer(swFrame_, 32) < 0) {
      errOut = "av_frame_get_buffer failed";
      cleanup();
      return false;
    }
    return true;
  }

  bool encodeI420(
      const uint8_t* y,
      const uint8_t* u,
      const uint8_t* v,
      int yStride,
      int uStride,
      int vStride,
      uint32_t ptsMs,
      bool forceKeyframe,
      EncodedPacket& out,
      std::string& errOut) override {
    if (!ctx_) { errOut = "vaapi not initialized"; return false; }
    if (av_frame_make_writable(swFrame_) < 0) return false;

    for (int row = 0; row < h_; ++row) {
      std::memcpy(swFrame_->data[0] + row * swFrame_->linesize[0], y + row * yStride, w_);
    }
    int cw = (w_ + 1) / 2;
    int ch = (h_ + 1) / 2;
    for (int row = 0; row < ch; ++row) {
      uint8_t* dst = swFrame_->data[1] + row * swFrame_->linesize[1];
      const uint8_t* su = u + row * uStride;
      const uint8_t* sv = v + row * vStride;
      for (int col = 0; col < cw; ++col) {
        dst[col * 2 + 0] = su[col];
        dst[col * 2 + 1] = sv[col];
      }
    }

    av_frame_unref(hwFrame_);
    if (av_hwframe_get_buffer(ctx_->hw_frames_ctx, hwFrame_, 0) < 0) {
      errOut = "av_hwframe_get_buffer failed";
      return false;
    }
    if (av_hwframe_transfer_data(hwFrame_, swFrame_, 0) < 0) {
      errOut = "av_hwframe_transfer_data failed";
      return false;
    }
    hwFrame_->pts = ptsMs;
    hwFrame_->pict_type = forceKeyframe ? AV_PICTURE_TYPE_I : AV_PICTURE_TYPE_NONE;

    if (avcodec_send_frame(ctx_, hwFrame_) < 0) {
      errOut = "avcodec_send_frame failed";
      return false;
    }
    out = EncodedPacket{};
    out.codec = codec_;
    while (true) {
      int rc = avcodec_receive_packet(ctx_, pkt_);
      if (rc == AVERROR(EAGAIN) || rc == AVERROR_EOF) break;
      if (rc < 0) {
        errOut = "avcodec_receive_packet failed";
        return false;
      }
      if (pkt_->flags & AV_PKT_FLAG_KEY) out.isKeyframe = true;
      out.data.insert(out.data.end(), pkt_->data, pkt_->data + pkt_->size);
      av_packet_unref(pkt_);
    }
    return !out.data.empty();
  }

  void reconfigureBitrate(int bitrateKbps) override {
    if (ctx_) ctx_->bit_rate = static_cast<int64_t>(bitrateKbps) * 1000LL;
  }

  bool isHardware() const override { return true; }
  std::string profileName() const override { return profile_; }

 private:
  void cleanup() {
    if (pkt_) av_packet_free(&pkt_);
    if (swFrame_) av_frame_free(&swFrame_);
    if (hwFrame_) av_frame_free(&hwFrame_);
    if (ctx_) avcodec_free_context(&ctx_);
    if (hwDevCtx_) av_buffer_unref(&hwDevCtx_);
  }

  std::string profile_;
  CodecId codec_ = CodecId::H264;
  int w_ = 0;
  int h_ = 0;
  int fps_ = 30;
  AVBufferRef* hwDevCtx_ = nullptr;
  AVCodecContext* ctx_ = nullptr;
  AVFrame* swFrame_ = nullptr;
  AVFrame* hwFrame_ = nullptr;
  AVPacket* pkt_ = nullptr;
};

class X264SwEncoder final : public IVideoEncoder {
 public:
  ~X264SwEncoder() override {
    if (enc_) x264_encoder_close(enc_);
  }

  bool init(CodecId codec, int width, int height, int fps, int bitrateKbps, std::string& errOut) override {
    if (codec != CodecId::H264) {
      errOut = "X264 only supports H264";
      return false;
    }
    w_ = width;
    h_ = height;
    if (x264_param_default_preset(&param_, "ultrafast", "zerolatency") < 0) {
      errOut = "x264_param_default_preset failed";
      return false;
    }
    param_.i_width = w_;
    param_.i_height = h_;
    param_.i_fps_num = static_cast<uint32_t>(std::max(1, fps));
    param_.i_fps_den = 1;
    param_.i_keyint_max = std::max(1, fps);
    param_.i_bframe = 0;
    param_.i_threads = 4;
    param_.b_sliced_threads = 1;
    param_.b_repeat_headers = 1;
    param_.b_annexb = 1;
    param_.i_log_level = X264_LOG_NONE;
    param_.rc.i_rc_method = X264_RC_ABR;
    param_.rc.i_bitrate = std::max(300, bitrateKbps);
    param_.rc.i_vbv_max_bitrate = std::max(400, bitrateKbps * 3 / 2);
    param_.rc.i_vbv_buffer_size = std::max(200, bitrateKbps / 4);
    param_.rc.i_qp_min = 20;
    x264_param_apply_profile(&param_, "baseline");

    enc_ = x264_encoder_open(&param_);
    if (!enc_) {
      errOut = "x264_encoder_open failed";
      return false;
    }
    x264_picture_init(&picIn_);
    picIn_.img.i_csp = X264_CSP_I420;
    picIn_.img.i_plane = 3;
    return true;
  }

  bool encodeI420(
      const uint8_t* y,
      const uint8_t* u,
      const uint8_t* v,
      int yStride,
      int uStride,
      int vStride,
      uint32_t ptsMs,
      bool forceKeyframe,
      EncodedPacket& out,
      std::string& errOut) override {
    if (!enc_) { errOut = "x264 not initialized"; return false; }
    picIn_.i_pts = static_cast<int64_t>(ptsMs);
    picIn_.i_type = forceKeyframe ? X264_TYPE_IDR : X264_TYPE_AUTO;
    picIn_.img.plane[0] = const_cast<uint8_t*>(y);
    picIn_.img.plane[1] = const_cast<uint8_t*>(u);
    picIn_.img.plane[2] = const_cast<uint8_t*>(v);
    picIn_.img.i_stride[0] = yStride;
    picIn_.img.i_stride[1] = uStride;
    picIn_.img.i_stride[2] = vStride;

    x264_nal_t* nals = nullptr;
    int numNals = 0;
    x264_picture_t picOut{};
    int frameSize = x264_encoder_encode(enc_, &nals, &numNals, &picIn_, &picOut);
    if (frameSize < 0) {
      errOut = "x264_encoder_encode failed";
      return false;
    }
    out = EncodedPacket{};
    out.codec = CodecId::H264;
    out.isKeyframe = picOut.b_keyframe != 0;
    out.hasConfig = out.isKeyframe;
    for (int i = 0; i < numNals; ++i) {
      out.data.insert(out.data.end(), nals[i].p_payload, nals[i].p_payload + nals[i].i_payload);
    }
    return !out.data.empty();
  }

  void reconfigureBitrate(int bitrateKbps) override {
    if (!enc_) return;
    param_.rc.i_bitrate = std::max(300, bitrateKbps);
    param_.rc.i_vbv_max_bitrate = std::max(400, bitrateKbps * 3 / 2);
    param_.rc.i_vbv_buffer_size = std::max(200, bitrateKbps / 4);
    x264_encoder_reconfig(enc_, &param_);
  }

  bool isHardware() const override { return false; }
  std::string profileName() const override { return "h264_sw"; }

 private:
  int w_ = 0;
  int h_ = 0;
  x264_param_t param_{};
  x264_picture_t picIn_{};
  x264_t* enc_ = nullptr;
};

class X265SwEncoder final : public IVideoEncoder {
 public:
  ~X265SwEncoder() override {
    if (pic_) x265_picture_free(pic_);
    if (enc_) x265_encoder_close(enc_);
    if (param_) x265_param_free(param_);
  }

  bool init(CodecId codec, int width, int height, int fps, int bitrateKbps, std::string& errOut) override {
    if (codec != CodecId::H265) {
      errOut = "X265 only supports H265";
      return false;
    }
    w_ = width;
    h_ = height;
    param_ = x265_param_alloc();
    if (!param_) { errOut = "x265_param_alloc failed"; return false; }
    if (x265_param_default_preset(param_, "ultrafast", "zerolatency") < 0) {
      errOut = "x265_param_default_preset failed";
      return false;
    }
    param_->sourceWidth = w_;
    param_->sourceHeight = h_;
    param_->fpsNum = static_cast<uint32_t>(std::max(1, fps));
    param_->fpsDenom = 1;
    param_->internalCsp = X265_CSP_I420;
    param_->bRepeatHeaders = 1;
    param_->bAnnexB = 1;
    param_->keyframeMax = std::max(1, fps);
    param_->bframes = 0;
    param_->logLevel = X265_LOG_NONE;
    param_->rc.rateControlMode = X265_RC_ABR;
    param_->rc.bitrate = std::max(300, bitrateKbps);
    param_->rc.vbvMaxBitrate = std::max(400, bitrateKbps * 3 / 2);
    param_->rc.vbvBufferSize = std::max(200, bitrateKbps / 4);

    enc_ = x265_encoder_open(param_);
    if (!enc_) {
      errOut = "x265_encoder_open failed";
      return false;
    }
    pic_ = x265_picture_alloc();
    x265_picture_init(param_, pic_);
    pic_->colorSpace = X265_CSP_I420;
    return true;
  }

  bool encodeI420(
      const uint8_t* y,
      const uint8_t* u,
      const uint8_t* v,
      int yStride,
      int uStride,
      int vStride,
      uint32_t ptsMs,
      bool forceKeyframe,
      EncodedPacket& out,
      std::string& errOut) override {
    if (!enc_ || !pic_) { errOut = "x265 not initialized"; return false; }
    pic_->pts = static_cast<int64_t>(ptsMs);
    pic_->sliceType = forceKeyframe ? X265_TYPE_IDR : X265_TYPE_AUTO;
    pic_->planes[0] = const_cast<uint8_t*>(y);
    pic_->planes[1] = const_cast<uint8_t*>(u);
    pic_->planes[2] = const_cast<uint8_t*>(v);
    pic_->stride[0] = yStride;
    pic_->stride[1] = uStride;
    pic_->stride[2] = vStride;

    x265_nal* nals = nullptr;
    uint32_t numNals = 0;
    x265_picture picOut{};
    int rc = x265_encoder_encode(enc_, &nals, &numNals, pic_, &picOut);
    if (rc < 0) {
      errOut = "x265_encoder_encode failed";
      return false;
    }
    out = EncodedPacket{};
    out.codec = CodecId::H265;
    out.isKeyframe = (picOut.sliceType == X265_TYPE_IDR || picOut.sliceType == X265_TYPE_I);
    out.hasConfig = out.isKeyframe;
    for (uint32_t i = 0; i < numNals; ++i) {
      out.data.insert(out.data.end(), nals[i].payload, nals[i].payload + nals[i].sizeBytes);
    }
    return !out.data.empty();
  }

  void reconfigureBitrate(int bitrateKbps) override {
    if (!enc_ || !param_) return;
    param_->rc.bitrate = std::max(300, bitrateKbps);
    param_->rc.vbvMaxBitrate = std::max(400, bitrateKbps * 3 / 2);
    param_->rc.vbvBufferSize = std::max(200, bitrateKbps / 4);
    x265_encoder_reconfig(enc_, param_);
  }

  bool isHardware() const override { return false; }
  std::string profileName() const override { return "h265_sw"; }

 private:
  int w_ = 0;
  int h_ = 0;
  x265_param* param_ = nullptr;
  x265_picture* pic_ = nullptr;
  x265_encoder* enc_ = nullptr;
};

class VpxSwEncoder final : public IVideoEncoder {
 public:
  explicit VpxSwEncoder(CodecId codec) : codec_(codec) {}
  ~VpxSwEncoder() override {
    if (opened_) vpx_codec_destroy(&ctx_);
  }

  bool init(CodecId codec, int width, int height, int fps, int bitrateKbps, std::string& errOut) override {
    if (codec != CodecId::VP8 && codec != CodecId::VP9) {
      errOut = "VpxSwEncoder only supports VP8/VP9";
      return false;
    }
    codec_ = codec;
    w_ = width;
    h_ = height;
    vpx_codec_iface_t* iface = (codec == CodecId::VP9) ? vpx_codec_vp9_cx() : vpx_codec_vp8_cx();
    if (vpx_codec_enc_config_default(iface, &cfg_, 0) != VPX_CODEC_OK) {
      errOut = "vpx_codec_enc_config_default failed";
      return false;
    }
    cfg_.g_w = static_cast<unsigned int>(w_);
    cfg_.g_h = static_cast<unsigned int>(h_);
    cfg_.g_timebase.num = 1;
    cfg_.g_timebase.den = 1000;
    cfg_.rc_target_bitrate = static_cast<unsigned int>(std::max(300, bitrateKbps));
    cfg_.rc_end_usage = VPX_CBR;
    cfg_.g_lag_in_frames = 0;
    cfg_.g_error_resilient = VPX_ERROR_RESILIENT_DEFAULT;
    cfg_.kf_mode = VPX_KF_AUTO;
    cfg_.kf_max_dist = static_cast<unsigned int>(std::max(1, fps));
    cfg_.g_threads = 4;

    if (vpx_codec_enc_init(&ctx_, iface, &cfg_, 0) != VPX_CODEC_OK) {
      errOut = std::string("vpx_codec_enc_init failed: ") + vpx_codec_error(&ctx_);
      return false;
    }
    opened_ = true;
    vpx_codec_control(&ctx_, VP8E_SET_CPUUSED, 8);
    if (codec_ == CodecId::VP9) {
      vpx_codec_control(&ctx_, VP9E_SET_ROW_MT, 1);
    }
    return true;
  }

  bool encodeI420(
      const uint8_t* y,
      const uint8_t* u,
      const uint8_t* v,
      int yStride,
      int uStride,
      int vStride,
      uint32_t ptsMs,
      bool forceKeyframe,
      EncodedPacket& out,
      std::string& errOut) override {
    if (!opened_) { errOut = "vpx not initialized"; return false; }
    vpx_image_t raw{};
    vpx_img_wrap(&raw, VPX_IMG_FMT_I420, static_cast<unsigned int>(w_), static_cast<unsigned int>(h_), 1,
                 const_cast<uint8_t*>(y));
    raw.planes[VPX_PLANE_Y] = const_cast<uint8_t*>(y);
    raw.planes[VPX_PLANE_U] = const_cast<uint8_t*>(u);
    raw.planes[VPX_PLANE_V] = const_cast<uint8_t*>(v);
    raw.stride[VPX_PLANE_Y] = yStride;
    raw.stride[VPX_PLANE_U] = uStride;
    raw.stride[VPX_PLANE_V] = vStride;

    vpx_enc_frame_flags_t flags = forceKeyframe ? VPX_EFLAG_FORCE_KF : 0;
    if (vpx_codec_encode(&ctx_, &raw, ptsMs, 33, flags, VPX_DL_REALTIME) != VPX_CODEC_OK) {
      errOut = std::string("vpx_codec_encode failed: ") + vpx_codec_error(&ctx_);
      return false;
    }

    out = EncodedPacket{};
    out.codec = codec_;
    vpx_codec_iter_t iter = nullptr;
    while (const vpx_codec_cx_pkt_t* pkt = vpx_codec_get_cx_data(&ctx_, &iter)) {
      if (pkt->kind == VPX_CODEC_CX_FRAME_PKT) {
        if (pkt->data.frame.flags & VPX_FRAME_IS_KEY) out.isKeyframe = true;
        const uint8_t* ptr = static_cast<const uint8_t*>(pkt->data.frame.buf);
        out.data.insert(out.data.end(), ptr, ptr + pkt->data.frame.sz);
      }
    }
    return !out.data.empty();
  }

  void reconfigureBitrate(int bitrateKbps) override {
    if (!opened_) return;
    cfg_.rc_target_bitrate = static_cast<unsigned int>(std::max(300, bitrateKbps));
    vpx_codec_enc_config_set(&ctx_, &cfg_);
  }

  bool isHardware() const override { return false; }
  std::string profileName() const override { return codec_ == CodecId::VP9 ? "vp9_sw" : "vp8_sw"; }

 private:
  CodecId codec_;
  int w_ = 0;
  int h_ = 0;
  bool opened_ = false;
  vpx_codec_enc_cfg_t cfg_{};
  vpx_codec_ctx_t ctx_{};
};

} // namespace

std::vector<std::string> probeAvailableEncoderProfiles() {
  std::vector<std::string> profiles;
  if (hasVaapiRenderNode()) {
    if (avcodec_find_encoder_by_name("hevc_vaapi")) profiles.push_back("h265_hw");
    if (avcodec_find_encoder_by_name("h264_vaapi")) profiles.push_back("h264_hw");
    if (avcodec_find_encoder_by_name("vp9_vaapi")) profiles.push_back("vp9_hw");
    if (avcodec_find_encoder_by_name("vp8_vaapi")) profiles.push_back("vp8_hw");
  }
  profiles.push_back("h264_sw");
  profiles.push_back("vp8_sw");
  profiles.push_back("vp9_sw");
  profiles.push_back("h265_sw");
  return profiles;
}

std::unique_ptr<IVideoEncoder> createVideoEncoder(const std::string& profile, std::string& errOut) {
  CodecId codec = CodecId::H264;
  bool hw = false;
  if (!parseCodecProfile(profile, codec, hw)) {
    errOut = "unknown codec profile: " + profile;
    return nullptr;
  }
  if (hw) {
    return std::make_unique<VaapiEncoder>(profile);
  }
  switch (codec) {
    case CodecId::H264: return std::make_unique<X264SwEncoder>();
    case CodecId::H265: return std::make_unique<X265SwEncoder>();
    case CodecId::VP8: return std::make_unique<VpxSwEncoder>(CodecId::VP8);
    case CodecId::VP9: return std::make_unique<VpxSwEncoder>(CodecId::VP9);
  }
  return nullptr;
}

} // namespace dsh::hostscreen
