#ifdef _WIN32
#include "../common/encoder.hpp"

#include <mfapi.h>
#include <mfidl.h>
#include <mftransform.h>
#include <mferror.h>
#include <codecapi.h>
#include <strmif.h>

#include <algorithm>
#include <cstring>
#include <iostream>
#include <memory>
#include <string>
#include <vector>

namespace dsh::hostscreen {

namespace {

GUID codecToMfSubtype(CodecId c) {
  switch (c) {
    case CodecId::H264: return MFVideoFormat_H264;
    case CodecId::H265: return MFVideoFormat_HEVC;
    case CodecId::VP8: return MFVideoFormat_VP80;
    case CodecId::VP9: return MFVideoFormat_VP90;
  }
  return MFVideoFormat_H264;
}

bool startsWithAnnexB(const uint8_t* d, size_t n) {
  if (n >= 4 && d[0] == 0 && d[1] == 0 && d[2] == 0 && d[3] == 1) return true;
  if (n >= 3 && d[0] == 0 && d[1] == 0 && d[2] == 1) return true;
  return false;
}

// Some Media Foundation encoder MFTs emit length-prefixed (AVCC) samples; Android
// MediaCodec expects Annex-B with start codes, so normalize every sample here.
std::vector<uint8_t> toAnnexB(const uint8_t* d, size_t n) {
  if (startsWithAnnexB(d, n)) {
    return std::vector<uint8_t>(d, d + n);
  }
  std::vector<uint8_t> out;
  size_t p = 0;
  while (p + 4 <= n) {
    const uint32_t len = (static_cast<uint32_t>(d[p]) << 24) |
                         (static_cast<uint32_t>(d[p + 1]) << 16) |
                         (static_cast<uint32_t>(d[p + 2]) << 8) |
                         static_cast<uint32_t>(d[p + 3]);
    p += 4;
    if (len == 0 || p + len > n) {
      out.clear();
      break;
    }
    out.insert(out.end(), {0x00, 0x00, 0x00, 0x01});
    out.insert(out.end(), d + p, d + p + len);
    p += len;
  }
  if (out.empty()) {
    return std::vector<uint8_t>(d, d + n);
  }
  return out;
}

bool containsNalType(const std::vector<uint8_t>& buf, uint8_t nalType) {
  for (size_t i = 0; i + 3 < buf.size(); ++i) {
    if (buf[i] == 0 && buf[i + 1] == 0) {
      if (buf[i + 2] == 1) {
        if (i + 3 < buf.size() && (buf[i + 3] & 0x1f) == nalType) return true;
      } else if (buf[i + 2] == 0 && i + 4 < buf.size() && buf[i + 3] == 1) {
        if ((buf[i + 4] & 0x1f) == nalType) return true;
      }
    }
  }
  return false;
}

class MediaFoundationEncoder final : public IVideoEncoder {
 public:
  MediaFoundationEncoder(std::string profile, bool hw) : profile_(std::move(profile)), hw_(hw) {}
  ~MediaFoundationEncoder() override {
    if (mft_) {
      mft_->ProcessMessage(MFT_MESSAGE_NOTIFY_END_OF_STREAM, 0);
      mft_->Release();
    }
    MFShutdown();
  }

  bool init(CodecId codec, int width, int height, int fps, int bitrateKbps, std::string& errOut) override {
    codec_ = codec;
    w_ = width;
    h_ = height;
    fps_ = std::max(1, fps);
    if (FAILED(MFStartup(MF_VERSION))) {
      errOut = "MFStartup failed";
      return false;
    }

    MFT_REGISTER_TYPE_INFO outInfo{MFMediaType_Video, codecToMfSubtype(codec)};
    UINT32 flags = (hw_ ? MFT_ENUM_FLAG_HARDWARE : MFT_ENUM_FLAG_SYNCMFT) | MFT_ENUM_FLAG_SORTANDFILTER;
    IMFActivate** activates = nullptr;
    UINT32 count = 0;
    HRESULT hr = MFTEnumEx(MFT_CATEGORY_VIDEO_ENCODER, flags, nullptr, &outInfo, &activates, &count);
    if (FAILED(hr) || count == 0) {
      errOut = "No MediaFoundation encoder found for " + profile_;
      return false;
    }
    hr = activates[0]->ActivateObject(__uuidof(IMFTransform), reinterpret_cast<void**>(&mft_));
    for (UINT32 i = 0; i < count; ++i) activates[i]->Release();
    CoTaskMemFree(activates);
    if (FAILED(hr) || !mft_) {
      errOut = "Failed to activate MFT";
      return false;
    }

    IMFMediaType* outType = nullptr;
    MFCreateMediaType(&outType);
    outType->SetGUID(MF_MT_MAJOR_TYPE, MFMediaType_Video);
    outType->SetGUID(MF_MT_SUBTYPE, codecToMfSubtype(codec));
    outType->SetUINT32(MF_MT_AVG_BITRATE, static_cast<UINT32>(bitrateKbps) * 1000u);
    MFSetAttributeSize(outType, MF_MT_FRAME_SIZE, static_cast<UINT32>(w_), static_cast<UINT32>(h_));
    MFSetAttributeRatio(outType, MF_MT_FRAME_RATE, static_cast<UINT32>(fps_), 1);
    outType->SetUINT32(MF_MT_INTERLACE_MODE, MFVideoInterlace_Progressive);
    hr = mft_->SetOutputType(0, outType, 0);
    outType->Release();
    if (FAILED(hr)) { errOut = "SetOutputType failed"; return false; }

    // Capture SPS/PPS (MPEG sequence header) so keyframes can be self-contained.
    configData_.clear();
    for (DWORD typeIdx = 0; typeIdx < 8; ++typeIdx) {
      IMFMediaType* actualOut = nullptr;
      if (FAILED(mft_->GetOutputAvailableType(0, typeIdx, &actualOut)) || !actualOut) break;
      UINT32 blobSize = 0;
      if (SUCCEEDED(actualOut->GetBlobSize(MF_MT_MPEG_SEQUENCE_HEADER, &blobSize)) && blobSize > 0) {
        std::vector<uint8_t> blob(blobSize);
        UINT32 read = 0;
        if (SUCCEEDED(actualOut->GetBlob(
                MF_MT_MPEG_SEQUENCE_HEADER, blob.data(), blobSize, &read)) && read > 0) {
          blob.resize(read);
          configData_ = startsWithAnnexB(blob.data(), blob.size())
              ? blob
              : toAnnexB(blob.data(), blob.size());
        }
      }
      actualOut->Release();
      if (!configData_.empty()) break;
    }

    IMFMediaType* inType = nullptr;
    MFCreateMediaType(&inType);
    inType->SetGUID(MF_MT_MAJOR_TYPE, MFMediaType_Video);
    inType->SetGUID(MF_MT_SUBTYPE, MFVideoFormat_NV12);
    MFSetAttributeSize(inType, MF_MT_FRAME_SIZE, static_cast<UINT32>(w_), static_cast<UINT32>(h_));
    MFSetAttributeRatio(inType, MF_MT_FRAME_RATE, static_cast<UINT32>(fps_), 1);
    inType->SetUINT32(MF_MT_INTERLACE_MODE, MFVideoInterlace_Progressive);
    hr = mft_->SetInputType(0, inType, 0);
    inType->Release();
    if (FAILED(hr)) { errOut = "SetInputType(NV12) failed"; return false; }

    ICodecAPI* capi = nullptr;
    if (SUCCEEDED(mft_->QueryInterface(IID_ICodecAPI, reinterpret_cast<void**>(&capi))) && capi) {
      VARIANT v{};
      v.vt = VT_BOOL;
      v.boolVal = VARIANT_TRUE;
      capi->SetValue(&CODECAPI_AVLowLatencyMode, &v);
      VARIANT bp{};
      bp.vt = VT_UI4;
      bp.ulVal = 0;
      capi->SetValue(&CODECAPI_AVEncMPVDefaultBPictureCount, &bp);
      VARIANT gop{};
      gop.vt = VT_UI4;
      gop.ulVal = static_cast<UINT32>(std::max(1, fps_));
      capi->SetValue(&CODECAPI_AVEncMPVGOPSize, &gop);
      capi->Release();
    }

    mft_->ProcessMessage(MFT_MESSAGE_NOTIFY_BEGIN_STREAMING, 0);
    mft_->ProcessMessage(MFT_MESSAGE_NOTIFY_START_OF_STREAM, 0);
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
    if (!mft_) { errOut = "MFT not initialized"; return false; }
    (void)ptsMs;
    out = EncodedPacket{};
    out.codec = codec_;
    if (forceKeyframe) {
      ICodecAPI* capi = nullptr;
      if (SUCCEEDED(mft_->QueryInterface(IID_ICodecAPI, reinterpret_cast<void**>(&capi))) && capi) {
        VARIANT var{};
        var.vt = VT_UI4;
        var.ulVal = 1;
        capi->SetValue(&CODECAPI_AVEncVideoForceKeyFrame, &var);
        capi->Release();
      }
    }

    auto makeSample = [&](uint32_t ts) -> IMFSample* {
      const size_t nv12Size = static_cast<size_t>(w_) * h_ * 3 / 2;
      IMFMediaBuffer* buf = nullptr;
      if (FAILED(MFCreateMemoryBuffer(static_cast<DWORD>(nv12Size), &buf)) || !buf) return nullptr;
      BYTE* ptr = nullptr;
      if (FAILED(buf->Lock(&ptr, nullptr, nullptr)) || !ptr) { buf->Release(); return nullptr; }
      for (int row = 0; row < h_; ++row) {
        std::memcpy(ptr + row * w_, y + row * yStride, w_);
      }
      uint8_t* uvDst = ptr + static_cast<size_t>(w_) * h_;
      const int cw = w_ / 2;
      const int ch = h_ / 2;
      for (int row = 0; row < ch; ++row) {
        for (int col = 0; col < cw; ++col) {
          uvDst[row * w_ + col * 2 + 0] = u[row * uStride + col];
          uvDst[row * w_ + col * 2 + 1] = v[row * vStride + col];
        }
      }
      buf->Unlock();
      buf->SetCurrentLength(static_cast<DWORD>(nv12Size));
      IMFSample* sample = nullptr;
      if (FAILED(MFCreateSample(&sample)) || !sample) { buf->Release(); return nullptr; }
      sample->AddBuffer(buf);
      sample->SetSampleTime(static_cast<LONGLONG>(ts) * 10000LL);
      sample->SetSampleDuration(10000000LL / fps_);
      buf->Release();
      return sample;
    };

    // 1 = output produced, 0 = need more input, -1 = hard error.
    auto drain = [&]() -> int {
      MFT_OUTPUT_STREAM_INFO osi{};
      if (FAILED(mft_->GetOutputStreamInfo(0, &osi))) { errOut = "GetOutputStreamInfo failed"; return -1; }
      MFT_OUTPUT_DATA_BUFFER odb{};
      IMFMediaBuffer* outBuf = nullptr;
      IMFSample* outSample = nullptr;
      if (!(osi.dwFlags & MFT_OUTPUT_STREAM_PROVIDES_SAMPLES)) {
        if (FAILED(MFCreateMemoryBuffer(std::max<DWORD>(osi.cbSize, 1024 * 1024), &outBuf)) || !outBuf) {
          errOut = "MFCreateMemoryBuffer(out) failed";
          return -1;
        }
        if (FAILED(MFCreateSample(&outSample)) || !outSample) {
          outBuf->Release();
          errOut = "MFCreateSample(out) failed";
          return -1;
        }
        outSample->AddBuffer(outBuf);
        odb.pSample = outSample;
      }
      DWORD status = 0;
      HRESULT hr = mft_->ProcessOutput(0, 1, &odb, &status);
      int result = 0;
      if (hr == MF_E_TRANSFORM_NEED_MORE_INPUT) {
        result = 0;
      } else if (FAILED(hr)) {
        std::cerr << "[dsh-hostscreen] MFT ProcessOutput failed hr=0x"
                  << std::hex << static_cast<unsigned long>(hr) << std::dec
                  << " status=" << status << "\n";
        errOut = "MFT ProcessOutput failed";
        result = -1;
      } else if (odb.pSample) {
        IMFMediaBuffer* resBuf = nullptr;
        if (SUCCEEDED(odb.pSample->ConvertToContiguousBuffer(&resBuf)) && resBuf) {
          BYTE* raw = nullptr;
          DWORD rawLen = 0;
          if (SUCCEEDED(resBuf->Lock(&raw, nullptr, &rawLen))) {
            UINT32 cleanPoint = 0;
            odb.pSample->GetUINT32(MFSampleExtension_CleanPoint, &cleanPoint);
            std::vector<uint8_t> normalized = toAnnexB(raw, rawLen);
            const bool hasIdr = containsNalType(normalized, 5);
            out.codec = codec_;
            out.isKeyframe = (cleanPoint != 0) || hasIdr;
            if (out.isKeyframe) {
              const bool hasSps = containsNalType(normalized, 7);
              const bool hasPps = containsNalType(normalized, 8);
              if (!(hasSps && hasPps) && !configData_.empty()) {
                normalized.insert(normalized.begin(), configData_.begin(), configData_.end());
              }
              out.hasConfig = containsNalType(normalized, 7) && containsNalType(normalized, 8);
            }
            out.data = std::move(normalized);
            resBuf->Unlock();
            result = out.data.empty() ? 0 : 1;
          }
          resBuf->Release();
        }
      }
      if (outSample) outSample->Release();
      if (outBuf) outBuf->Release();
      return result;
    };

    uint32_t ts = feedPtsMs_++;
    IMFSample* sample = makeSample(ts);
    if (!sample) { errOut = "MFCreateSample(in) failed"; return false; }
    HRESULT hr = mft_->ProcessInput(0, sample, 0);
    sample->Release();
    if (hr == MF_E_NOTACCEPTING) {
      drain();
      ts = feedPtsMs_++;
      sample = makeSample(ts);
      if (!sample) { errOut = "MFCreateSample(in) failed"; return false; }
      hr = mft_->ProcessInput(0, sample, 0);
      sample->Release();
    }
    if (FAILED(hr)) {
      std::cerr << "[dsh-hostscreen] MFT ProcessInput failed hr=0x"
                << std::hex << static_cast<unsigned long>(hr) << std::dec << "\n";
      errOut = "MFT ProcessInput failed";
      return false;
    }

    // Sync Media Foundation H.264 MFTs may hold one frame of latency before
    // emitting the first output; re-feed the same picture (with advancing
    // timestamps) until an output appears instead of treating it as an error.
    for (int attempt = 0; attempt < 4; ++attempt) {
      const int r = drain();
      if (r > 0) return true;
      if (r < 0) return false;
      ts = feedPtsMs_++;
      sample = makeSample(ts);
      if (!sample) { errOut = "MFCreateSample(in) failed"; return false; }
      hr = mft_->ProcessInput(0, sample, 0);
      sample->Release();
      if (FAILED(hr)) {
        std::cerr << "[dsh-hostscreen] MFT ProcessInput(retry) failed hr=0x"
                  << std::hex << static_cast<unsigned long>(hr) << std::dec << "\n";
        errOut = "MFT ProcessInput failed";
        return false;
      }
    }
    return true;
  }

  void reconfigureBitrate(int bitrateKbps) override {
    if (!mft_) return;
    ICodecAPI* capi = nullptr;
    if (FAILED(mft_->QueryInterface(IID_ICodecAPI, reinterpret_cast<void**>(&capi))) || !capi) return;
    VARIANT v{};
    v.vt = VT_UI4;
    v.ulVal = static_cast<UINT32>(std::max(300, bitrateKbps) * 1000);
    capi->SetValue(&CODECAPI_AVEncCommonMeanBitRate, &v);
    capi->Release();
  }
  bool isHardware() const override { return hw_; }
  std::string profileName() const override { return profile_; }

 private:
  std::string profile_;
  bool hw_;
  CodecId codec_ = CodecId::H264;
  int w_ = 0;
  int h_ = 0;
  int fps_ = 30;
  IMFTransform* mft_ = nullptr;
  std::vector<uint8_t> configData_;
  uint32_t feedPtsMs_ = 0;
};

} // namespace

std::vector<std::string> probeAvailableEncoderProfiles() {
  // Media Foundation only ships H.264/H.265 encoder MFTs on stock Windows;
  // VP8/VP9 encoders are not part of the OS, so do not advertise them.
  return {"h265_hw", "h264_hw", "h264_sw", "h265_sw"};
}

std::unique_ptr<IVideoEncoder> createVideoEncoder(const std::string& profile, std::string& errOut) {
  CodecId cid = CodecId::H264;
  bool hw = false;
  if (!parseCodecProfile(profile, cid, hw)) {
    errOut = "unknown codec profile";
    return nullptr;
  }
  return std::make_unique<MediaFoundationEncoder>(profile, hw);
}

} // namespace dsh::hostscreen
#endif
