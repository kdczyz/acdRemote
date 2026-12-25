#include "capture.hpp"
#include "circuit_breaker.hpp"
#include "encoder.hpp"
#include "protocol.hpp"
#include "synthetic_capture.hpp"
#include "ws_server.hpp"

#ifdef _WIN32
#include "../windows/dxgi_capture.hpp"
#include <objbase.h>
#include <windows.h>
#else
#include "../linux/x11_capture.hpp"
extern "C" {
#include <libswscale/swscale.h>
}
#endif

#include <atomic>
#include <chrono>
#include <csignal>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <map>
#include <memory>
#include <mutex>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

namespace {

using namespace dsh::hostscreen;

std::atomic<bool> gRunning{true};

void onSignal(int) {
  gRunning.store(false);
}

uint64_t nowMs() {
  return static_cast<uint64_t>(
      std::chrono::duration_cast<std::chrono::milliseconds>(
          std::chrono::steady_clock::now().time_since_epoch())
          .count());
}

// Minimal safe JSON string extractor for simple flat/array control packets
std::string jsonGetString(const std::string& json, const std::string& key) {
  std::string pat = "\"" + key + "\"";
  size_t p = json.find(pat);
  if (p == std::string::npos) return "";
  p = json.find(':', p + pat.size());
  if (p == std::string::npos) return "";
  while (p + 1 < json.size() && (json[p + 1] == ' ' || json[p + 1] == '\t')) ++p;
  if (p + 1 >= json.size() || json[p + 1] != '"') return "";
  size_t start = p + 2;
  std::string out;
  for (size_t i = start; i < json.size(); ++i) {
    if (json[i] == '\\' && i + 1 < json.size()) {
      char nxt = json[i + 1];
      if (nxt == 'n') out.push_back('\n');
      else if (nxt == 't') out.push_back('\t');
      else out.push_back(nxt);
      ++i;
      continue;
    }
    if (json[i] == '"') return out;
    out.push_back(json[i]);
  }
  return "";
}

double jsonGetNumber(const std::string& json, const std::string& key, double defVal = 0.0) {
  std::string pat = "\"" + key + "\"";
  size_t p = json.find(pat);
  if (p == std::string::npos) return defVal;
  p = json.find(':', p + pat.size());
  if (p == std::string::npos) return defVal;
  const char* s = json.c_str() + p + 1;
  char* end = nullptr;
  double v = std::strtod(s, &end);
  return (end != s) ? v : defVal;
}

bool jsonGetBool(const std::string& json, const std::string& key, bool defVal = false) {
  std::string pat = "\"" + key + "\"";
  size_t p = json.find(pat);
  if (p == std::string::npos) return defVal;
  p = json.find(':', p + pat.size());
  if (p == std::string::npos) return defVal;
  size_t q = p + 1;
  while (q < json.size() && (json[q] == ' ' || json[q] == '\t')) ++q;
  if (json.compare(q, 4, "true") == 0) return true;
  if (json.compare(q, 5, "false") == 0) return false;
  return defVal;
}

std::vector<std::string> jsonGetStringArray(const std::string& json, const std::string& key) {
  std::vector<std::string> out;
  std::string pat = "\"" + key + "\"";
  size_t p = json.find(pat);
  if (p == std::string::npos) return out;
  size_t lbr = json.find('[', p + pat.size());
  size_t rbr = json.find(']', lbr == std::string::npos ? p : lbr);
  if (lbr == std::string::npos || rbr == std::string::npos || rbr <= lbr) return out;
  std::string arr = json.substr(lbr + 1, rbr - lbr - 1);
  size_t pos = 0;
  while (pos < arr.size()) {
    size_t q1 = arr.find('"', pos);
    if (q1 == std::string::npos) break;
    size_t q2 = arr.find('"', q1 + 1);
    if (q2 == std::string::npos) break;
    out.push_back(arr.substr(q1 + 1, q2 - q1 - 1));
    pos = q2 + 1;
  }
  return out;
}

struct ClientMeta {
  std::vector<std::string> codecs = {"h264_sw", "vp8_sw"};
  bool needsKeyframe = true;
  bool sentCodecSwitch = false;
  bool paused = false;
};

#ifdef _WIN32
class WinBgraToI420Converter {
 public:
  bool convert(const RawFrameBGRA& bgra, int& yStride, int& uStride, int& vStride) {
    int w = bgra.width;
    int h = bgra.height;
    int cw = (w + 1) / 2;
    int ch = (h + 1) / 2;
    yPlane.resize(static_cast<size_t>(w) * h);
    uPlane.assign(static_cast<size_t>(cw) * ch, 128);
    vPlane.assign(static_cast<size_t>(cw) * ch, 128);
    for (int j = 0; j < h; ++j) {
      const uint8_t* row = bgra.data.data() + static_cast<size_t>(j) * bgra.stride;
      for (int i = 0; i < w; ++i) {
        int b = row[i * 4 + 0];
        int g = row[i * 4 + 1];
        int r = row[i * 4 + 2];
        int yv = ((66 * r + 129 * g + 25 * b + 128) >> 8) + 16;
        yPlane[static_cast<size_t>(j) * w + i] = static_cast<uint8_t>(std::clamp(yv, 0, 255));
        if ((j & 1) == 0 && (i & 1) == 0) {
          int uv = ((-38 * r - 74 * g + 112 * b + 128) >> 8) + 128;
          int vv = ((112 * r - 94 * g - 18 * b + 128) >> 8) + 128;
          size_t idx = static_cast<size_t>(j / 2) * cw + (i / 2);
          uPlane[idx] = static_cast<uint8_t>(std::clamp(uv, 0, 255));
          vPlane[idx] = static_cast<uint8_t>(std::clamp(vv, 0, 255));
        }
      }
    }
    yStride = w;
    uStride = cw;
    vStride = cw;
    return true;
  }
  std::vector<uint8_t> yPlane;
  std::vector<uint8_t> uPlane;
  std::vector<uint8_t> vPlane;
};
#else
class SwsI420Converter {
 public:
  ~SwsI420Converter() {
    if (sws_) sws_freeContext(sws_);
  }
  bool convert(const RawFrameBGRA& bgra, int& yStride, int& uStride, int& vStride) {
    int w = bgra.width;
    int h = bgra.height;
    if (w != w_ || h != h_ || !sws_) {
      if (sws_) sws_freeContext(sws_);
      w_ = w;
      h_ = h;
      sws_ = sws_getContext(w, h, AV_PIX_FMT_BGRA, w, h, AV_PIX_FMT_YUV420P, SWS_FAST_BILINEAR, nullptr, nullptr, nullptr);
      if (!sws_) return false;
      yPlane.resize(static_cast<size_t>(w) * h);
      uPlane.resize(static_cast<size_t>((w + 1) / 2) * ((h + 1) / 2));
      vPlane.resize(static_cast<size_t>((w + 1) / 2) * ((h + 1) / 2));
    }
    const uint8_t* srcSlice[1] = {bgra.data.data()};
    int srcStride[1] = {bgra.stride};
    uint8_t* dstSlice[3] = {yPlane.data(), uPlane.data(), vPlane.data()};
    int cw = (w + 1) / 2;
    int dstStride[3] = {w, cw, cw};
    sws_scale(sws_, srcSlice, srcStride, 0, h, dstSlice, dstStride);
    yStride = w;
    uStride = cw;
    vStride = cw;
    return true;
  }

  std::vector<uint8_t> yPlane;
  std::vector<uint8_t> uPlane;
  std::vector<uint8_t> vPlane;

 private:
  int w_ = 0;
  int h_ = 0;
  SwsContext* sws_ = nullptr;
};
#endif

} // namespace

int main(int argc, char** argv) {
  std::string bindHost = "127.0.0.1";
  uint16_t port = 6210;
  std::string token;
  std::string display;
  std::string source = "x11";
  int targetFps = 30;
  int bitrateKbps = 10000;
  int liveBitrateKbps = 10000;
  uint64_t lastBitrateRecoverMs = 0;

  for (int i = 1; i < argc; ++i) {
    std::string arg = argv[i];
    if (arg == "--host" && i + 1 < argc) bindHost = argv[++i];
    else if (arg == "--port" && i + 1 < argc) port = static_cast<uint16_t>(std::atoi(argv[++i]));
    else if (arg == "--token" && i + 1 < argc) token = argv[++i];
    else if (arg == "--display" && i + 1 < argc) display = argv[++i];
    else if (arg == "--source" && i + 1 < argc) source = argv[++i];
    else if (arg == "--fps" && i + 1 < argc) targetFps = std::max(5, std::min(60, std::atoi(argv[++i])));
    else if (arg == "--bitrate" && i + 1 < argc) bitrateKbps = std::max(300, std::atoi(argv[++i]));
  }
  liveBitrateKbps = bitrateKbps;

  std::signal(SIGINT, onSignal);
  std::signal(SIGTERM, onSignal);

#ifdef _WIN32
  // Media Foundation (MFTEnumEx / MFCreateMediaType) requires COM to be initialized.
  const HRESULT comHr = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
  struct ComGuard {
    HRESULT hr;
    ~ComGuard() { if (SUCCEEDED(hr)) CoUninitialize(); }
  } comGuard{comHr};
  // DXGI reports physical pixels; make Win32 input coordinates match on high-DPI displays.
  if (HMODULE user32 = GetModuleHandleW(L"user32.dll")) {
    using SetDpiCtxFn = BOOL(WINAPI*)(DPI_AWARENESS_CONTEXT);
    auto setCtx = reinterpret_cast<SetDpiCtxFn>(
        reinterpret_cast<void*>(GetProcAddress(user32, "SetProcessDpiAwarenessContext")));
    if (setCtx) setCtx(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
  }
#endif

  std::unique_ptr<IScreenCapture> capture;
  if (source == "synthetic") {
    capture = std::make_unique<SyntheticCapture>(1280, 720, false);
  } else {
#ifdef _WIN32
    capture = std::make_unique<DxgiScreenCapture>();
#else
    capture = std::make_unique<X11ScreenCapture>(display);
#endif
  }

  std::string capErr;
  if (!capture->init(capErr)) {
    std::cerr << "[dsh-hostscreen] capture init failed: " << capErr << "\n";
    return 2;
  }

  auto serverProfiles = probeAvailableEncoderProfiles();
  CodecCircuitBreaker breaker(serverProfiles);

  std::mutex stateMu;
  std::map<uint64_t, ClientMeta> clientMetas;
  bool forceKeyframeNext = true;
  bool needRecomputeCodec = true;
  std::string forcedProfile;
  std::vector<uint8_t> lastCursorShapePkt;
  std::vector<uint8_t> lastCursorPosPkt;
  std::atomic<uint32_t> seqCounter{1};

  LoopbackWsServer server;
  server.setAuthToken(token);
  server.setCallbacks(
      [&](std::shared_ptr<WsClientSession> cli) {
        std::lock_guard<std::mutex> lock(stateMu);
        clientMetas[cli->id] = ClientMeta{};
        forceKeyframeNext = true;
        needRecomputeCodec = true;
        if (!lastCursorShapePkt.empty()) cli->sendBinary(lastCursorShapePkt);
        if (!lastCursorPosPkt.empty()) cli->sendBinary(lastCursorPosPkt);
      },
      [&](std::shared_ptr<WsClientSession> cli, bool /*isBinary*/, const std::vector<uint8_t>& payload) {
        std::string text(payload.begin(), payload.end());
        std::string type = jsonGetString(text, "type");
        if (type == "hello") {
          auto caps = jsonGetStringArray(text, "codecs");
          std::lock_guard<std::mutex> lock(stateMu);
          if (!caps.empty()) clientMetas[cli->id].codecs = std::move(caps);
          clientMetas[cli->id].sentCodecSwitch = false;
          forceKeyframeNext = true;
          needRecomputeCodec = true;
          std::ostringstream oss;
          oss << "{\"type\":\"hello_ack\",\"width\":" << capture->nativeWidth()
              << ",\"height\":" << capture->nativeHeight()
              << ",\"fps\":" << targetFps
              << ",\"backend\":\"" << capture->backendName() << "\"}";
          cli->sendBinary(buildCtrlJsonPacket(seqCounter.fetch_add(1), oss.str()));
        } else if (type == "request_keyframe") {
          std::lock_guard<std::mutex> lock(stateMu);
          forceKeyframeNext = true;
        } else if (type == "set_bitrate") {
          int kbps = static_cast<int>(jsonGetNumber(text, "kbps", bitrateKbps));
          kbps = std::max(500, std::min(20000, kbps));
          std::lock_guard<std::mutex> lock(stateMu);
          bitrateKbps = kbps;
          liveBitrateKbps = kbps;
          if (encoder) encoder->reconfigureBitrate(liveBitrateKbps);
        } else if (type == "stream_pause") {
          bool paused = jsonGetBool(text, "paused", false);
          std::lock_guard<std::mutex> lock(stateMu);
          clientMetas[cli->id].paused = paused;
          if (!paused) forceKeyframeNext = true;
        } else if (type == "decode_error") {
          std::string badCodec = jsonGetString(text, "codec");
          bool unsupported = jsonGetBool(text, "unsupported", false);
          std::lock_guard<std::mutex> lock(stateMu);
          if (!badCodec.empty()) {
            breaker.recordClientDecodeError(badCodec, nowMs(), unsupported);
            needRecomputeCodec = true;
            forceKeyframeNext = true;
          }
        } else if (type == "force_codec") {
          std::string req = jsonGetString(text, "profile");
          std::lock_guard<std::mutex> lock(stateMu);
          forcedProfile = req;
          needRecomputeCodec = true;
          forceKeyframeNext = true;
        } else if (type == "reset_breaker") {
          std::lock_guard<std::mutex> lock(stateMu);
          breaker.resetAll();
          forcedProfile.clear();
          needRecomputeCodec = true;
          forceKeyframeNext = true;
        } else if (type == "input") {
          InputCommand cmd;
          cmd.kind = jsonGetString(text, "kind");
          cmd.normX = jsonGetNumber(text, "x", 0.0);
          cmd.normY = jsonGetNumber(text, "y", 0.0);
          cmd.button = static_cast<int>(jsonGetNumber(text, "button", 1.0));
          cmd.doubleClick = jsonGetBool(text, "double", false);
          cmd.deltaX = static_cast<int>(jsonGetNumber(text, "deltaX", 0.0));
          cmd.deltaY = static_cast<int>(jsonGetNumber(text, "deltaY", 0.0));
          cmd.combo = jsonGetString(text, "combo");
          cmd.text = jsonGetString(text, "text");
          std::string ierr;
          capture->injectInput(cmd, ierr);
        }
      },
      [&](uint64_t sid) {
        std::lock_guard<std::mutex> lock(stateMu);
        clientMetas.erase(sid);
        needRecomputeCodec = true;
      },
      [&]() -> std::string {
        std::lock_guard<std::mutex> lock(stateMu);
        std::ostringstream oss;
        oss << "{\"ok\":true,\"backend\":\"" << capture->backendName()
            << "\",\"width\":" << capture->nativeWidth()
            << ",\"height\":" << capture->nativeHeight()
            << ",\"activeCodec\":\"" << breaker.activeProfile()
            << "\",\"clients\":" << clientMetas.size() << "}";
        return oss.str();
      });

  std::string srvErr;
  if (!server.start(bindHost, port, srvErr)) {
    std::cerr << "[dsh-hostscreen] server start failed: " << srvErr << "\n";
    return 3;
  }
  std::cout << "[dsh-hostscreen] listening on " << bindHost << ":" << port
            << " backend=" << capture->backendName()
            << " size=" << capture->nativeWidth() << "x" << capture->nativeHeight()
            << std::endl;

  std::unique_ptr<IVideoEncoder> encoder;
  std::string activeProfile;
#ifdef _WIN32
  WinBgraToI420Converter converter;
#else
  SwsI420Converter converter;
#endif
  RawFrameBGRA rawFrame;
  RawFrameBGRA cachedFrame;
  uint64_t lastProbeCheckMs = nowMs();

  while (gRunning.load()) {
    auto clients = server.snapshotClients();
    if (clients.empty()) {
      std::this_thread::sleep_for(std::chrono::milliseconds(40));
      continue;
    }

    uint64_t tNow = nowMs();
    if (tNow - lastProbeCheckMs >= 3000) {
      lastProbeCheckMs = tNow;
      std::lock_guard<std::mutex> lock(stateMu);
      needRecomputeCodec = true;
    }

    bool switchNeeded = false;
    std::string targetProfile;
    bool needKf = false;
    bool anyUnpaused = false;
    std::vector<std::shared_ptr<WsClientSession>> activeClients;
    std::vector<std::shared_ptr<WsClientSession>> needSwitchClients;
    {
      std::lock_guard<std::mutex> lock(stateMu);
      if (needRecomputeCodec || !encoder) {
        std::vector<std::vector<std::string>> capsList;
        capsList.reserve(clientMetas.size());
        for (const auto& [cid, meta] : clientMetas) capsList.push_back(meta.codecs);
        if (!forcedProfile.empty()) {
          targetProfile = forcedProfile;
        } else {
          auto chosen = breaker.selectActiveCodec(capsList, tNow);
          if (chosen) targetProfile = *chosen;
        }
        if (!targetProfile.empty() && targetProfile != activeProfile) {
          switchNeeded = true;
        }
        needRecomputeCodec = false;
      }
      for (auto& c : clients) {
        auto it = clientMetas.find(c->id);
        if (it == clientMetas.end() || !it->second.paused) {
          anyUnpaused = true;
          activeClients.push_back(c);
        }
        if (!switchNeeded && encoder && !activeProfile.empty() &&
            it != clientMetas.end() && !it->second.sentCodecSwitch) {
          needSwitchClients.push_back(c);
          it->second.sentCodecSwitch = true;
          forceKeyframeNext = true;
        }
      }
      if (forceKeyframeNext) {
        needKf = true;
        forceKeyframeNext = false;
      }
    }

    auto sendCodecSwitch = [&](const std::vector<std::shared_ptr<WsClientSession>>& targets) {
      if (targets.empty() || !encoder || activeProfile.empty()) return;
      CodecId cid = CodecId::H264;
      bool hw = false;
      parseCodecProfile(activeProfile, cid, hw);
      std::ostringstream oss;
      oss << "{\"type\":\"codec_switch\",\"profile\":\"" << activeProfile
          << "\",\"codec\":\"" << codecIdToString(cid)
          << "\",\"hw\":" << (encoder->isHardware() ? "true" : "false")
          << ",\"width\":" << capture->nativeWidth()
          << ",\"height\":" << capture->nativeHeight()
          << ",\"fps\":" << targetFps << "}";
      auto ctrlPkt = buildCtrlJsonPacket(seqCounter.fetch_add(1), oss.str());
      for (auto& c : targets) c->sendBinary(ctrlPkt);
    };

    if (switchNeeded && !targetProfile.empty()) {
      CodecId cid = CodecId::H264;
      bool hw = false;
      parseCodecProfile(targetProfile, cid, hw);
      std::string encErr;
      auto nextEnc = createVideoEncoder(targetProfile, encErr);
      if (!nextEnc || !nextEnc->init(cid, capture->nativeWidth(), capture->nativeHeight(), targetFps, liveBitrateKbps, encErr)) {
        std::cerr << "[dsh-hostscreen] encoder init failed profile=" << targetProfile
                  << " err=" << encErr << "\n";
        {
          std::lock_guard<std::mutex> lock(stateMu);
          breaker.recordEncodeError(targetProfile, nowMs(), true);
          forcedProfile.clear();
          needRecomputeCodec = true;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(150));
        continue;
      }
      encoder = std::move(nextEnc);
      activeProfile = targetProfile;
      needKf = true;
      sendCodecSwitch(clients);
      {
        std::lock_guard<std::mutex> lock(stateMu);
        for (auto& [cid2, meta] : clientMetas) meta.sentCodecSwitch = true;
      }
    } else if (!needSwitchClients.empty()) {
      sendCodecSwitch(needSwitchClients);
    }

    if (!encoder || !anyUnpaused) {
      std::this_thread::sleep_for(std::chrono::milliseconds(anyUnpaused ? 20 : 40));
      continue;
    }

    CursorSnapshot cursor;
    bool frameChanged = false;
    uint32_t pollBudgetMs = needKf ? 0 : static_cast<uint32_t>(std::max(10, 1000 / targetFps));
    if (!capture->grab(rawFrame, cursor, frameChanged, pollBudgetMs)) {
#ifdef _WIN32
      // DXGI returns ACCESS_LOST after lock screen / resolution change; rebuild the session.
      static uint64_t lastCaptureReinitMs = 0;
      const uint64_t tRetry = nowMs();
      if (tRetry - lastCaptureReinitMs >= 1500) {
        lastCaptureReinitMs = tRetry;
        std::string reinitErr;
        if (!capture->init(reinitErr)) {
          std::this_thread::sleep_for(std::chrono::milliseconds(200));
        }
      }
#endif
      std::this_thread::sleep_for(std::chrono::milliseconds(20));
      continue;
    }
    if (frameChanged && !rawFrame.data.empty()) {
      cachedFrame = rawFrame;
    } else if (needKf && rawFrame.data.empty() && !cachedFrame.data.empty()) {
      rawFrame = cachedFrame;
    }

    if (cursor.shapeChanged && !cursor.rgba.empty()) {
      auto pkt = buildCursorShapePacket(
          seqCounter.fetch_add(1),
          cursor.cursorId,
          cursor.width,
          cursor.height,
          cursor.hotspotX,
          cursor.hotspotY,
          cursor.rgba.data(),
          cursor.rgba.size());
      {
        std::lock_guard<std::mutex> lock(stateMu);
        lastCursorShapePkt = pkt;
      }
      for (auto& c : clients) c->sendBinary(pkt);
    }
    if (cursor.posChanged) {
      auto pkt = buildCursorPosPacket(seqCounter.fetch_add(1), cursor.normX, cursor.normY, cursor.visible);
      {
        std::lock_guard<std::mutex> lock(stateMu);
        lastCursorPosPkt = pkt;
      }
      for (auto& c : clients) c->sendBinary(pkt);
    }

    // Zero encode when static (unless a new client requested a keyframe)
    if (!frameChanged && !needKf) {
      continue;
    }
    if (rawFrame.data.empty()) continue;

    int yStride = 0, uStride = 0, vStride = 0;
    if (!converter.convert(rawFrame, yStride, uStride, vStride)) continue;

    auto encStart = std::chrono::steady_clock::now();
    EncodedPacket epkt;
    std::string encErr;
    uint32_t pts = static_cast<uint32_t>(nowMs());
    bool ok = encoder->encodeI420(
        converter.yPlane.data(),
        converter.uPlane.data(),
        converter.vPlane.data(),
        yStride,
        uStride,
        vStride,
        pts,
        needKf,
        epkt,
        encErr);
    double encMs = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - encStart).count();

    if (!ok) {
      std::cerr << "[dsh-hostscreen] encode failed profile=" << activeProfile
                << " err=" << encErr << "\n";
      std::lock_guard<std::mutex> lock(stateMu);
      if (breaker.recordEncodeError(activeProfile, nowMs(), false)) {
        encoder.reset();
        activeProfile.clear();
        needRecomputeCodec = true;
      }
      continue;
    }
    if (epkt.data.empty()) continue;

    auto binPkt = buildVideoFramePacket(
        seqCounter.fetch_add(1),
        epkt.codec,
        epkt.isKeyframe,
        epkt.hasConfig,
        pts,
        epkt.data.data(),
        epkt.data.size());
    bool anyDrop = false;
    for (auto& c : activeClients) {
      if (!c->sendBinary(binPkt, true)) anyDrop = true;
    }

    if (anyDrop) {
      liveBitrateKbps = std::max(800, liveBitrateKbps * 4 / 5);
      if (encoder) encoder->reconfigureBitrate(liveBitrateKbps);
      std::lock_guard<std::mutex> lock(stateMu);
      forceKeyframeNext = true;
    } else if (liveBitrateKbps < bitrateKbps) {
      const uint64_t tRecover = nowMs();
      if (tRecover - lastBitrateRecoverMs >= 2000) {
        lastBitrateRecoverMs = tRecover;
        liveBitrateKbps = std::min(bitrateKbps, liveBitrateKbps + std::max(200, bitrateKbps / 10));
        if (encoder) encoder->reconfigureBitrate(liveBitrateKbps);
      }
    }

    std::string tripReason;
    {
      std::lock_guard<std::mutex> lock(stateMu);
      // 发送拥塞走码率回退，不再把丢帧当成编码档故障去熔断切编码。
      if (breaker.recordFrameEncode(activeProfile, encMs, 1000.0 / targetFps, false, nowMs(), tripReason)) {
        encoder.reset();
        activeProfile.clear();
        needRecomputeCodec = true;
      }
    }
  }

  server.stop();
  return 0;
}
