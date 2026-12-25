#pragma once

#include "capture.hpp"

#include <chrono>
#include <cstring>
#include <thread>

namespace dsh::hostscreen {

/**
 * Deterministic synthetic capture backend used for unit tests, codec benchmarks,
 * and headless CI runs where no X11/DXGI/ScreenCaptureKit display is attached.
 */
class SyntheticCapture : public IScreenCapture {
 public:
  SyntheticCapture(int width = 1280, int height = 720, bool emitStaticPause = false)
      : w_(width), h_(height), emitStaticPause_(emitStaticPause) {}

  bool init(std::string& /*errOut*/) override {
    frameBuf_.resize(static_cast<size_t>(w_) * h_ * 4);
    return true;
  }

  int nativeWidth() const override { return w_; }
  int nativeHeight() const override { return h_; }

  bool grab(
      RawFrameBGRA& frameOut,
      CursorSnapshot& cursorOut,
      bool& frameChangedOut,
      uint32_t timeoutMs) override {
    if (tick_ > 0) {
      std::this_thread::sleep_for(std::chrono::milliseconds(timeoutMs > 0 ? std::min<uint32_t>(timeoutMs, 33) : 16));
    }
    tick_ += 1;

    if (emitStaticPause_ && (tick_ % 5 != 1)) {
      frameChangedOut = false;
      cursorOut = CursorSnapshot{};
      return true;
    }

    // Draw crisp synthetic gradient + moving rectangle so encoders produce realistic deltas
    const int bx = (tick_ * 17) % std::max(1, w_ - 120);
    const int by = (tick_ * 11) % std::max(1, h_ - 80);
    for (int y = 0; y < h_; ++y) {
      uint8_t* row = frameBuf_.data() + static_cast<size_t>(y) * w_ * 4;
      for (int x = 0; x < w_; ++x) {
        bool inBox = (x >= bx && x < bx + 120 && y >= by && y < by + 80);
        row[x * 4 + 0] = inBox ? 245 : static_cast<uint8_t>((x * 255) / std::max(1, w_));
        row[x * 4 + 1] = inBox ? 160 : static_cast<uint8_t>((y * 255) / std::max(1, h_));
        row[x * 4 + 2] = inBox ? 64 : static_cast<uint8_t>((tick_ * 13) & 0xff);
        row[x * 4 + 3] = 255;
      }
    }

    frameOut.width = w_;
    frameOut.height = h_;
    frameOut.stride = w_ * 4;
    frameOut.data = frameBuf_;
    frameChangedOut = true;

    cursorOut.visible = true;
    cursorOut.normX = static_cast<float>(bx + 60) / static_cast<float>(w_);
    cursorOut.normY = static_cast<float>(by + 40) / static_cast<float>(h_);
    cursorOut.posChanged = true;
    if (tick_ == 1) {
      cursorOut.shapeChanged = true;
      cursorOut.cursorId = 0x123456789abcdef0ULL;
      cursorOut.width = 16;
      cursorOut.height = 16;
      cursorOut.hotspotX = 1;
      cursorOut.hotspotY = 1;
      cursorOut.rgba.assign(16 * 16 * 4, 255);
    }
    return true;
  }

  bool injectInput(const InputCommand& cmd, std::string& /*errOut*/) override {
    lastInput = cmd;
    inputCount += 1;
    return true;
  }

  std::string backendName() const override { return "synthetic"; }

  InputCommand lastInput;
  int inputCount = 0;

 private:
  int w_;
  int h_;
  bool emitStaticPause_;
  int tick_ = 0;
  std::vector<uint8_t> frameBuf_;
};

} // namespace dsh::hostscreen
