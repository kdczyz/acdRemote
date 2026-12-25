#pragma once

#include "../common/capture.hpp"

#include <cstdint>
#include <string>
#include <vector>

namespace dsh::hostscreen {

class X11ScreenCapture : public IScreenCapture {
 public:
  explicit X11ScreenCapture(std::string displayName = "");
  ~X11ScreenCapture() override;

  bool init(std::string& errOut) override;
  int nativeWidth() const override { return width_; }
  int nativeHeight() const override { return height_; }
  bool grab(
      RawFrameBGRA& frameOut,
      CursorSnapshot& cursorOut,
      bool& frameChangedOut,
      uint32_t timeoutMs) override;
  bool injectInput(const InputCommand& cmd, std::string& errOut) override;
  std::string backendName() const override { return hasDamage_ ? "x11-xdamage-shm" : "x11-shm"; }

 private:
  struct Impl;
  Impl* impl_ = nullptr;
  std::string displayName_;
  int width_ = 0;
  int height_ = 0;
  bool hasDamage_ = false;
  std::vector<uint8_t> prevFrame_;
  int lastCursorX_ = -1;
  int lastCursorY_ = -1;
  unsigned long lastCursorSerial_ = 0;
};

} // namespace dsh::hostscreen
