#pragma once

#include "../common/capture.hpp"

#include <cstdint>
#include <string>
#include <vector>

namespace dsh::hostscreen {

class DxgiScreenCapture : public IScreenCapture {
 public:
  DxgiScreenCapture();
  ~DxgiScreenCapture() override;

  bool init(std::string& errOut) override;
  int nativeWidth() const override { return width_; }
  int nativeHeight() const override { return height_; }
  bool grab(
      RawFrameBGRA& frameOut,
      CursorSnapshot& cursorOut,
      bool& frameChangedOut,
      uint32_t timeoutMs) override;
  bool injectInput(const InputCommand& cmd, std::string& errOut) override;
  std::string backendName() const override { return "windows-dxgi"; }

 private:
  struct Impl;
  Impl* impl_ = nullptr;
  int width_ = 0;
  int height_ = 0;
};

} // namespace dsh::hostscreen
