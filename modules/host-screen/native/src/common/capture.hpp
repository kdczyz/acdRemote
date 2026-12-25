#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace dsh::hostscreen {

struct RawFrameBGRA {
  int width = 0;
  int height = 0;
  int stride = 0;
  std::vector<uint8_t> data;
};

struct CursorSnapshot {
  bool posChanged = false;
  bool shapeChanged = false;
  bool visible = true;
  float normX = 0.5f;
  float normY = 0.5f;
  uint64_t cursorId = 0;
  uint16_t width = 0;
  uint16_t height = 0;
  int16_t hotspotX = 0;
  int16_t hotspotY = 0;
  std::vector<uint8_t> rgba;
};

struct InputCommand {
  std::string kind; // "move", "down", "up", "click", "wheel", "key", "type"
  double normX = 0.0;
  double normY = 0.0;
  int button = 1; // 1=left, 2=middle, 3=right
  bool doubleClick = false;
  int deltaX = 0;
  int deltaY = 0;
  std::string combo;
  std::string text;
};

class IScreenCapture {
 public:
  virtual ~IScreenCapture() = default;
  virtual bool init(std::string& errOut) = 0;
  virtual int nativeWidth() const = 0;
  virtual int nativeHeight() const = 0;
  virtual bool grab(
      RawFrameBGRA& frameOut,
      CursorSnapshot& cursorOut,
      bool& frameChangedOut,
      uint32_t timeoutMs) = 0;
  virtual bool injectInput(const InputCommand& cmd, std::string& errOut) = 0;
  virtual std::string backendName() const = 0;
};

} // namespace dsh::hostscreen
