#pragma once

#include "protocol.hpp"

#include <cstdint>
#include <memory>
#include <string>
#include <vector>

namespace dsh::hostscreen {

struct EncodedPacket {
  CodecId codec = CodecId::H264;
  bool isKeyframe = false;
  bool hasConfig = false;
  std::vector<uint8_t> data;
  std::vector<uint8_t> configData; // SPS/PPS/VPS if separated
};

class IVideoEncoder {
 public:
  virtual ~IVideoEncoder() = default;
  virtual bool init(
      CodecId codec,
      int width,
      int height,
      int fps,
      int bitrateKbps,
      std::string& errOut) = 0;
  virtual bool encodeI420(
      const uint8_t* y,
      const uint8_t* u,
      const uint8_t* v,
      int yStride,
      int uStride,
      int vStride,
      uint32_t ptsMs,
      bool forceKeyframe,
      EncodedPacket& out,
      std::string& errOut) = 0;
  virtual void reconfigureBitrate(int bitrateKbps) = 0;
  virtual bool isHardware() const = 0;
  virtual std::string profileName() const = 0;
};

std::vector<std::string> probeAvailableEncoderProfiles();
std::unique_ptr<IVideoEncoder> createVideoEncoder(const std::string& profile, std::string& errOut);

} // namespace dsh::hostscreen
