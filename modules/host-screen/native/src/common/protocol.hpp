#pragma once

#include <array>
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

namespace dsh::hostscreen {

enum class CodecId : uint8_t {
  H264 = 1,
  H265 = 2,
  VP8 = 3,
  VP9 = 4,
};

enum class MsgType : uint8_t {
  VideoFrame = 0x01,
  CursorShape = 0x02,
  CursorPos = 0x03,
  CtrlJson = 0x10,
};

inline constexpr uint8_t kDshvMagic[4] = {'D', 'S', 'H', 'V'};
inline constexpr uint8_t kDshvVersion = 1;
inline constexpr uint16_t kVideoFlagKeyframe = 1u << 0;
inline constexpr uint16_t kVideoFlagHasConfig = 1u << 1;

inline std::string codecIdToString(CodecId id) {
  switch (id) {
    case CodecId::H264: return "h264";
    case CodecId::H265: return "h265";
    case CodecId::VP8: return "vp8";
    case CodecId::VP9: return "vp9";
  }
  return "h264";
}

inline bool parseCodecProfile(const std::string& profile, CodecId& codecOut, bool& hwOut) {
  if (profile == "h265_hw") { codecOut = CodecId::H265; hwOut = true; return true; }
  if (profile == "h265_sw" || profile == "h265" || profile == "hevc") { codecOut = CodecId::H265; hwOut = false; return true; }
  if (profile == "h264_hw") { codecOut = CodecId::H264; hwOut = true; return true; }
  if (profile == "h264_sw" || profile == "h264" || profile == "avc") { codecOut = CodecId::H264; hwOut = false; return true; }
  if (profile == "vp9_hw") { codecOut = CodecId::VP9; hwOut = true; return true; }
  if (profile == "vp9_sw" || profile == "vp9") { codecOut = CodecId::VP9; hwOut = false; return true; }
  if (profile == "vp8_hw") { codecOut = CodecId::VP8; hwOut = true; return true; }
  if (profile == "vp8_sw" || profile == "vp8") { codecOut = CodecId::VP8; hwOut = false; return true; }
  return false;
}

inline void writeU16LE(uint8_t* dst, uint16_t v) {
  dst[0] = static_cast<uint8_t>(v & 0xffu);
  dst[1] = static_cast<uint8_t>((v >> 8) & 0xffu);
}

inline void writeU32LE(uint8_t* dst, uint32_t v) {
  dst[0] = static_cast<uint8_t>(v & 0xffu);
  dst[1] = static_cast<uint8_t>((v >> 8) & 0xffu);
  dst[2] = static_cast<uint8_t>((v >> 16) & 0xffu);
  dst[3] = static_cast<uint8_t>((v >> 24) & 0xffu);
}

inline void writeU64LE(uint8_t* dst, uint64_t v) {
  for (int i = 0; i < 8; ++i) dst[i] = static_cast<uint8_t>((v >> (i * 8)) & 0xffu);
}

inline void writeF32LE(uint8_t* dst, float v) {
  uint32_t raw = 0;
  static_assert(sizeof(float) == sizeof(uint32_t));
  std::memcpy(&raw, &v, sizeof(raw));
  writeU32LE(dst, raw);
}

inline uint16_t readU16LE(const uint8_t* src) {
  return static_cast<uint16_t>(src[0]) | (static_cast<uint16_t>(src[1]) << 8);
}

inline uint32_t readU32LE(const uint8_t* src) {
  return static_cast<uint32_t>(src[0]) |
         (static_cast<uint32_t>(src[1]) << 8) |
         (static_cast<uint32_t>(src[2]) << 16) |
         (static_cast<uint32_t>(src[3]) << 24);
}

/**
 * Builds a 16-byte DSHV packet header followed by payload bytes.
 * Layout: [4B "DSHV"][1B ver=1][1B type][2B flags LE][4B seq LE][4B payloadLen LE][payload]
 */
inline std::vector<uint8_t> buildDshvPacket(
    MsgType type,
    uint16_t flags,
    uint32_t seq,
    const uint8_t* payload,
    size_t payloadLen) {
  std::vector<uint8_t> pkt(16 + payloadLen);
  std::memcpy(pkt.data(), kDshvMagic, 4);
  pkt[4] = kDshvVersion;
  pkt[5] = static_cast<uint8_t>(type);
  writeU16LE(pkt.data() + 6, flags);
  writeU32LE(pkt.data() + 8, seq);
  writeU32LE(pkt.data() + 12, static_cast<uint32_t>(payloadLen));
  if (payloadLen > 0 && payload != nullptr) {
    std::memcpy(pkt.data() + 16, payload, payloadLen);
  }
  return pkt;
}

inline std::vector<uint8_t> buildVideoFramePacket(
    uint32_t seq,
    CodecId codec,
    bool isKeyframe,
    bool hasConfig,
    uint32_t ptsMs,
    const uint8_t* encoded,
    size_t encodedLen) {
  std::vector<uint8_t> pkt(16 + 8 + encodedLen);
  std::memcpy(pkt.data(), kDshvMagic, 4);
  pkt[4] = kDshvVersion;
  pkt[5] = static_cast<uint8_t>(MsgType::VideoFrame);
  uint16_t hdrFlags = (isKeyframe ? kVideoFlagKeyframe : 0u) | (hasConfig ? kVideoFlagHasConfig : 0u);
  writeU16LE(pkt.data() + 6, hdrFlags);
  writeU32LE(pkt.data() + 8, seq);
  writeU32LE(pkt.data() + 12, static_cast<uint32_t>(8 + encodedLen));
  pkt[16] = static_cast<uint8_t>(codec);
  pkt[17] = static_cast<uint8_t>(hdrFlags & 0xffu);
  pkt[18] = 0;
  pkt[19] = 0;
  writeU32LE(pkt.data() + 20, ptsMs);
  if (encodedLen > 0 && encoded != nullptr) {
    std::memcpy(pkt.data() + 24, encoded, encodedLen);
  }
  return pkt;
}

inline std::vector<uint8_t> buildCursorPosPacket(
    uint32_t seq,
    float normX,
    float normY,
    bool visible) {
  uint8_t body[16]{};
  writeF32LE(body + 0, normX);
  writeF32LE(body + 4, normY);
  writeU32LE(body + 8, seq);
  body[12] = visible ? 1 : 0;
  return buildDshvPacket(MsgType::CursorPos, 0, seq, body, sizeof(body));
}

inline std::vector<uint8_t> buildCursorShapePacket(
    uint32_t seq,
    uint64_t cursorId,
    uint16_t width,
    uint16_t height,
    int16_t hotspotX,
    int16_t hotspotY,
    const uint8_t* rgba,
    size_t rgbaLen) {
  // CursorShape subheader (20 bytes):
  // [8B cursorId LE][2B w LE][2B h LE][2B hx LE][2B hy LE][1B fmt(0=rgba8)][3B reserved]
  std::vector<uint8_t> body(20 + rgbaLen);
  writeU64LE(body.data() + 0, cursorId);
  writeU16LE(body.data() + 8, width);
  writeU16LE(body.data() + 10, height);
  writeU16LE(body.data() + 12, static_cast<uint16_t>(hotspotX));
  writeU16LE(body.data() + 14, static_cast<uint16_t>(hotspotY));
  body[16] = 0; // rgba8
  if (rgbaLen > 0 && rgba != nullptr) {
    std::memcpy(body.data() + 20, rgba, rgbaLen);
  }
  return buildDshvPacket(MsgType::CursorShape, 0, seq, body.data(), body.size());
}

inline std::vector<uint8_t> buildCtrlJsonPacket(uint32_t seq, const std::string& json) {
  return buildDshvPacket(
      MsgType::CtrlJson,
      0,
      seq,
      reinterpret_cast<const uint8_t*>(json.data()),
      json.size());
}

} // namespace dsh::hostscreen
