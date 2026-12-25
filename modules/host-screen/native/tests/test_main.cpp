#include "../src/common/circuit_breaker.hpp"
#include "../src/common/encoder.hpp"
#include "../src/common/protocol.hpp"
#include "../src/common/synthetic_capture.hpp"

#include <cstdlib>
#include <cstring>
#include <iostream>
#include <vector>

using namespace dsh::hostscreen;

#define CHECK(cond)                                                               \
  do {                                                                            \
    if (!(cond)) {                                                                \
      std::cerr << "CHECK FAILED at " << __FILE__ << ":" << __LINE__ << ": "      \
                << #cond << "\n";                                                 \
      std::exit(1);                                                               \
    }                                                                             \
  } while (0)

namespace {

void testDshvFraming() {
  std::vector<uint8_t> payload = {0x00, 0x00, 0x00, 0x01, 0x67, 0x42};
  auto pkt = buildVideoFramePacket(42, CodecId::H265, true, true, 12345, payload.data(), payload.size());
  CHECK(pkt.size() == 16 + 8 + payload.size());
  CHECK(std::memcmp(pkt.data(), "DSHV", 4) == 0);
  CHECK(pkt[4] == 1);
  CHECK(pkt[5] == static_cast<uint8_t>(MsgType::VideoFrame));
  CHECK(readU16LE(pkt.data() + 6) == (kVideoFlagKeyframe | kVideoFlagHasConfig));
  CHECK(readU32LE(pkt.data() + 8) == 42);
  CHECK(readU32LE(pkt.data() + 12) == 8 + payload.size());
  CHECK(pkt[16] == static_cast<uint8_t>(CodecId::H265));
  CHECK(readU32LE(pkt.data() + 20) == 12345);
  CHECK(std::memcmp(pkt.data() + 24, payload.data(), payload.size()) == 0);

  auto cpos = buildCursorPosPacket(7, 0.25f, 0.75f, true);
  CHECK(cpos.size() == 32);
  CHECK(cpos[5] == static_cast<uint8_t>(MsgType::CursorPos));
  CHECK(cpos[16 + 12] == 1);

  std::vector<uint8_t> rgba(16 * 16 * 4, 0xaa);
  auto cshape = buildCursorShapePacket(8, 0x9988776655443322ULL, 16, 16, 3, 4, rgba.data(), rgba.size());
  CHECK(cshape.size() == 16 + 20 + rgba.size());
  CHECK(cshape[5] == static_cast<uint8_t>(MsgType::CursorShape));
  std::cout << "[PASS] testDshvFraming\n";
}

void testCircuitBreakerAndNegotiation() {
  CodecCircuitBreaker cb({"h265_hw", "h264_hw", "h264_sw", "vp8_sw", "vp9_sw", "h265_sw"});

  std::vector<std::vector<std::string>> clients1 = {
      {"h265_hw", "h264_hw", "vp9_hw", "h264_sw", "vp8_sw"},
      {"h264_hw", "vp9_hw", "h264_sw", "vp8_sw"},
  };
  auto picked = cb.selectActiveCodec(clients1, 1000);
  CHECK(picked.has_value());
  CHECK(*picked == "h264_hw");

  std::string reason;
  bool tripped = false;
  for (int i = 0; i < 10; ++i) {
    tripped = cb.recordFrameEncode("h264_hw", 80.0, 33.3, false, 2000 + i * 33, reason);
  }
  CHECK(tripped);
  CHECK(reason == "encode_timeout");
  auto picked2 = cb.selectActiveCodec(clients1, 3000);
  CHECK(picked2.has_value());
  CHECK(*picked2 == "h264_sw");

  cb.recordClientDecodeError("h264_sw", 3500, true);
  auto picked3 = cb.selectActiveCodec(clients1, 3600);
  CHECK(picked3.has_value());
  CHECK(*picked3 == "vp8_sw");

  auto picked4 = cb.selectActiveCodec(clients1, 20000);
  CHECK(picked4.has_value());
  CHECK(*picked4 == "h264_hw");
  CHECK(cb.entries().at("h264_hw").state == BreakerState::HalfOpen);
  cb.recordFrameEncode("h264_hw", 5.0, 33.3, false, 26000, reason);
  CHECK(cb.entries().at("h264_hw").state == BreakerState::Closed);

  std::cout << "[PASS] testCircuitBreakerAndNegotiation\n";
}

void testFourCodecsEncode() {
  const int w = 320, h = 180;
  std::vector<uint8_t> y(w * h, 128);
  std::vector<uint8_t> u((w / 2) * (h / 2), 110);
  std::vector<uint8_t> v((w / 2) * (h / 2), 140);

  for (const char* prof : {"h264_sw", "h265_sw", "vp8_sw", "vp9_sw"}) {
    std::string err;
    auto enc = createVideoEncoder(prof, err);
    CHECK(enc != nullptr);
    CodecId cid = CodecId::H264;
    bool hw = false;
    bool parsed = parseCodecProfile(prof, cid, hw);
    CHECK(parsed);
    bool ok = enc->init(cid, w, h, 30, 1200, err);
    if (!ok) {
      std::cerr << "init failed for " << prof << ": " << err << "\n";
    }
    CHECK(ok);
    EncodedPacket pkt;
    ok = enc->encodeI420(y.data(), u.data(), v.data(), w, w / 2, w / 2, 0, true, pkt, err);
    if (!ok) {
      std::cerr << "encode failed for " << prof << ": " << err << "\n";
    }
    CHECK(ok);
    CHECK(!pkt.data.empty());
    CHECK(pkt.isKeyframe);
    std::cout << "[PASS] encode keyframe " << prof << " bytes=" << pkt.data.size() << "\n";
  }
}

} // namespace

int main() {
  testDshvFraming();
  testCircuitBreakerAndNegotiation();
  testFourCodecsEncode();
  std::cout << "ALL NATIVE TESTS PASSED\n";
  return 0;
}
