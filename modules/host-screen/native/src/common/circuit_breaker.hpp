#pragma once

#include <algorithm>
#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <vector>

namespace dsh::hostscreen {

enum class BreakerState {
  Closed,
  Open,
  HalfOpen,
};

inline std::string breakerStateToString(BreakerState s) {
  switch (s) {
    case BreakerState::Closed: return "closed";
    case BreakerState::Open: return "open";
    case BreakerState::HalfOpen: return "half_open";
  }
  return "closed";
}

struct CodecBreakerEntry {
  std::string profile; // e.g. "h265_hw", "h264_hw", "vp9_hw", "h264_sw", "vp8_sw", "vp9_sw", "h265_sw"
  BreakerState state = BreakerState::Closed;
  int tripCount = 0;
  int consecutiveTimeouts = 0;
  int consecutiveErrors = 0;
  int consecutiveDrops = 0;
  bool permanentDecodeUnsupported = false;
  uint64_t cooldownUntilMs = 0;
  uint64_t halfOpenStartedMs = 0;
  std::string lastTripReason;
};

/**
 * Per-codec circuit breaker + capability negotiation + quality-preserving ABR.
 *
 * Priority order (hardware first, efficiency over bandwidth):
 *   h265_hw > h264_hw > vp9_hw > vp8_hw > h264_sw > vp8_sw > vp9_sw > h265_sw
 */
class CodecCircuitBreaker {
 public:
  static inline const std::vector<std::string> kDefaultPriority = {
      "h265_hw",
      "h264_hw",
      "vp9_hw",
      "vp8_hw",
      "h264_sw",
      "vp8_sw",
      "vp9_sw",
      "h265_sw",
  };

  explicit CodecCircuitBreaker(std::vector<std::string> serverProfiles)
      : serverProfiles_(std::move(serverProfiles)) {
    for (const auto& p : kDefaultPriority) {
      entries_[p] = CodecBreakerEntry{p};
    }
    for (const auto& p : serverProfiles_) {
      if (entries_.find(p) == entries_.end()) {
        entries_[p] = CodecBreakerEntry{p};
      }
    }
  }

  std::vector<std::string> intersectCandidates(
      const std::vector<std::vector<std::string>>& clientCapabilities,
      uint64_t nowMs) const {
    std::vector<std::string> out;
    for (const auto& p : kDefaultPriority) {
      if (std::find(serverProfiles_.begin(), serverProfiles_.end(), p) == serverProfiles_.end()) {
        continue;
      }
      bool allClientsSupport = true;
      for (const auto& clientCaps : clientCapabilities) {
        if (std::find(clientCaps.begin(), clientCaps.end(), p) == clientCaps.end()) {
          allClientsSupport = false;
          break;
        }
      }
      if (!allClientsSupport) continue;
      auto it = entries_.find(p);
      if (it == entries_.end()) continue;
      if (it->second.permanentDecodeUnsupported) continue;
      if (it->second.state == BreakerState::Open && nowMs < it->second.cooldownUntilMs) {
        continue;
      }
      out.push_back(p);
    }
    return out;
  }

  std::optional<std::string> selectActiveCodec(
      const std::vector<std::vector<std::string>>& clientCapabilities,
      uint64_t nowMs) {
    auto candidates = intersectCandidates(clientCapabilities, nowMs);
    if (candidates.empty()) {
      // Fallback: ignore cooldowns (except permanent decode errors) if everything is tripped
      for (const auto& p : kDefaultPriority) {
        if (std::find(serverProfiles_.begin(), serverProfiles_.end(), p) == serverProfiles_.end()) continue;
        bool allClientsSupport = true;
        for (const auto& clientCaps : clientCapabilities) {
          if (std::find(clientCaps.begin(), clientCaps.end(), p) == clientCaps.end()) {
            allClientsSupport = false;
            break;
          }
        }
        if (!allClientsSupport) continue;
        auto& e = entries_[p];
        if (!e.permanentDecodeUnsupported) {
          e.state = BreakerState::HalfOpen;
          e.halfOpenStartedMs = nowMs;
          activeProfile_ = p;
          return p;
        }
      }
      return std::nullopt;
    }

    const std::string& best = candidates.front();
    auto& e = entries_[best];
    if (e.state == BreakerState::Open && nowMs >= e.cooldownUntilMs) {
      e.state = BreakerState::HalfOpen;
      e.halfOpenStartedMs = nowMs;
      e.consecutiveErrors = 0;
      e.consecutiveTimeouts = 0;
      e.consecutiveDrops = 0;
    }
    activeProfile_ = best;
    return best;
  }

  const std::string& activeProfile() const { return activeProfile_; }

  bool recordFrameEncode(
      const std::string& profile,
      double encodeMs,
      double budgetMs,
      bool queueDropped,
      uint64_t nowMs,
      std::string& tripReasonOut) {
    auto it = entries_.find(profile);
    if (it == entries_.end()) return false;
    auto& e = it->second;
    e.consecutiveErrors = 0;

    if (encodeMs > budgetMs * 1.8) {
      e.consecutiveTimeouts += 1;
    } else {
      e.consecutiveTimeouts = 0;
    }

    if (queueDropped) {
      e.consecutiveDrops += 1;
    } else {
      e.consecutiveDrops = std::max(0, e.consecutiveDrops - 1);
    }

    if (e.consecutiveTimeouts >= 10) {
      tripReasonOut = "encode_timeout";
      trip(profile, tripReasonOut, nowMs, false);
      return true;
    }
    if (e.consecutiveDrops >= 18) {
      tripReasonOut = "queue_drop_overflow";
      trip(profile, tripReasonOut, nowMs, false);
      return true;
    }

    if (e.state == BreakerState::HalfOpen && nowMs >= e.halfOpenStartedMs + 5000ULL) {
      e.state = BreakerState::Closed;
      e.tripCount = 0;
      e.cooldownUntilMs = 0;
    }
    return false;
  }

  bool recordEncodeError(const std::string& profile, uint64_t nowMs, bool immediate) {
    auto it = entries_.find(profile);
    if (it == entries_.end()) return false;
    auto& e = it->second;
    e.consecutiveErrors += 1;
    if (immediate || e.consecutiveErrors >= 3) {
      trip(profile, immediate ? "encoder_init_failed" : "encoder_runtime_error", nowMs, false);
      return true;
    }
    return false;
  }

  void recordClientDecodeError(const std::string& profile, uint64_t nowMs, bool unsupported) {
    trip(profile, unsupported ? "client_decode_unsupported" : "client_decode_error", nowMs, unsupported);
  }

  void trip(const std::string& profile, const std::string& reason, uint64_t nowMs, bool permanent) {
    auto& e = entries_[profile];
    e.tripCount += 1;
    e.lastTripReason = reason;
    e.consecutiveErrors = 0;
    e.consecutiveTimeouts = 0;
    e.consecutiveDrops = 0;
    if (permanent) {
      e.permanentDecodeUnsupported = true;
      e.state = BreakerState::Open;
      e.cooldownUntilMs = UINT64_MAX;
      return;
    }
    e.state = BreakerState::Open;
    uint64_t shift = static_cast<uint64_t>(std::min(4, std::max(0, e.tripCount - 1)));
    uint64_t cooldownMs = std::min<uint64_t>(300000ULL, 15000ULL << shift);
    e.cooldownUntilMs = nowMs + cooldownMs;
  }

  void resetAll() {
    for (auto& [k, e] : entries_) {
      e.state = BreakerState::Closed;
      e.tripCount = 0;
      e.consecutiveErrors = 0;
      e.consecutiveTimeouts = 0;
      e.consecutiveDrops = 0;
      e.permanentDecodeUnsupported = false;
      e.cooldownUntilMs = 0;
      e.lastTripReason.clear();
    }
  }

  const std::map<std::string, CodecBreakerEntry>& entries() const { return entries_; }

 private:
  std::vector<std::string> serverProfiles_;
  std::map<std::string, CodecBreakerEntry> entries_;
  std::string activeProfile_;
};

} // namespace dsh::hostscreen
