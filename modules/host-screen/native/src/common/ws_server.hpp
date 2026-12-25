#pragma once

#include <atomic>
#include <cstdint>
#include <cstring>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#pragma comment(lib, "ws2_32.lib")
using SocketFd = SOCKET;
inline constexpr SocketFd kInvalidSocket = INVALID_SOCKET;
#else
#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>
using SocketFd = int;
inline constexpr SocketFd kInvalidSocket = -1;
#endif

namespace dsh::hostscreen {

namespace detail {

inline void closeSocket(SocketFd s) {
  if (s == kInvalidSocket) return;
#ifdef _WIN32
  closesocket(s);
#else
  close(s);
#endif
}

inline bool socketWritable(SocketFd s) {
#ifdef _WIN32
  fd_set w;
  FD_ZERO(&w);
  FD_SET(s, &w);
  timeval tv{0, 0};
  return select(0, nullptr, &w, nullptr, &tv) > 0;
#else
  pollfd pfd{s, POLLOUT, 0};
  return poll(&pfd, 1, 0) > 0;
#endif
}

inline bool sendAll(SocketFd s, const uint8_t* data, size_t len) {
  size_t off = 0;
  while (off < len) {
#ifdef _WIN32
    int n = send(s, reinterpret_cast<const char*>(data + off), static_cast<int>(len - off), 0);
#else
    ssize_t n = send(s, data + off, len - off, MSG_NOSIGNAL);
#endif
    if (n <= 0) return false;
    off += static_cast<size_t>(n);
  }
  return true;
}

inline std::vector<uint8_t> sha1(const std::string& input) {
  uint32_t h0 = 0x67452301u;
  uint32_t h1 = 0xEFCDAB89u;
  uint32_t h2 = 0x98BADCFEu;
  uint32_t h3 = 0x10325476u;
  uint32_t h4 = 0xC3D2E1F0u;

  std::vector<uint8_t> msg(input.begin(), input.end());
  uint64_t bitLen = static_cast<uint64_t>(msg.size()) * 8ULL;
  msg.push_back(0x80);
  while ((msg.size() % 64) != 56) msg.push_back(0);
  for (int i = 7; i >= 0; --i) {
    msg.push_back(static_cast<uint8_t>((bitLen >> (i * 8)) & 0xffu));
  }

  auto rol = [](uint32_t v, int bits) -> uint32_t {
    return (v << bits) | (v >> (32 - bits));
  };

  for (size_t chunk = 0; chunk < msg.size(); chunk += 64) {
    uint32_t w[80]{};
    for (int i = 0; i < 16; ++i) {
      w[i] = (static_cast<uint32_t>(msg[chunk + i * 4 + 0]) << 24) |
             (static_cast<uint32_t>(msg[chunk + i * 4 + 1]) << 16) |
             (static_cast<uint32_t>(msg[chunk + i * 4 + 2]) << 8) |
             (static_cast<uint32_t>(msg[chunk + i * 4 + 3]));
    }
    for (int i = 16; i < 80; ++i) {
      w[i] = rol(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
    }
    uint32_t a = h0, b = h1, c = h2, d = h3, e = h4;
    for (int i = 0; i < 80; ++i) {
      uint32_t f = 0, k = 0;
      if (i < 20) { f = (b & c) | ((~b) & d); k = 0x5A827999u; }
      else if (i < 40) { f = b ^ c ^ d; k = 0x6ED9EBA1u; }
      else if (i < 60) { f = (b & c) | (b & d) | (c & d); k = 0x8F1BBCDCu; }
      else { f = b ^ c ^ d; k = 0xCA62C1D6u; }
      uint32_t temp = rol(a, 5) + f + e + k + w[i];
      e = d; d = c; c = rol(b, 30); b = a; a = temp;
    }
    h0 += a; h1 += b; h2 += c; h3 += d; h4 += e;
  }

  std::vector<uint8_t> out(20);
  uint32_t hs[5] = {h0, h1, h2, h3, h4};
  for (int i = 0; i < 5; ++i) {
    out[i * 4 + 0] = static_cast<uint8_t>((hs[i] >> 24) & 0xffu);
    out[i * 4 + 1] = static_cast<uint8_t>((hs[i] >> 16) & 0xffu);
    out[i * 4 + 2] = static_cast<uint8_t>((hs[i] >> 8) & 0xffu);
    out[i * 4 + 3] = static_cast<uint8_t>(hs[i] & 0xffu);
  }
  return out;
}

inline std::string base64Encode(const std::vector<uint8_t>& in) {
  static constexpr char kTab[] =
      "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  std::string out;
  out.reserve(((in.size() + 2) / 3) * 4);
  for (size_t i = 0; i < in.size(); i += 3) {
    uint32_t b0 = in[i];
    uint32_t b1 = (i + 1 < in.size()) ? in[i + 1] : 0;
    uint32_t b2 = (i + 2 < in.size()) ? in[i + 2] : 0;
    uint32_t triple = (b0 << 16) | (b1 << 8) | b2;
    out.push_back(kTab[(triple >> 18) & 0x3f]);
    out.push_back(kTab[(triple >> 12) & 0x3f]);
    out.push_back((i + 1 < in.size()) ? kTab[(triple >> 6) & 0x3f] : '=');
    out.push_back((i + 2 < in.size()) ? kTab[triple & 0x3f] : '=');
  }
  return out;
}

inline std::string toLower(std::string s) {
  for (char& c : s) {
    if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
  }
  return s;
}

inline std::string trim(const std::string& s) {
  size_t a = 0;
  while (a < s.size() && (s[a] == ' ' || s[a] == '\t' || s[a] == '\r' || s[a] == '\n')) ++a;
  size_t b = s.size();
  while (b > a && (s[b - 1] == ' ' || s[b - 1] == '\t' || s[b - 1] == '\r' || s[b - 1] == '\n')) --b;
  return s.substr(a, b - a);
}

} // namespace detail

class WsClientSession : public std::enable_shared_from_this<WsClientSession> {
 public:
  uint64_t id = 0;
  explicit WsClientSession(uint64_t sid, SocketFd sock) : id(sid), sock_(sock) {}
  ~WsClientSession() { closeNow(); }

  bool isOpen() const { return open_.load(); }

  bool sendFrame(uint8_t opcode, const uint8_t* data, size_t len, bool dropIfBusy = false) {
    if (!open_.load()) return false;
    std::lock_guard<std::mutex> lock(sendMu_);
    if (!open_.load()) return false;
    if (dropIfBusy && sock_ != kInvalidSocket && !detail::socketWritable(sock_)) {
      return false;
    }
    std::vector<uint8_t> hdr;
    hdr.reserve(10);
    hdr.push_back(static_cast<uint8_t>(0x80u | (opcode & 0x0fu)));
    if (len <= 125) {
      hdr.push_back(static_cast<uint8_t>(len));
    } else if (len <= 65535) {
      hdr.push_back(126);
      hdr.push_back(static_cast<uint8_t>((len >> 8) & 0xffu));
      hdr.push_back(static_cast<uint8_t>(len & 0xffu));
    } else {
      hdr.push_back(127);
      uint64_t l64 = static_cast<uint64_t>(len);
      for (int i = 7; i >= 0; --i) {
        hdr.push_back(static_cast<uint8_t>((l64 >> (i * 8)) & 0xffu));
      }
    }
    if (!detail::sendAll(sock_, hdr.data(), hdr.size())) {
      open_.store(false);
      return false;
    }
    if (len > 0 && !detail::sendAll(sock_, data, len)) {
      open_.store(false);
      return false;
    }
    return true;
  }

  bool sendBinary(const std::vector<uint8_t>& buf, bool dropIfBusy = false) {
    return sendFrame(0x02, buf.data(), buf.size(), dropIfBusy);
  }

  bool sendText(const std::string& s) {
    return sendFrame(0x01, reinterpret_cast<const uint8_t*>(s.data()), s.size());
  }

  void closeNow() {
    if (open_.exchange(false)) {
      std::lock_guard<std::mutex> lock(sendMu_);
      detail::closeSocket(sock_);
      sock_ = kInvalidSocket;
    }
  }

  SocketFd fd() const { return sock_; }

 private:
  SocketFd sock_;
  std::atomic<bool> open_{true};
  std::mutex sendMu_;
};

class LoopbackWsServer {
 public:
  using OnConnect = std::function<void(std::shared_ptr<WsClientSession>)>;
  using OnMessage = std::function<void(std::shared_ptr<WsClientSession>, bool isBinary, const std::vector<uint8_t>&)>;
  using OnDisconnect = std::function<void(uint64_t sessionId)>;
  using OnHttpHealth = std::function<std::string()>;

  LoopbackWsServer() {
#ifdef _WIN32
    WSADATA wsa{};
    WSAStartup(MAKEWORD(2, 2), &wsa);
#endif
  }

  ~LoopbackWsServer() { stop(); }

  void setAuthToken(std::string token) { token_ = std::move(token); }
  void setCallbacks(OnConnect onConn, OnMessage onMsg, OnDisconnect onDisc, OnHttpHealth onHealth) {
    onConnect_ = std::move(onConn);
    onMessage_ = std::move(onMsg);
    onDisconnect_ = std::move(onDisc);
    onHealth_ = std::move(onHealth);
  }

  bool start(const std::string& bindHost, uint16_t port, std::string& errOut) {
    listenFd_ = socket(AF_INET, SOCK_STREAM, 0);
    if (listenFd_ == kInvalidSocket) {
      errOut = "socket() failed";
      return false;
    }
    int opt = 1;
    setsockopt(listenFd_, SOL_SOCKET, SO_REUSEADDR, reinterpret_cast<const char*>(&opt), sizeof(opt));

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    if (inet_pton(AF_INET, bindHost.c_str(), &addr.sin_addr) != 1) {
      inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr);
    }

    if (bind(listenFd_, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) {
      errOut = "bind() failed";
      detail::closeSocket(listenFd_);
      listenFd_ = kInvalidSocket;
      return false;
    }
    if (listen(listenFd_, 16) != 0) {
      errOut = "listen() failed";
      detail::closeSocket(listenFd_);
      listenFd_ = kInvalidSocket;
      return false;
    }
    running_.store(true);
    acceptThread_ = std::thread([this]() { acceptLoop(); });
    return true;
  }

  void stop() {
    running_.store(false);
    if (listenFd_ != kInvalidSocket) {
      detail::closeSocket(listenFd_);
      listenFd_ = kInvalidSocket;
    }
    if (acceptThread_.joinable()) acceptThread_.join();
    std::vector<std::shared_ptr<WsClientSession>> copy;
    {
      std::lock_guard<std::mutex> lock(clientsMu_);
      copy = clients_;
      clients_.clear();
    }
    for (auto& c : copy) c->closeNow();
    for (auto& t : clientThreads_) {
      if (t.joinable()) t.join();
    }
    clientThreads_.clear();
  }

  std::vector<std::shared_ptr<WsClientSession>> snapshotClients() {
    std::lock_guard<std::mutex> lock(clientsMu_);
    return clients_;
  }

  size_t clientCount() {
    std::lock_guard<std::mutex> lock(clientsMu_);
    return clients_.size();
  }

 private:
  void acceptLoop() {
    while (running_.load()) {
#ifndef _WIN32
      pollfd pfd{listenFd_, POLLIN, 0};
      int pr = poll(&pfd, 1, 200);
      if (pr <= 0) continue;
#endif
      sockaddr_in cli{};
      socklen_t clen = sizeof(cli);
      SocketFd cfd = accept(listenFd_, reinterpret_cast<sockaddr*>(&cli), &clen);
      if (cfd == kInvalidSocket) {
        if (!running_.load()) break;
        continue;
      }
      int nodelay = 1;
      setsockopt(cfd, IPPROTO_TCP, TCP_NODELAY, reinterpret_cast<const char*>(&nodelay), sizeof(nodelay));
      clientThreads_.emplace_back([this, cfd]() { handleConn(cfd); });
    }
  }

  bool readHttpHeaders(SocketFd s, std::string& reqOut) {
    char buf[4096];
    reqOut.clear();
    while (reqOut.size() < 16384) {
      int n = recv(s, buf, sizeof(buf), 0);
      if (n <= 0) return false;
      reqOut.append(buf, static_cast<size_t>(n));
      if (reqOut.find("\r\n\r\n") != std::string::npos) return true;
    }
    return false;
  }

  void handleConn(SocketFd s) {
    std::string raw;
    if (!readHttpHeaders(s, raw)) {
      detail::closeSocket(s);
      return;
    }
    size_t hdrEnd = raw.find("\r\n\r\n");
    std::string head = raw.substr(0, hdrEnd);
    std::vector<uint8_t> leftover(raw.begin() + hdrEnd + 4, raw.end());

    size_t firstLineEnd = head.find("\r\n");
    std::string reqLine = firstLineEnd == std::string::npos ? head : head.substr(0, firstLineEnd);
    std::string path = "/";
    {
      size_t sp1 = reqLine.find(' ');
      if (sp1 != std::string::npos) {
        size_t sp2 = reqLine.find(' ', sp1 + 1);
        if (sp2 != std::string::npos) path = reqLine.substr(sp1 + 1, sp2 - sp1 - 1);
      }
    }

    std::string wsKey;
    std::string hdrToken;
    bool isUpgrade = false;
    size_t pos = (firstLineEnd == std::string::npos) ? head.size() : firstLineEnd + 2;
    while (pos < head.size()) {
      size_t next = head.find("\r\n", pos);
      std::string line = (next == std::string::npos) ? head.substr(pos) : head.substr(pos, next - pos);
      pos = (next == std::string::npos) ? head.size() : next + 2;
      size_t colon = line.find(':');
      if (colon == std::string::npos) continue;
      std::string k = detail::toLower(detail::trim(line.substr(0, colon)));
      std::string v = detail::trim(line.substr(colon + 1));
      if (k == "sec-websocket-key") wsKey = v;
      else if (k == "upgrade" && detail::toLower(v) == "websocket") isUpgrade = true;
      else if (k == "x-hostscreen-token") hdrToken = v;
    }

    if (!token_.empty() && path.rfind("/healthz", 0) != 0) {
      bool ok = (hdrToken == token_);
      if (!ok) {
        std::string queryNeedle = "token=" + token_;
        if (path.find(queryNeedle) != std::string::npos) ok = true;
      }
      if (!ok) {
        const char* unauth = "HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        detail::sendAll(s, reinterpret_cast<const uint8_t*>(unauth), std::strlen(unauth));
        detail::closeSocket(s);
        return;
      }
    }

    if (!isUpgrade || wsKey.empty()) {
      std::string body = onHealth_ ? onHealth_() : "{\"ok\":true}";
      std::string resp =
          "HTTP/1.1 200 OK\r\nContent-Type: application/json; charset=utf-8\r\nCache-Control: no-store\r\nContent-Length: " +
          std::to_string(body.size()) + "\r\nConnection: close\r\n\r\n" + body;
      detail::sendAll(s, reinterpret_cast<const uint8_t*>(resp.data()), resp.size());
      detail::closeSocket(s);
      return;
    }

    std::string acceptRaw = wsKey + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
    std::string acceptB64 = detail::base64Encode(detail::sha1(acceptRaw));
    std::string hs =
        "HTTP/1.1 101 Switching Protocols\r\n"
        "Upgrade: websocket\r\n"
        "Connection: Upgrade\r\n"
        "Sec-WebSocket-Accept: " + acceptB64 + "\r\n\r\n";
    if (!detail::sendAll(s, reinterpret_cast<const uint8_t*>(hs.data()), hs.size())) {
      detail::closeSocket(s);
      return;
    }

    uint64_t sid = nextSid_.fetch_add(1);
    auto session = std::make_shared<WsClientSession>(sid, s);
    {
      std::lock_guard<std::mutex> lock(clientsMu_);
      clients_.push_back(session);
    }
    if (onConnect_) onConnect_(session);

    std::vector<uint8_t> rxBuf = std::move(leftover);
    auto readMore = [&](size_t need) -> bool {
      while (rxBuf.size() < need && running_.load() && session->isOpen()) {
        uint8_t tmp[4096];
        int n = recv(s, reinterpret_cast<char*>(tmp), sizeof(tmp), 0);
        if (n <= 0) return false;
        rxBuf.insert(rxBuf.end(), tmp, tmp + n);
      }
      return rxBuf.size() >= need;
    };

    std::vector<uint8_t> fragBuf;
    uint8_t fragOpcode = 0;

    while (running_.load() && session->isOpen()) {
      if (!readMore(2)) break;
      uint8_t b0 = rxBuf[0];
      uint8_t b1 = rxBuf[1];
      bool fin = (b0 & 0x80u) != 0;
      uint8_t opcode = b0 & 0x0fu;
      bool masked = (b1 & 0x80u) != 0;
      uint64_t plen = b1 & 0x7fu;
      size_t off = 2;
      if (plen == 126) {
        if (!readMore(off + 2)) break;
        plen = (static_cast<uint64_t>(rxBuf[off]) << 8) | rxBuf[off + 1];
        off += 2;
      } else if (plen == 127) {
        if (!readMore(off + 8)) break;
        plen = 0;
        for (int i = 0; i < 8; ++i) plen = (plen << 8) | rxBuf[off + i];
        off += 8;
      }
      if (plen > 16 * 1024 * 1024) break;
      uint8_t maskKey[4]{};
      if (masked) {
        if (!readMore(off + 4)) break;
        std::memcpy(maskKey, rxBuf.data() + off, 4);
        off += 4;
      }
      if (!readMore(off + static_cast<size_t>(plen))) break;
      std::vector<uint8_t> payload(rxBuf.begin() + off, rxBuf.begin() + off + static_cast<size_t>(plen));
      rxBuf.erase(rxBuf.begin(), rxBuf.begin() + off + static_cast<size_t>(plen));
      if (masked) {
        for (size_t i = 0; i < payload.size(); ++i) payload[i] ^= maskKey[i & 3u];
      }

      if (opcode == 0x08) { // close
        session->sendFrame(0x08, nullptr, 0);
        break;
      } else if (opcode == 0x09) { // ping
        session->sendFrame(0x0A, payload.data(), payload.size());
        continue;
      } else if (opcode == 0x0A) { // pong
        continue;
      } else if (opcode == 0x01 || opcode == 0x02) {
        if (fin) {
          if (onMessage_) onMessage_(session, opcode == 0x02, payload);
        } else {
          fragOpcode = opcode;
          fragBuf = std::move(payload);
        }
      } else if (opcode == 0x00) { // continuation
        fragBuf.insert(fragBuf.end(), payload.begin(), payload.end());
        if (fin) {
          if (onMessage_) onMessage_(session, fragOpcode == 0x02, fragBuf);
          fragBuf.clear();
        }
      }
    }

    session->closeNow();
    {
      std::lock_guard<std::mutex> lock(clientsMu_);
      clients_.erase(
          std::remove_if(clients_.begin(), clients_.end(), [&](const auto& c) { return c->id == sid; }),
          clients_.end());
    }
    if (onDisconnect_) onDisconnect_(sid);
  }

  SocketFd listenFd_ = kInvalidSocket;
  std::atomic<bool> running_{false};
  std::atomic<uint64_t> nextSid_{1};
  std::string token_;
  OnConnect onConnect_;
  OnMessage onMessage_;
  OnDisconnect onDisconnect_;
  OnHttpHealth onHealth_;
  std::thread acceptThread_;
  std::mutex clientsMu_;
  std::vector<std::shared_ptr<WsClientSession>> clients_;
  std::vector<std::thread> clientThreads_;
};

} // namespace dsh::hostscreen
