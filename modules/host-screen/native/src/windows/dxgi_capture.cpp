#ifdef _WIN32
#include "dxgi_capture.hpp"

#include <d3d11.h>
#include <dxgi1_2.h>
#include <windows.h>

#include <algorithm>
#include <cctype>
#include <cstring>
#include <map>
#include <vector>

namespace dsh::hostscreen {

namespace {

uint64_t fnvHash(const uint8_t* data, size_t len) {
  uint64_t h = 14695981039346656037ULL;
  for (size_t i = 0; i < len; ++i) {
    h ^= data[i];
    h *= 1099511628211ULL;
  }
  return h;
}

std::string trimLower(std::string s) {
  while (!s.empty() && std::isspace(static_cast<unsigned char>(s.front()))) s.erase(s.begin());
  while (!s.empty() && std::isspace(static_cast<unsigned char>(s.back()))) s.pop_back();
  for (char& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
  return s;
}

WORD vkForModifier(const std::string& raw) {
  const std::string m = trimLower(raw);
  if (m == "ctrl" || m == "control") return VK_LCONTROL;
  if (m == "alt") return VK_LMENU;
  if (m == "shift") return VK_LSHIFT;
  if (m == "super" || m == "meta" || m == "win" || m == "cmd") return VK_LWIN;
  return 0;
}

WORD vkForComboKey(const std::string& raw) {
  const std::string name = trimLower(raw);
  if (name.empty()) return 0;
  static const std::map<std::string, WORD> named = {
      {"escape", VK_ESCAPE}, {"esc", VK_ESCAPE},
      {"tab", VK_TAB}, {"return", VK_RETURN}, {"enter", VK_RETURN},
      {"backspace", VK_BACK}, {"delete", VK_DELETE}, {"insert", VK_INSERT},
      {"home", VK_HOME}, {"end", VK_END},
      {"prior", VK_PRIOR}, {"page_up", VK_PRIOR}, {"pageup", VK_PRIOR},
      {"next", VK_NEXT}, {"page_down", VK_NEXT}, {"pagedown", VK_NEXT},
      {"up", VK_UP}, {"down", VK_DOWN}, {"left", VK_LEFT}, {"right", VK_RIGHT},
      {"space", VK_SPACE},
      {"minus", VK_OEM_MINUS}, {"equal", VK_OEM_PLUS}, {"plus", VK_OEM_PLUS},
      {"slash", VK_OEM_2}, {"backslash", VK_OEM_5},
      {"comma", VK_OEM_COMMA}, {"period", VK_OEM_PERIOD},
      {"semicolon", VK_OEM_1}, {"apostrophe", VK_OEM_7}, {"grave", VK_OEM_3},
      {"bracketleft", VK_OEM_4}, {"bracketright", VK_OEM_6},
  };
  auto it = named.find(name);
  if (it != named.end()) return it->second;
  if (name.size() >= 2 && name[0] == 'f') {
    const int n = std::atoi(name.c_str() + 1);
    if (n >= 1 && n <= 24) return static_cast<WORD>(VK_F1 + (n - 1));
  }
  if (name.size() == 1) {
    const char c = name[0];
    if (c >= 'a' && c <= 'z') return static_cast<WORD>(std::toupper(static_cast<unsigned char>(c)));
    if (c >= '0' && c <= '9') return static_cast<WORD>(c);
    switch (c) {
      case '-': return VK_OEM_MINUS;
      case '=': return VK_OEM_PLUS;
      case '[': return VK_OEM_4;
      case ']': return VK_OEM_6;
      case '\\': return VK_OEM_5;
      case ';': return VK_OEM_1;
      case '\'': return VK_OEM_7;
      case ',': return VK_OEM_COMMA;
      case '.': return VK_OEM_PERIOD;
      case '/': return VK_OEM_2;
      case '`': return VK_OEM_3;
      case ' ': return VK_SPACE;
      default: return 0;
    }
  }
  return 0;
}

bool isExtendedVk(WORD vk) {
  if (vk >= VK_PRIOR && vk <= VK_DOWN) return true;
  if (vk == VK_INSERT || vk == VK_DELETE || vk == VK_LWIN || vk == VK_RWIN) return true;
  if (vk == VK_NUMLOCK || vk == VK_DIVIDE) return true;
  return false;
}

void sendVkKey(WORD vk, bool down) {
  if (!vk) return;
  INPUT inp{};
  inp.type = INPUT_KEYBOARD;
  inp.ki.wVk = vk;
  inp.ki.wScan = static_cast<WORD>(MapVirtualKeyW(vk, MAPVK_VK_TO_VSC));
  inp.ki.dwFlags = (down ? 0 : KEYEVENTF_KEYUP) | (isExtendedVk(vk) ? KEYEVENTF_EXTENDEDKEY : 0);
  SendInput(1, &inp, sizeof(INPUT));
}

} // namespace

struct DxgiScreenCapture::Impl {
  ID3D11Device* device = nullptr;
  ID3D11DeviceContext* context = nullptr;
  IDXGIOutputDuplication* dupl = nullptr;
  ID3D11Texture2D* staging = nullptr;
  std::vector<uint8_t> pointerBuf;
  POINT lastCursorPos{-1, -1};
  bool lastVisible = true;
};

DxgiScreenCapture::DxgiScreenCapture() : impl_(new Impl()) {}

DxgiScreenCapture::~DxgiScreenCapture() {
  if (!impl_) return;
  if (impl_->staging) impl_->staging->Release();
  if (impl_->dupl) impl_->dupl->Release();
  if (impl_->context) impl_->context->Release();
  if (impl_->device) impl_->device->Release();
  delete impl_;
  impl_ = nullptr;
}

bool DxgiScreenCapture::init(std::string& errOut) {
  // Re-entrant: release any previous capture session (re-init after ACCESS_LOST or resolution change).
  if (impl_->staging) { impl_->staging->Release(); impl_->staging = nullptr; }
  if (impl_->dupl) { impl_->dupl->Release(); impl_->dupl = nullptr; }
  if (impl_->context) { impl_->context->Release(); impl_->context = nullptr; }
  if (impl_->device) { impl_->device->Release(); impl_->device = nullptr; }
  width_ = 0;
  height_ = 0;

  D3D_FEATURE_LEVEL fl{};
  HRESULT hr = D3D11CreateDevice(
      nullptr,
      D3D_DRIVER_TYPE_HARDWARE,
      nullptr,
      D3D11_CREATE_DEVICE_BGRA_SUPPORT,
      nullptr,
      0,
      D3D11_SDK_VERSION,
      &impl_->device,
      &fl,
      &impl_->context);
  if (FAILED(hr)) {
    errOut = "D3D11CreateDevice failed";
    return false;
  }

  IDXGIDevice* dxgiDev = nullptr;
  IDXGIAdapter* adapter = nullptr;
  IDXGIOutput* output = nullptr;
  IDXGIOutput1* output1 = nullptr;

  hr = impl_->device->QueryInterface(__uuidof(IDXGIDevice), reinterpret_cast<void**>(&dxgiDev));
  if (FAILED(hr) || !dxgiDev) { errOut = "QueryInterface(IDXGIDevice) failed"; return false; }
  hr = dxgiDev->GetAdapter(&adapter);
  dxgiDev->Release();
  if (FAILED(hr) || !adapter) { errOut = "GetAdapter failed"; return false; }

  hr = adapter->EnumOutputs(0, &output);
  adapter->Release();
  if (FAILED(hr) || !output) { errOut = "EnumOutputs(0) failed"; return false; }

  DXGI_OUTPUT_DESC desc{};
  output->GetDesc(&desc);
  width_ = desc.DesktopCoordinates.right - desc.DesktopCoordinates.left;
  height_ = desc.DesktopCoordinates.bottom - desc.DesktopCoordinates.top;

  hr = output->QueryInterface(__uuidof(IDXGIOutput1), reinterpret_cast<void**>(&output1));
  output->Release();
  if (FAILED(hr) || !output1) { errOut = "QueryInterface(IDXGIOutput1) failed"; return false; }

  hr = output1->DuplicateOutput(impl_->device, &impl_->dupl);
  output1->Release();
  if (FAILED(hr) || !impl_->dupl) {
    errOut = "DuplicateOutput failed (session locked or permissions)";
    return false;
  }

  D3D11_TEXTURE2D_DESC td{};
  td.Width = static_cast<UINT>(width_);
  td.Height = static_cast<UINT>(height_);
  td.MipLevels = 1;
  td.ArraySize = 1;
  td.Format = DXGI_FORMAT_B8G8R8A8_UNORM;
  td.SampleDesc.Count = 1;
  td.Usage = D3D11_USAGE_STAGING;
  td.CPUAccessFlags = D3D11_CPU_ACCESS_READ;
  hr = impl_->device->CreateTexture2D(&td, nullptr, &impl_->staging);
  if (FAILED(hr)) {
    errOut = "CreateTexture2D staging failed";
    return false;
  }
  return true;
}

bool DxgiScreenCapture::grab(
    RawFrameBGRA& frameOut,
    CursorSnapshot& cursorOut,
    bool& frameChangedOut,
    uint32_t timeoutMs) {
  frameChangedOut = false;
  cursorOut = CursorSnapshot{};

  DXGI_OUTDUPL_FRAME_INFO info{};
  IDXGIResource* res = nullptr;
  HRESULT hr = impl_->dupl->AcquireNextFrame(timeoutMs, &info, &res);
  if (hr == DXGI_ERROR_WAIT_TIMEOUT) {
    return true;
  }
  if (FAILED(hr)) {
    return false;
  }

  if (info.LastMouseUpdateTime.QuadPart != 0) {
    bool vis = info.PointerPosition.Visible != FALSE;
    if (info.PointerPosition.Position.x != impl_->lastCursorPos.x ||
        info.PointerPosition.Position.y != impl_->lastCursorPos.y ||
        vis != impl_->lastVisible) {
      impl_->lastCursorPos = info.PointerPosition.Position;
      impl_->lastVisible = vis;
      cursorOut.posChanged = true;
      cursorOut.visible = vis;
      cursorOut.normX = std::clamp(static_cast<float>(impl_->lastCursorPos.x) / std::max(1, width_), 0.0f, 1.0f);
      cursorOut.normY = std::clamp(static_cast<float>(impl_->lastCursorPos.y) / std::max(1, height_), 0.0f, 1.0f);
    }

    if (info.PointerShapeBufferSize > 0) {
      impl_->pointerBuf.resize(info.PointerShapeBufferSize);
      UINT reqSize = 0;
      DXGI_OUTDUPL_POINTER_SHAPE_INFO shapeInfo{};
      if (SUCCEEDED(impl_->dupl->GetFramePointerShape(
              info.PointerShapeBufferSize,
              impl_->pointerBuf.data(),
              &reqSize,
              &shapeInfo))) {
        if (shapeInfo.Type == DXGI_OUTDUPL_POINTER_SHAPE_TYPE_COLOR ||
            shapeInfo.Type == DXGI_OUTDUPL_POINTER_SHAPE_TYPE_MASKED_COLOR) {
          cursorOut.shapeChanged = true;
          cursorOut.width = static_cast<uint16_t>(shapeInfo.Width);
          cursorOut.height = static_cast<uint16_t>(shapeInfo.Height);
          cursorOut.hotspotX = static_cast<int16_t>(shapeInfo.HotSpot.x);
          cursorOut.hotspotY = static_cast<int16_t>(shapeInfo.HotSpot.y);
          cursorOut.rgba.resize(static_cast<size_t>(shapeInfo.Width) * shapeInfo.Height * 4);
          for (UINT y = 0; y < shapeInfo.Height; ++y) {
            const uint8_t* srcRow = impl_->pointerBuf.data() + y * shapeInfo.Pitch;
            uint8_t* dstRow = cursorOut.rgba.data() + y * shapeInfo.Width * 4;
            for (UINT x = 0; x < shapeInfo.Width; ++x) {
              dstRow[x * 4 + 0] = srcRow[x * 4 + 2];
              dstRow[x * 4 + 1] = srcRow[x * 4 + 1];
              dstRow[x * 4 + 2] = srcRow[x * 4 + 0];
              dstRow[x * 4 + 3] = srcRow[x * 4 + 3];
            }
          }
          cursorOut.cursorId = fnvHash(cursorOut.rgba.data(), cursorOut.rgba.size());
        }
      }
    }
  }

  if (info.AccumulatedFrames > 0 && res != nullptr) {
    ID3D11Texture2D* tex = nullptr;
    if (SUCCEEDED(res->QueryInterface(__uuidof(ID3D11Texture2D), reinterpret_cast<void**>(&tex))) && tex) {
      impl_->context->CopyResource(impl_->staging, tex);
      tex->Release();
      D3D11_MAPPED_SUBRESOURCE mapped{};
      if (SUCCEEDED(impl_->context->Map(impl_->staging, 0, D3D11_MAP_READ, 0, &mapped))) {
        size_t rowBytes = static_cast<size_t>(width_) * 4;
        frameOut.width = width_;
        frameOut.height = height_;
        frameOut.stride = static_cast<int>(rowBytes);
        frameOut.data.resize(rowBytes * height_);
        const uint8_t* src = static_cast<const uint8_t*>(mapped.pData);
        for (int y = 0; y < height_; ++y) {
          std::memcpy(frameOut.data.data() + y * rowBytes, src + y * mapped.RowPitch, rowBytes);
        }
        impl_->context->Unmap(impl_->staging, 0);
        frameChangedOut = true;
      }
    }
  }

  if (res) res->Release();
  impl_->dupl->ReleaseFrame();
  return true;
}

bool DxgiScreenCapture::injectInput(const InputCommand& cmd, std::string& /*errOut*/) {
  INPUT inp{};
  if (cmd.kind == "move" || cmd.kind == "down" || cmd.kind == "up" || cmd.kind == "click") {
    inp.type = INPUT_MOUSE;
    inp.mi.dx = static_cast<LONG>(std::clamp(cmd.normX, 0.0, 1.0) * 65535.0);
    inp.mi.dy = static_cast<LONG>(std::clamp(cmd.normY, 0.0, 1.0) * 65535.0);
    inp.mi.dwFlags = MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_MOVE;
    SendInput(1, &inp, sizeof(INPUT));

    if (cmd.kind == "down" || cmd.kind == "up" || cmd.kind == "click") {
      DWORD downFlag = (cmd.button == 3) ? MOUSEEVENTF_RIGHTDOWN : (cmd.button == 2 ? MOUSEEVENTF_MIDDLEDOWN : MOUSEEVENTF_LEFTDOWN);
      DWORD upFlag = (cmd.button == 3) ? MOUSEEVENTF_RIGHTUP : (cmd.button == 2 ? MOUSEEVENTF_MIDDLEUP : MOUSEEVENTF_LEFTUP);
      if (cmd.kind == "down") {
        inp.mi.dwFlags = downFlag;
        SendInput(1, &inp, sizeof(INPUT));
      } else if (cmd.kind == "up") {
        inp.mi.dwFlags = upFlag;
        SendInput(1, &inp, sizeof(INPUT));
      } else {
        int count = cmd.doubleClick ? 2 : 1;
        for (int i = 0; i < count; ++i) {
          inp.mi.dwFlags = downFlag;
          SendInput(1, &inp, sizeof(INPUT));
          inp.mi.dwFlags = upFlag;
          SendInput(1, &inp, sizeof(INPUT));
        }
      }
    }
  } else if (cmd.kind == "wheel") {
    inp.type = INPUT_MOUSE;
    inp.mi.dx = static_cast<LONG>(std::clamp(cmd.normX, 0.0, 1.0) * 65535.0);
    inp.mi.dy = static_cast<LONG>(std::clamp(cmd.normY, 0.0, 1.0) * 65535.0);
    inp.mi.dwFlags = MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_MOVE;
    SendInput(1, &inp, sizeof(INPUT));
    INPUT wh{};
    wh.type = INPUT_MOUSE;
    wh.mi.dwFlags = MOUSEEVENTF_WHEEL;
    wh.mi.mouseData = static_cast<DWORD>(-cmd.deltaY * WHEEL_DELTA);
    SendInput(1, &wh, sizeof(INPUT));
  } else if (cmd.kind == "key" && !cmd.combo.empty()) {
    std::vector<WORD> mods;
    WORD mainVk = 0;
    size_t start = 0;
    while (start <= cmd.combo.size()) {
      const size_t pos = cmd.combo.find('+', start);
      const std::string part = cmd.combo.substr(
          start, pos == std::string::npos ? std::string::npos : pos - start);
      if (WORD modVk = vkForModifier(part)) {
        mods.push_back(modVk);
      } else if (WORD vk = vkForComboKey(part)) {
        mainVk = vk;
      }
      if (pos == std::string::npos) break;
      start = pos + 1;
    }
    for (WORD m : mods) sendVkKey(m, true);
    if (mainVk) {
      sendVkKey(mainVk, true);
      sendVkKey(mainVk, false);
    }
    for (auto it = mods.rbegin(); it != mods.rend(); ++it) sendVkKey(*it, false);
  } else if (cmd.kind == "type" && !cmd.text.empty()) {
    const int wlen = MultiByteToWideChar(
        CP_UTF8, 0, cmd.text.data(), static_cast<int>(cmd.text.size()), nullptr, 0);
    if (wlen <= 0) return true;
    std::wstring wide(static_cast<size_t>(wlen), L'\0');
    MultiByteToWideChar(
        CP_UTF8, 0, cmd.text.data(), static_cast<int>(cmd.text.size()), wide.data(), wlen);
    for (wchar_t wc : wide) {
      if (wc == L'\r') continue;
      if (wc == L'\n') {
        sendVkKey(VK_RETURN, true);
        sendVkKey(VK_RETURN, false);
        continue;
      }
      INPUT ev[2]{};
      ev[0].type = INPUT_KEYBOARD;
      ev[0].ki.wScan = static_cast<WORD>(wc);
      ev[0].ki.dwFlags = KEYEVENTF_UNICODE;
      ev[1] = ev[0];
      ev[1].ki.dwFlags = KEYEVENTF_UNICODE | KEYEVENTF_KEYUP;
      SendInput(2, ev, sizeof(INPUT));
    }
  }
  return true;
}

} // namespace dsh::hostscreen
#endif
