#include "x11_capture.hpp"

#include <X11/Xlib.h>
#include <X11/Xutil.h>
#include <X11/extensions/XShm.h>
#include <X11/extensions/Xfixes.h>
#include <X11/keysym.h>
#include <dlfcn.h>
#include <poll.h>
#include <sys/ipc.h>
#include <sys/shm.h>

#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <cstring>
#include <sstream>

namespace dsh::hostscreen {

namespace {

using Damage = XID;
constexpr int kDamageReportNonEmpty = 3;

struct XDamageNotifyEventRaw {
  int type;
  unsigned long serial;
  Bool send_event;
  Display* display;
  Drawable drawable;
  Damage damage;
  int level;
  Bool more;
  Time timestamp;
  XRectangle area;
  XRectangle geometry;
};

using FnDamageQueryExt = Bool (*)(Display*, int*, int*);
using FnDamageCreate = Damage (*)(Display*, Drawable, int);
using FnDamageDestroy = void (*)(Display*, Damage);
using FnDamageSubtract = void (*)(Display*, Damage, XserverRegion, XserverRegion);

using FnXTestFakeMotion = int (*)(Display*, int, int, int, unsigned long);
using FnXTestFakeButton = int (*)(Display*, unsigned int, Bool, unsigned long);
using FnXTestFakeKey = int (*)(Display*, unsigned int, Bool, unsigned long);

uint64_t hashRgba(const uint8_t* data, size_t len) {
  uint64_t h = 14695981039346656037ULL;
  for (size_t i = 0; i < len; ++i) {
    h ^= data[i];
    h *= 1099511628211ULL;
  }
  return h;
}

std::string toLowerAscii(std::string s) {
  for (char& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
  return s;
}

KeySym mapKeyName(const std::string& raw) {
  std::string k = toLowerAscii(raw);
  if (k == "ctrl" || k == "control") return XK_Control_L;
  if (k == "shift") return XK_Shift_L;
  if (k == "alt") return XK_Alt_L;
  if (k == "super" || k == "meta" || k == "cmd" || k == "win") return XK_Super_L;
  if (k == "enter" || k == "return") return XK_Return;
  if (k == "esc" || k == "escape") return XK_Escape;
  if (k == "tab") return XK_Tab;
  if (k == "backspace") return XK_BackSpace;
  if (k == "delete" || k == "del") return XK_Delete;
  if (k == "insert") return XK_Insert;
  if (k == "home") return XK_Home;
  if (k == "end") return XK_End;
  if (k == "pageup" || k == "prior") return XK_Prior;
  if (k == "pagedown" || k == "next") return XK_Next;
  if (k == "up") return XK_Up;
  if (k == "down") return XK_Down;
  if (k == "left") return XK_Left;
  if (k == "right") return XK_Right;
  if (k == "space") return XK_space;
  if (k.size() == 1) {
    KeySym ks = XStringToKeysym(raw.c_str());
    if (ks != NoSymbol) return ks;
    return static_cast<KeySym>(static_cast<unsigned char>(raw[0]));
  }
  if (k.size() >= 2 && k[0] == 'f') {
    int fn = std::atoi(k.c_str() + 1);
    if (fn >= 1 && fn <= 12) return static_cast<KeySym>(XK_F1 + fn - 1);
  }
  return XStringToKeysym(raw.c_str());
}

} // namespace

struct X11ScreenCapture::Impl {
  Display* dpy = nullptr;
  Window root = 0;
  int screen = 0;
  XShmSegmentInfo shmInfo{};
  XImage* shmImg = nullptr;
  bool shmAttached = false;

  void* damageLib = nullptr;
  FnDamageQueryExt dmgQuery = nullptr;
  FnDamageCreate dmgCreate = nullptr;
  FnDamageDestroy dmgDestroy = nullptr;
  FnDamageSubtract dmgSubtract = nullptr;
  Damage damage = 0;
  int damageEventBase = 0;

  int fixesEventBase = 0;
  bool hasFixes = false;

  void* xtestLib = nullptr;
  FnXTestFakeMotion xtestMotion = nullptr;
  FnXTestFakeButton xtestButton = nullptr;
  FnXTestFakeKey xtestKey = nullptr;
  bool hasXTest = false;
  bool firstGrab = true;
};

X11ScreenCapture::X11ScreenCapture(std::string displayName)
    : impl_(new Impl()), displayName_(std::move(displayName)) {}

X11ScreenCapture::~X11ScreenCapture() {
  if (!impl_) return;
  if (impl_->dpy) {
    if (impl_->damage && impl_->dmgDestroy) impl_->dmgDestroy(impl_->dpy, impl_->damage);
    if (impl_->shmAttached) {
      XShmDetach(impl_->dpy, &impl_->shmInfo);
      if (impl_->shmImg) XDestroyImage(impl_->shmImg);
      if (impl_->shmInfo.shmaddr && impl_->shmInfo.shmaddr != reinterpret_cast<char*>(-1)) {
        shmdt(impl_->shmInfo.shmaddr);
      }
      if (impl_->shmInfo.shmid >= 0) shmctl(impl_->shmInfo.shmid, IPC_RMID, nullptr);
    }
    XCloseDisplay(impl_->dpy);
  }
  if (impl_->damageLib) dlclose(impl_->damageLib);
  if (impl_->xtestLib) dlclose(impl_->xtestLib);
  delete impl_;
  impl_ = nullptr;
}

bool X11ScreenCapture::init(std::string& errOut) {
  const char* disp = displayName_.empty() ? std::getenv("DISPLAY") : displayName_.c_str();
  impl_->dpy = XOpenDisplay(disp && *disp ? disp : ":0");
  if (!impl_->dpy) {
    errOut = std::string("XOpenDisplay failed for ") + (disp ? disp : ":0");
    return false;
  }
  impl_->screen = DefaultScreen(impl_->dpy);
  impl_->root = RootWindow(impl_->dpy, impl_->screen);
  XWindowAttributes attrs{};
  XGetWindowAttributes(impl_->dpy, impl_->root, &attrs);
  width_ = attrs.width;
  height_ = attrs.height;
  if (width_ <= 0 || height_ <= 0) {
    errOut = "invalid X11 root dimensions";
    return false;
  }

  if (!XShmQueryExtension(impl_->dpy)) {
    errOut = "XShm extension unavailable";
    return false;
  }
  impl_->shmImg = XShmCreateImage(
      impl_->dpy,
      DefaultVisual(impl_->dpy, impl_->screen),
      DefaultDepth(impl_->dpy, impl_->screen),
      ZPixmap,
      nullptr,
      &impl_->shmInfo,
      static_cast<unsigned int>(width_),
      static_cast<unsigned int>(height_));
  if (!impl_->shmImg) {
    errOut = "XShmCreateImage failed";
    return false;
  }
  size_t shmBytes = static_cast<size_t>(impl_->shmImg->bytes_per_line) * height_;
  impl_->shmInfo.shmid = shmget(IPC_PRIVATE, shmBytes, IPC_CREAT | 0600);
  if (impl_->shmInfo.shmid < 0) {
    errOut = "shmget failed";
    return false;
  }
  impl_->shmInfo.shmaddr = static_cast<char*>(shmat(impl_->shmInfo.shmid, nullptr, 0));
  if (impl_->shmInfo.shmaddr == reinterpret_cast<char*>(-1)) {
    errOut = "shmat failed";
    return false;
  }
  impl_->shmImg->data = impl_->shmInfo.shmaddr;
  impl_->shmInfo.readOnly = False;
  if (!XShmAttach(impl_->dpy, &impl_->shmInfo)) {
    errOut = "XShmAttach failed";
    return false;
  }
  impl_->shmAttached = true;

  // Optional XDamage for zero-CPU idle sleep
  impl_->damageLib = dlopen("libXdamage.so.1", RTLD_LAZY);
  if (impl_->damageLib) {
    impl_->dmgQuery = reinterpret_cast<FnDamageQueryExt>(dlsym(impl_->damageLib, "XDamageQueryExtension"));
    impl_->dmgCreate = reinterpret_cast<FnDamageCreate>(dlsym(impl_->damageLib, "XDamageCreate"));
    impl_->dmgDestroy = reinterpret_cast<FnDamageDestroy>(dlsym(impl_->damageLib, "XDamageDestroy"));
    impl_->dmgSubtract = reinterpret_cast<FnDamageSubtract>(dlsym(impl_->damageLib, "XDamageSubtract"));
    int errBase = 0;
    if (impl_->dmgQuery && impl_->dmgCreate && impl_->dmgSubtract &&
        impl_->dmgQuery(impl_->dpy, &impl_->damageEventBase, &errBase)) {
      impl_->damage = impl_->dmgCreate(impl_->dpy, impl_->root, kDamageReportNonEmpty);
      if (impl_->damage) hasDamage_ = true;
    }
  }

  // XFixes for separate cursor image
  int fixesErr = 0;
  if (XFixesQueryExtension(impl_->dpy, &impl_->fixesEventBase, &fixesErr)) {
    impl_->hasFixes = true;
    XFixesSelectCursorInput(impl_->dpy, impl_->root, XFixesDisplayCursorNotifyMask);
  }

  // Optional XTest for input injection
  impl_->xtestLib = dlopen("libXtst.so.6", RTLD_LAZY);
  if (impl_->xtestLib) {
    impl_->xtestMotion = reinterpret_cast<FnXTestFakeMotion>(dlsym(impl_->xtestLib, "XTestFakeMotionEvent"));
    impl_->xtestButton = reinterpret_cast<FnXTestFakeButton>(dlsym(impl_->xtestLib, "XTestFakeButtonEvent"));
    impl_->xtestKey = reinterpret_cast<FnXTestFakeKey>(dlsym(impl_->xtestLib, "XTestFakeKeyEvent"));
    if (impl_->xtestMotion && impl_->xtestButton && impl_->xtestKey) {
      impl_->hasXTest = true;
    }
  }

  prevFrame_.resize(static_cast<size_t>(width_) * height_ * 4);
  XSync(impl_->dpy, False);
  return true;
}

bool X11ScreenCapture::grab(
    RawFrameBGRA& frameOut,
    CursorSnapshot& cursorOut,
    bool& frameChangedOut,
    uint32_t timeoutMs) {
  if (!impl_ || !impl_->dpy) return false;
  frameChangedOut = false;
  cursorOut = CursorSnapshot{};

  bool needGrab = impl_->firstGrab || (timeoutMs == 0);
  bool cursorEvent = false;

  if (!needGrab && hasDamage_) {
    if (XPending(impl_->dpy) == 0) {
      pollfd pfd{ConnectionNumber(impl_->dpy), POLLIN, 0};
      poll(&pfd, 1, static_cast<int>(timeoutMs));
    }
    while (XPending(impl_->dpy) > 0) {
      XEvent ev{};
      XNextEvent(impl_->dpy, &ev);
      if (ev.type == impl_->damageEventBase) {
        needGrab = true;
      } else if (impl_->hasFixes && ev.type == impl_->fixesEventBase + XFixesCursorNotify) {
        cursorEvent = true;
      }
    }
    if (needGrab && impl_->dmgSubtract) {
      impl_->dmgSubtract(impl_->dpy, impl_->damage, None, None);
    }
  } else if (!needGrab) {
    needGrab = true;
  }

  // Always check cursor position cheaply
  Window rootRet = 0, childRet = 0;
  int rx = 0, ry = 0, wx = 0, wy = 0;
  unsigned int mask = 0;
  if (XQueryPointer(impl_->dpy, impl_->root, &rootRet, &childRet, &rx, &ry, &wx, &wy, &mask)) {
    if (rx != lastCursorX_ || ry != lastCursorY_ || impl_->firstGrab) {
      lastCursorX_ = rx;
      lastCursorY_ = ry;
      cursorOut.posChanged = true;
      cursorOut.visible = true;
      cursorOut.normX = std::clamp(static_cast<float>(rx) / std::max(1, width_), 0.0f, 1.0f);
      cursorOut.normY = std::clamp(static_cast<float>(ry) / std::max(1, height_), 0.0f, 1.0f);
    }
  }

  if (impl_->hasFixes && (cursorEvent || impl_->firstGrab)) {
    XFixesCursorImage* cimg = XFixesGetCursorImage(impl_->dpy);
    if (cimg) {
      if (cimg->cursor_serial != lastCursorSerial_ || impl_->firstGrab) {
        lastCursorSerial_ = cimg->cursor_serial;
        cursorOut.shapeChanged = true;
        cursorOut.width = static_cast<uint16_t>(cimg->width);
        cursorOut.height = static_cast<uint16_t>(cimg->height);
        cursorOut.hotspotX = static_cast<int16_t>(cimg->xhot);
        cursorOut.hotspotY = static_cast<int16_t>(cimg->yhot);
        size_t pxCount = static_cast<size_t>(cimg->width) * cimg->height;
        cursorOut.rgba.resize(pxCount * 4);
        for (size_t i = 0; i < pxCount; ++i) {
          uint32_t argb = static_cast<uint32_t>(cimg->pixels[i]);
          cursorOut.rgba[i * 4 + 0] = static_cast<uint8_t>((argb >> 16) & 0xffu); // R
          cursorOut.rgba[i * 4 + 1] = static_cast<uint8_t>((argb >> 8) & 0xffu);  // G
          cursorOut.rgba[i * 4 + 2] = static_cast<uint8_t>(argb & 0xffu);         // B
          cursorOut.rgba[i * 4 + 3] = static_cast<uint8_t>((argb >> 24) & 0xffu); // A
        }
        cursorOut.cursorId = hashRgba(cursorOut.rgba.data(), cursorOut.rgba.size());
      }
      XFree(cimg);
    }
  }

  if (!needGrab) return true;

  if (!XShmGetImage(impl_->dpy, impl_->root, impl_->shmImg, 0, 0, AllPlanes)) {
    return false;
  }

  const size_t rowBytes = static_cast<size_t>(width_) * 4;
  const size_t totalBytes = rowBytes * height_;
  frameOut.width = width_;
  frameOut.height = height_;
  frameOut.stride = static_cast<int>(rowBytes);
  frameOut.data.resize(totalBytes);

  const uint8_t* src = reinterpret_cast<const uint8_t*>(impl_->shmImg->data);
  const int srcStride = impl_->shmImg->bytes_per_line;
  for (int y = 0; y < height_; ++y) {
    std::memcpy(frameOut.data.data() + static_cast<size_t>(y) * rowBytes, src + static_cast<size_t>(y) * srcStride, rowBytes);
  }

  if (impl_->firstGrab || std::memcmp(prevFrame_.data(), frameOut.data.data(), totalBytes) != 0) {
    std::memcpy(prevFrame_.data(), frameOut.data.data(), totalBytes);
    frameChangedOut = true;
  }
  impl_->firstGrab = false;
  return true;
}

bool X11ScreenCapture::injectInput(const InputCommand& cmd, std::string& errOut) {
  if (!impl_ || !impl_->dpy) {
    errOut = "X11 display not open";
    return false;
  }
  if (!impl_->hasXTest) {
    errOut = "libXtst unavailable";
    return false;
  }
  int px = std::clamp(static_cast<int>(cmd.normX * width_), 0, std::max(0, width_ - 1));
  int py = std::clamp(static_cast<int>(cmd.normY * height_), 0, std::max(0, height_ - 1));

  if (cmd.kind == "move") {
    impl_->xtestMotion(impl_->dpy, impl_->screen, px, py, CurrentTime);
  } else if (cmd.kind == "down" || cmd.kind == "up") {
    impl_->xtestMotion(impl_->dpy, impl_->screen, px, py, CurrentTime);
    // 先让 X server 处理指针移动，再注入按键，避免部分工具包按旧坐标处理点击。
    XSync(impl_->dpy, False);
    impl_->xtestButton(impl_->dpy, static_cast<unsigned int>(std::max(1, cmd.button)), cmd.kind == "down" ? True : False, CurrentTime);
  } else if (cmd.kind == "click") {
    impl_->xtestMotion(impl_->dpy, impl_->screen, px, py, CurrentTime);
    XSync(impl_->dpy, False);
    int times = cmd.doubleClick ? 2 : 1;
    unsigned int btn = static_cast<unsigned int>(std::max(1, cmd.button));
    for (int i = 0; i < times; ++i) {
      impl_->xtestButton(impl_->dpy, btn, True, CurrentTime);
      impl_->xtestButton(impl_->dpy, btn, False, CurrentTime);
    }
  } else if (cmd.kind == "wheel") {
    impl_->xtestMotion(impl_->dpy, impl_->screen, px, py, CurrentTime);
    if (cmd.deltaY != 0) {
      unsigned int btn = cmd.deltaY < 0 ? 4 : 5;
      int steps = std::min(10, std::max(1, std::abs(cmd.deltaY)));
      for (int i = 0; i < steps; ++i) {
        impl_->xtestButton(impl_->dpy, btn, True, CurrentTime);
        impl_->xtestButton(impl_->dpy, btn, False, CurrentTime);
      }
    }
  } else if (cmd.kind == "key" && !cmd.combo.empty()) {
    std::vector<KeyCode> mods;
    KeyCode mainKey = 0;
    std::stringstream ss(cmd.combo);
    std::string part;
    while (std::getline(ss, part, '+')) {
      KeySym ks = mapKeyName(part);
      if (ks == NoSymbol) continue;
      KeyCode kc = XKeysymToKeycode(impl_->dpy, ks);
      if (kc == 0) continue;
      if (ks == XK_Control_L || ks == XK_Shift_L || ks == XK_Alt_L || ks == XK_Super_L) {
        mods.push_back(kc);
      } else {
        mainKey = kc;
      }
    }
    for (KeyCode m : mods) impl_->xtestKey(impl_->dpy, m, True, CurrentTime);
    if (mainKey != 0) {
      impl_->xtestKey(impl_->dpy, mainKey, True, CurrentTime);
      impl_->xtestKey(impl_->dpy, mainKey, False, CurrentTime);
    }
    for (auto it = mods.rbegin(); it != mods.rend(); ++it) {
      impl_->xtestKey(impl_->dpy, *it, False, CurrentTime);
    }
  } else if (cmd.kind == "type" && !cmd.text.empty()) {
    for (unsigned char ch : cmd.text) {
      if (ch == '\n') {
        KeyCode kc = XKeysymToKeycode(impl_->dpy, XK_Return);
        if (kc) {
          impl_->xtestKey(impl_->dpy, kc, True, CurrentTime);
          impl_->xtestKey(impl_->dpy, kc, False, CurrentTime);
        }
        continue;
      }
      if (ch >= 0x20 && ch <= 0x7e) {
        char buf[2] = {static_cast<char>(ch), '\0'};
        KeySym ks = static_cast<KeySym>(ch);
        if (ch == ' ') ks = XK_space;
        else {
          KeySym looked = XStringToKeysym(buf);
          if (looked != NoSymbol) ks = looked;
        }
        KeyCode kc = XKeysymToKeycode(impl_->dpy, ks);
        if (!kc) continue;
        bool needShift = std::isupper(ch) || std::strchr("~!@#$%^&*()_+{}|:\"<>?", ch) != nullptr;
        KeyCode shiftKc = needShift ? XKeysymToKeycode(impl_->dpy, XK_Shift_L) : 0;
        if (shiftKc) impl_->xtestKey(impl_->dpy, shiftKc, True, CurrentTime);
        impl_->xtestKey(impl_->dpy, kc, True, CurrentTime);
        impl_->xtestKey(impl_->dpy, kc, False, CurrentTime);
        if (shiftKc) impl_->xtestKey(impl_->dpy, shiftKc, False, CurrentTime);
      }
    }
  }
  // XFlush 只把请求写入 socket，XSync 等待 server 真正处理完，保证点击/松开立即生效。
  XSync(impl_->dpy, False);
  return true;
}

} // namespace dsh::hostscreen
