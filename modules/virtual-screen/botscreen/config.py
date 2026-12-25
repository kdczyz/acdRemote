"""BotScreen 全局配置：路径、编号映射、动态槽位分配、环境常量。"""
from __future__ import annotations

import fcntl
import json
import os
import platform
import shutil
import tempfile
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple

# ---- 底座路径 ---------------------------------------------------------------
def _default_data_root() -> str:
    explicit = os.environ.get("BOTSCREEN_DATA_ROOT", "").strip()
    if explicit:
        return explicit
    legacy = "/data/botscreen"
    if os.path.isdir(legacy) and os.access(legacy, os.W_OK):
        return legacy
    return os.path.join(os.path.expanduser("~"), ".dsh", "botmode", "screens")


DATA_ROOT = _default_data_root()
#: 可选：宿主机可见资产根目录（Windows WSL2 模式下映射至 %USERPROFILE%\.dsh\botmode\screens，
#: 使 downloads/artifacts/audit 直通宿主机资源管理器，同时将 Chromium Profile / Xauthority / fcntl 锁留在高速 ext4 DATA_ROOT）。
HOST_ASSETS_ROOT = os.environ.get("BOTSCREEN_HOST_ASSETS_ROOT", "").strip()
CGROUP_ROOT = os.environ.get("BOTSCREEN_CGROUP_ROOT", "/sys/fs/cgroup/botscreen")
KASMVNC_WWW = os.environ.get("BOTSCREEN_KASMVNC_WWW", "/usr/share/kasmvnc/www")
#: 所有虚拟屏共用一份 Xauthority 文件（按 DISPLAY 分条目），
#: 这样网关单进程内的 mss 可以跨屏抓图而无需切换环境变量。
SHARED_XAUTHORITY = os.environ.get(
    "BOTSCREEN_XAUTHORITY", os.path.join(DATA_ROOT, "Xauthority.shared")
)
WEB_ROOT = os.environ.get(
    "BOTSCREEN_WEB_ROOT",
    os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "web"),
)

# ---- 编号映射（方案二.1） ----------------------------------------------------
DISPLAY_BASE = int(os.environ.get("BOTSCREEN_DISPLAY_BASE", "100"))
WS_PORT_BASE = int(os.environ.get("BOTSCREEN_WS_PORT_BASE", "6100"))

#: 网关协议代数（DSH Host 用于校验网关接口兼容性并自动替换旧进程）
GATEWAY_API_VERSION = 4
#: 统一虚拟桌面规格代数（用于检测并淘汰旧版/错位桌面进程）
DESKTOP_SPEC_VERSION = 6
#: 顶部统一导航栏固定高度（px），Openbox margins 与 iconlayer 共享此常量
TOPBAR_HEIGHT = 34
#: 普通应用窗口的默认底部留白（px），让 Dock 在非全屏时保持可见；
#: Dock 固定在桌面背景层，Openbox 底部 margin 为 0，窗口最大化/全屏后可覆盖 Dock。
DOCK_MARGIN_BOTTOM = 76

# ---- 虚拟屏固定几何（锁死最小够用分辨率，兼顾视觉识别与低带宽/低内存） ----------
SCREEN_WIDTH = int(os.environ.get("BOTSCREEN_WIDTH", "1280"))
SCREEN_HEIGHT = int(os.environ.get("BOTSCREEN_HEIGHT", "720"))
#: 色深：默认 24 位（亦支持 16 位进一步压缩帧缓冲带宽）。
SCREEN_DEPTH = int(os.environ.get("BOTSCREEN_DEPTH", "24"))
#: 虚拟屏推流帧率档位：仅允许 30 / 15 / 10，默认 30（接管画面优先跟手）。
#: 30fps 是**上限**：推流按脏矩形增量发送，画面不动时零帧零流量。
SUPPORTED_FRAME_RATES = (60, 30, 15, 10)
DEFAULT_FRAME_RATE = 30
#: X 服务端（Xvnc）渲染上限。固定 60Hz：让 60fps 档有真帧可取，
#: 低档位只靠推流侧节流，不额外增加空闲成本（无 damage 时 Xvnc 不出帧）。
X_SERVER_FRAME_RATE = 60


def normalize_frame_rate(value) -> int:
    """把任意输入归一到受支持的帧率档位，非法值回退到默认 30。"""
    try:
        fps = int(value)
    except (TypeError, ValueError):
        return DEFAULT_FRAME_RATE
    return fps if fps in SUPPORTED_FRAME_RATES else DEFAULT_FRAME_RATE


def frame_rate_to_interval_ms(value) -> int:
    """帧率 -> 推流采样间隔（毫秒）。60→16、30→33、15→67、10→100。"""
    return {60: 16, 30: 33, 15: 67, 10: 100}[normalize_frame_rate(value)]


#: X server / Xvnc 渲染帧率（启动参数 -FrameRate、KasmVNC max_frame_rate），默认 30，
#: 与推流上限一致：服务端最多 30 帧/秒，实际帧数由脏矩形（damage）决定。
FRAME_RATE = normalize_frame_rate(os.environ.get("BOTSCREEN_FPS", str(DEFAULT_FRAME_RATE)))
#: 运行时推流帧率：由网关从 SystemConfigStore 同步，可在设置中动态调整而无需重启。
_runtime_frame_rate = normalize_frame_rate(os.environ.get("BOTSCREEN_FPS", str(DEFAULT_FRAME_RATE)))
_runtime_interval_ms = frame_rate_to_interval_ms(_runtime_frame_rate)


def set_runtime_frame_rate(value) -> int:
    """设置全局推流帧率档位，返回归一化后的帧率。"""
    global _runtime_frame_rate, _runtime_interval_ms
    _runtime_frame_rate = normalize_frame_rate(value)
    _runtime_interval_ms = frame_rate_to_interval_ms(_runtime_frame_rate)
    return _runtime_frame_rate


def get_runtime_frame_rate() -> int:
    return _runtime_frame_rate


def get_stream_interval_ms() -> int:
    return _runtime_interval_ms


#: 按需增量推流：32×32 脏 tile 网格 + 可调采样间隔（默认 30fps ≈ 33ms）+ 断开 5 秒自动销毁抓屏会话。
#: tile 越小，光标/打字这类小面积变化连带重编码的区域越小；32 在 1280×720 下是 40×23 网格。
TILE_SIZE = int(os.environ.get("BOTSCREEN_TILE_SIZE", "32"))
STREAM_INTERVAL_MS = _runtime_interval_ms
CAPTURE_IDLE_HIBERNATE = float(os.environ.get("BOTSCREEN_CAPTURE_HIBERNATE", "5.0"))

# ---- 帧编码（对标 RFB Tight：整屏帧要小，增量帧要只发真变过的 tile） ----------
#: 整屏帧格式与质量：桌面截图纯色+文本多。q45 体积小但文字笔画被抹平（小字粘连、图标发虚），
#: 接管瞬间预览切到 keyframe 会“一下子变糊”，所以质量以可读性优先：webp q88 约 57 KiB/帧，
#: 只在接管/大面积变脏时发，换来文字清晰。
KEYFRAME_FORMAT = os.environ.get("BOTSCREEN_KEYFRAME_FORMAT", "webp").strip().lower()
KEYFRAME_QUALITY = int(os.environ.get("BOTSCREEN_KEYFRAME_QUALITY", "88"))
#: 整屏帧按横向 N 带并行编码，单块 base64 更小、且多核并行把 720p webp 的 70ms 压到 ~20ms。
FULL_FRAME_BANDS = int(os.environ.get("BOTSCREEN_FULL_BANDS", "4"))
#: 增量 tile 质量：webp 比 jpeg 同视觉体积小一半，小块编码开销可忽略。
#: q55 会让局部重绘的边缘仍有涂抹感（和整屏帧看起来“两个清晰度”），统一提到高保真档。
DELTA_QUALITY_WEBP = int(os.environ.get("BOTSCREEN_DELTA_Q_WEBP", "82"))
DELTA_QUALITY_JPEG = int(os.environ.get("BOTSCREEN_DELTA_Q_JPEG", "88"))

# ---- 画质档位（运行时可切换，无需重启网关） -----------------------------------
#: 三档 -> (整屏 keyframe 质量, 增量 webp 质量, 增量 jpeg 质量)。
#: high 保可读性（现状默认）；balanced 整帧体积约降 20%，小字仍清晰；
#: low 给弱网/省流量场景，约降 28%，文字边缘会有轻微涂抹。
QUALITY_MODES = {
    "high": (KEYFRAME_QUALITY, DELTA_QUALITY_WEBP, DELTA_QUALITY_JPEG),
    "balanced": (80, 70, 80),
    "low": (62, 52, 64),
}
DEFAULT_QUALITY_MODE = "high"


def normalize_quality_mode(value) -> str:
    """把任意输入归一到受支持的画质档位，非法值回退默认 high。"""
    mode = str(value or "").strip().lower()
    return mode if mode in QUALITY_MODES else DEFAULT_QUALITY_MODE


#: 运行时画质档位：由网关从 SystemConfigStore 同步，设置里切换后下一帧立即生效。
_runtime_quality_mode = normalize_quality_mode(os.environ.get("BOTSCREEN_QUALITY_MODE", DEFAULT_QUALITY_MODE))


def set_runtime_quality_mode(value) -> str:
    global _runtime_quality_mode
    _runtime_quality_mode = normalize_quality_mode(value)
    return _runtime_quality_mode


def get_runtime_quality_mode() -> str:
    return _runtime_quality_mode


def runtime_quality_scale() -> float:
    """画质档位对应的推流分辨率缩放：high 原分辨率 / balanced 0.75 / low 0.5。

    只改编码质量（88/80/62）实测三档带宽差不到 10%，肉眼几乎无差别；
    加分级缩放后带宽约 1 : 0.5 : 0.25，清晰度差异可直接感知。
    """
    return {"high": 1.0, "balanced": 0.75, "low": 0.5}.get(get_runtime_quality_mode(), 1.0)


def runtime_quality_levels():
    """返回当前档位的 (keyframe, delta_webp, delta_jpeg) 质量值。"""
    return QUALITY_MODES[_runtime_quality_mode]


#: 脏 tile 占比超过该值才退化整屏（0.85 而非 0.55：滚动/拖窗走 tile，避免每帧整屏重传）。
FULL_DIRTY_RATIO = float(os.environ.get("BOTSCREEN_FULL_DIRTY_RATIO", "0.85"))

#: 静止画面自适应降采样：连续 N 帧整帧一致后，采样间隔按 2× 逐级放大到上限。
#: 键鼠注入（_nudge）或任何像素变化都会立刻回到满档 30fps，所以只省静止功耗、不动交互跟手度。
IDLE_BACKOFF_AFTER = int(os.environ.get("BOTSCREEN_IDLE_BACKOFF_AFTER", "3"))
IDLE_MAX_INTERVAL_MS = int(os.environ.get("BOTSCREEN_IDLE_MAX_INTERVAL_MS", "150"))
#: 键鼠注入后留给应用重绘的时间（秒）：到点立即采样，替代原来固定 35ms 的盲等。
INPUT_REPAINT_GRACE = float(os.environ.get("BOTSCREEN_INPUT_GRACE", "0.012"))

# ---- 生命周期参数 ------------------------------------------------------------
#: 默认闲置策略：stop（自动保存桌面会话并彻底关闭进程，释放 100% 内存与 CPU）；可选 freeze
IDLE_MODE = os.environ.get("BOTSCREEN_IDLE_MODE", "stop").strip().lower()
IDLE_STOP_SECONDS = float(os.environ.get("BOTSCREEN_IDLE_STOP", "120"))
IDLE_FREEZE_SECONDS = float(os.environ.get("BOTSCREEN_IDLE_FREEZE", str(int(IDLE_STOP_SECONDS))))
LONG_FREEZE_SECONDS = float(os.environ.get("BOTSCREEN_LONG_FREEZE", "300"))
WATCHDOG_INTERVAL = float(os.environ.get("BOTSCREEN_WATCHDOG_INTERVAL", "10"))
#: 冻结后主动向 swap/zram 换出的内存比例（0 = 关闭）。
#: cgroup.freeze 只暂停进程，不会自动换出匿名页；需要 memory.reclaim 触发。
RECLAIM_PCT = int(os.environ.get("BOTSCREEN_RECLAIM_PCT", "60"))
#: 单次回收的内存上限（MB）。没有上限时 200MB+ 的屏会在内核里等很久。
RECLAIM_MAX_MB = int(os.environ.get("BOTSCREEN_RECLAIM_MAX_MB", "96"))

# ---- 启动门禁 ---------------------------------------------------------------
#: 拉起一张屏前要求的最小可用内存（MB）。0 = 关闭门禁。
MIN_FREE_MB = int(os.environ.get("BOTSCREEN_MIN_FREE_MB", "1024"))
#: Xvfb 二进制（默认 PATH 里的；源码编译时用 BOTSCREEN_XVFB_BIN 指定绝对路径）
XVFB_BIN = os.environ.get("BOTSCREEN_XVFB_BIN", "Xvfb")


def _detect_x_backend() -> str:
    raw = os.environ.get("BOTSCREEN_X_BACKEND", "").strip().lower()
    if raw in ("xvfb", "kasmvnc"):
        return raw
    if shutil.which(XVFB_BIN) or os.path.isfile(XVFB_BIN):
        return "xvfb"
    if shutil.which("Xvnc"):
        return "kasmvnc"
    return "xvfb"


#: X server 后端：默认极致轻量纯 Xvfb（无常驻 VNC 编码器）；可选 kasmvnc
X_BACKEND = _detect_x_backend()
#: noVNC 静态前端目录（仅可选外部 VNC 模式使用）
VNC_WEB_DIR = os.environ.get("BOTSCREEN_VNC_WEB", "/usr/share/novnc")
#: x11vnc 按需 RFB 端口基址（5950 + 序号，仅按需拉起 -once 时使用）
RFB_PORT_BASE = int(os.environ.get("BOTSCREEN_RFB_PORT_BASE", "5950"))

#: 窗口管理器：统一轻量 openbox（带完整标题栏与最小化/最大化/关闭按钮 + 顶部 34px 导航栏留白）
WINDOW_MANAGER = os.environ.get("BOTSCREEN_WM", "openbox").strip().lower()
#: 默认开启统一轻量纯 Python 桌面壳（壁纸 + 桌面图标 + 顶部导航/任务栏，零 tint2/xfdesktop 错位）
DESKTOP_SHELL = os.environ.get("BOTSCREEN_DESKTOP", "1") == "1"

#: 人类持有时是否连 Agent 截图一并拒绝（Hermes 的 fail-closed 语义：人可能在输密码）。
SCREENSHOT_FAIL_CLOSED = os.environ.get("BOTSCREEN_SCREENSHOT_FAIL_CLOSED", "1") == "1"
BOOT_TIMEOUT = float(os.environ.get("BOTSCREEN_BOOT_TIMEOUT", "15"))

# ---- 网关自身 ---------------------------------------------------------------
GATEWAY_HOST = os.environ.get("BOTSCREEN_HOST", "127.0.0.1")
GATEWAY_PORT = int(os.environ.get("BOTSCREEN_PORT", "6200"))

# ---- 系统信息采集与网关上报配置 ----------------------------------------------
SYSTEM_CONFIG_FILE = os.environ.get(
    "BOTSCREEN_SYSTEM_CONFIG", os.path.join(DATA_ROOT, "system_config.json")
)
DEFAULT_DISK_PATHS = [
    p.strip()
    for p in os.environ.get("BOTSCREEN_DISK_PATHS", "/").split(",")
    if p.strip()
] or ["/"]
SYSTEM_STREAM_INTERVAL = float(os.environ.get("BOTSCREEN_SYSTEM_STREAM_INTERVAL", "2.0"))
SYSTEM_PUSH_URL = os.environ.get("BOTSCREEN_SYSTEM_PUSH_URL", "").strip()
SYSTEM_PUSH_INTERVAL = int(os.environ.get("BOTSCREEN_SYSTEM_PUSH_INTERVAL", "0"))
SYSTEM_PUSH_TOKEN = os.environ.get("BOTSCREEN_SYSTEM_PUSH_TOKEN", "").strip()

# ---- 审计 ------------------------------------------------------------------
AUDIT_ENABLED = os.environ.get("BOTSCREEN_AUDIT", "1") == "1"
THUMB_WIDTH = 320

# ---- Agent 回复产物传输与下载限制 -------------------------------------------
ARTIFACT_MAX_BYTES = int(os.environ.get("BOTSCREEN_ARTIFACT_MAX_BYTES", str(64 * 1024 * 1024)))
ARTIFACT_BUNDLE_MAX_BYTES = int(
    os.environ.get("BOTSCREEN_ARTIFACT_BUNDLE_MAX_BYTES", str(128 * 1024 * 1024))
)

# 支持 BOTSCREEN_1..n 形式批量登记；默认 bot_01..bot_04
DEFAULT_BOTS = os.environ.get(
    "BOTSCREEN_BOTS", "bot_01,bot_02,bot_03,bot_04"
).split(",")

SLOTS_FILE = os.environ.get("BOTSCREEN_SLOTS_FILE", os.path.join(DATA_ROOT, "slots.json"))


def _legacy_numeric_slot(bot_id: str) -> Optional[int]:
    """仅对纯数字后缀形式（如 bot_01..bot_999）保留原序号，避免影响已有屏。"""
    prefix, _, suffix = bot_id.rpartition("_")
    if prefix == "bot" and suffix.isdigit():
        val = int(suffix)
        if 1 <= val <= 999:
            return val
    return None


class SlotAllocator:
    """持久化 bot_id -> 正整数槽位映射，确保任意 UUID Bot ID 不撞 DISPLAY/端口。"""

    def __init__(self, path: str = SLOTS_FILE) -> None:
        self.path = path
        self._slots: Dict[str, int] = {}
        self._load()

    def _load(self) -> None:
        try:
            with open(self.path, encoding="utf-8") as fh:
                raw = json.load(fh)
            if isinstance(raw, dict):
                self._slots = {
                    str(k): int(v)
                    for k, v in raw.items()
                    if isinstance(v, int) and 1 <= v <= 999
                }
        except (OSError, json.JSONDecodeError, ValueError):
            self._slots = {}

    def _save(self) -> None:
        directory = os.path.dirname(self.path)
        os.makedirs(directory, exist_ok=True)
        lock_path = self.path + ".lock"
        with open(lock_path, "a+", encoding="utf-8") as lock_fh:
            try:
                fcntl.flock(lock_fh.fileno(), fcntl.LOCK_EX)
            except OSError:
                pass
            fd, tmp = tempfile.mkstemp(dir=directory, prefix=".slots-")
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as fh:
                    json.dump(self._slots, fh, ensure_ascii=False, indent=2)
                    fh.flush()
                    os.fsync(fh.fileno())
                os.replace(tmp, self.path)
            except BaseException:
                try:
                    os.unlink(tmp)
                except OSError:
                    pass
                raise
            finally:
                try:
                    fcntl.flock(lock_fh.fileno(), fcntl.LOCK_UN)
                except OSError:
                    pass

    def all_slots(self) -> Dict[str, int]:
        return dict(self._slots)

    def allocate(self, bot_id: str) -> int:
        if bot_id in self._slots:
            return self._slots[bot_id]
        used = set(self._slots.values())
        legacy = _legacy_numeric_slot(bot_id)
        if legacy is not None and legacy not in used:
            slot = legacy
        else:
            slot = 1
            while slot in used:
                slot += 1
        self._slots[bot_id] = slot
        try:
            self._save()
        except OSError:
            pass
        return slot

    def release(self, bot_id: str) -> None:
        if bot_id in self._slots:
            self._slots.pop(bot_id, None)
            try:
                self._save()
            except OSError:
                pass


def bot_index(bot_id: str, slot: Optional[int] = None) -> int:
    """优先使用显式分配的槽位；回退支持 bot_01 -> 1。"""
    if slot is not None and slot >= 1:
        return int(slot)
    legacy = _legacy_numeric_slot(bot_id)
    if legacy is not None:
        return legacy
    digits = "".join(ch for ch in bot_id if ch.isdigit())
    return int(digits) if digits and int(digits) <= 999 else 1


def rfb_port_for(bot_id: str, slot: Optional[int] = None) -> int:
    return RFB_PORT_BASE + bot_index(bot_id, slot=slot)


def display_for(bot_id: str, slot: Optional[int] = None) -> int:
    return DISPLAY_BASE + bot_index(bot_id, slot=slot)


def ws_port_for(bot_id: str, slot: Optional[int] = None) -> int:
    return WS_PORT_BASE + bot_index(bot_id, slot=slot)


@dataclass(frozen=True)
class BotPaths:
    """单个 Bot 的目录规范（方案二.2）。"""

    root: str
    assets_root: Optional[str] = None

    @property
    def _assets_base(self) -> str:
        return self.assets_root or self.root

    @property
    def home(self) -> str:
        return os.path.join(self.root, "home")

    @property
    def downloads(self) -> str:
        return os.path.join(self._assets_base, "downloads")

    @property
    def artifacts(self) -> str:
        return os.path.join(self._assets_base, "artifacts")

    @property
    def audit(self) -> str:
        return os.path.join(self._assets_base, "audit")

    @property
    def runtime(self) -> str:
        return os.path.join(self.root, "runtime")

    @property
    def xauthority(self) -> str:
        return os.path.join(self.runtime, "Xauthority")

    @property
    def token_file(self) -> str:
        return os.path.join(self.runtime, "token.json")

    @property
    def lease_file(self) -> str:
        """跨进程可见的控制权租约（落盘 + flock），网关重启后可恢复。"""
        return os.path.join(self.runtime, "lease.json")

    @property
    def session_file(self) -> str:
        """关闭前保存的桌面窗口与应用会话状态（重启虚拟屏时自动还原）。"""
        return os.path.join(self.runtime, "session_state.json")

    @property
    def preview_file(self) -> str:
        """关闭前保存的最后桌面预览图（停止状态下零开销展示上次画面）。"""
        return os.path.join(self.runtime, "last_preview.jpg")

    @property
    def spec_file(self) -> str:
        """当前运行虚拟屏的规格版本标记。"""
        return os.path.join(self.runtime, "desktop_spec.json")

    @property
    def avatar_file(self) -> str:
        """当前 Bot 的自定义形象数据（Image-bot / BotAvatarPrefs 12 字段契约）。"""
        return os.path.join(self.runtime, "avatar.json")

    @property
    def actions_log(self) -> str:
        return os.path.join(self.audit, "actions.jsonl")


def paths_for(bot_id: str) -> BotPaths:
    assets_base = os.path.join(HOST_ASSETS_ROOT, bot_id) if HOST_ASSETS_ROOT else None
    return BotPaths(root=os.path.join(DATA_ROOT, bot_id), assets_root=assets_base)


# ---- WSL1 兼容检测与统一浏览器启动配置 --------------------------------------
WSL1_BROWSER_STATUS_FILE = "/tmp/dsh-wsl1-browser.status"

FIREFOX_WSL1_ENV: Dict[str, str] = {
    "MOZ_DISABLE_CONTENT_SANDBOX": "1",
    "MOZ_DISABLE_GMP_SANDBOX": "1",
    "MOZ_DISABLE_RDD_SANDBOX": "1",
    "MOZ_DISABLE_SOCKET_PROCESS_SANDBOX": "1",
}


def is_wsl1() -> bool:
    """检测是否运行在 WSL 1（`4.4.0-*-Microsoft` 无 WSL2 内核）。

    WSL 1 的系统调用翻译层存在两处已知限制：
    1. 跨进程 SysV XShm 抓帧返回全零黑屏 → 需改用 python-xlib ZPixmap；
    2. 现代 Chromium 因缺失 `SO_PEERCRED`/`SCM_CREDENTIALS` 触发 SIGTRAP 秒崩 → 需改用 Firefox ESR。
    """
    explicit = os.environ.get("BOTSCREEN_WSL_VERSION", "").strip()
    if explicit == "1":
        return True
    if explicit == "2":
        return False
    rel = platform.release().lower()
    return "microsoft" in rel and "wsl2" not in rel


def wsl1_browser_install_status() -> str:
    try:
        with open(WSL1_BROWSER_STATUS_FILE, encoding="utf-8") as fh:
            return fh.read().strip().lower()
    except OSError:
        return ""


def ensure_firefox_profile_prefs(home: str, *, wsl1: Optional[bool] = None) -> str:
    """初始化 Bot 隔离 Firefox Profile 及 WSL1/软渲染必需偏好，返回 profile 目录路径。"""
    prof_dir = os.path.join(home, ".config", "firefox-botscreen")
    os.makedirs(prof_dir, exist_ok=True)
    use_wsl1 = is_wsl1() if wsl1 is None else bool(wsl1)
    lines = [
        'user_pref("browser.shell.checkDefaultBrowser", false);',
        'user_pref("browser.startup.homepage_override.mstone", "ignore");',
        'user_pref("toolkit.telemetry.reportingpolicy.firstRun", false);',
        'user_pref("datareporting.policy.firstRunURL", "");',
        'user_pref("datareporting.policy.dataSubmissionPolicyBypassNotification", true);',
        'user_pref("browser.startup.page", 3);',
        'user_pref("layers.acceleration.disabled", true);',
        'user_pref("gfx.webrender.software", true);',
        'user_pref("gfx.x11-egl.force-disabled", true);',
        'user_pref("media.hardware-video-decoding.enabled", false);',
    ]
    if use_wsl1:
        lines.extend([
            # WSL1 netlink/IFF_UP 探测异常会导致 Firefox 误判离线（NS_ERROR_OFFLINE）
            'user_pref("network.manage-offline-status", false);',
            'user_pref("network.connectivity-service.enabled", false);',
            # WSL1 DNS 解析到 IPv6 地址常超时，强制 IPv4
            'user_pref("network.dns.disableIPv6", true);',
            'user_pref("security.sandbox.content.level", 0);',
            # 限制子进程数量，避免 4GB 虚拟机内存飙升
            'user_pref("fission.autostart", false);',
            'user_pref("dom.ipc.processCount", 2);',
            'user_pref("dom.ipc.processCount.webIsolated", 1);',
        ])
    user_js = os.path.join(prof_dir, "user.js")
    content = "\n".join(lines) + "\n"
    try:
        prev = ""
        if os.path.isfile(user_js):
            with open(user_js, encoding="utf-8") as fh:
                prev = fh.read()
        if prev != content:
            with open(user_js, "w", encoding="utf-8") as fh:
                fh.write(content)
    except OSError:
        pass
    return prof_dir


def browser_launch_spec(
    home: str,
    *,
    url: Optional[str] = None,
    app_url: Optional[str] = None,
    restore_session: bool = False,
    x: int = 40,
    y: Optional[int] = None,
    width: Optional[int] = None,
    height: Optional[int] = None,
) -> Tuple[List[str], Dict[str, str], str]:
    """根据当前平台（WSL1 vs WSL2/Linux/macOS）返回 `(argv, extra_env, engine)`。

    `engine` 取值：`"chrome"` | `"firefox"` | `"missing_wsl1_browser"` | `"missing"`。
    """
    win_y = (TOPBAR_HEIGHT + 12) if y is None else int(y)
    win_w = max(320, int(width if width is not None else max(800, SCREEN_WIDTH - 80)))
    win_h = max(
        240,
        int(height if height is not None else max(360, SCREEN_HEIGHT - TOPBAR_HEIGHT - DOCK_MARGIN_BOTTOM - 20)),
    )
    chrome_exe = next(
        (shutil.which(n) for n in ("google-chrome", "chromium", "chromium-browser") if shutil.which(n)),
        None,
    )
    firefox_exe = next(
        (shutil.which(n) for n in ("firefox-esr", "firefox") if shutil.which(n)),
        None,
    )

    wsl1 = is_wsl1()
    if wsl1:
        if not firefox_exe:
            return [], {}, "missing_wsl1_browser"
        prof_dir = ensure_firefox_profile_prefs(home, wsl1=True)
        argv = [
            firefox_exe,
            "--profile",
            prof_dir,
            "--width",
            str(win_w),
            "--height",
            str(win_h),
        ]
        target = app_url or url
        if target:
            argv.append(target)
        return argv, dict(FIREFOX_WSL1_ENV), "firefox"

    if chrome_exe:
        profile = os.path.join(home, ".config", "google-chrome")
        argv = [
            chrome_exe,
            "--no-sandbox",
            "--disable-gpu",
            "--no-first-run",
            "--disable-dev-shm-usage",
        ]
        if restore_session:
            argv.append("--restore-last-session")
        argv.extend([
            f"--user-data-dir={profile}",
            f"--window-position={int(x)},{win_y}",
            f"--window-size={win_w},{win_h}",
        ])
        if app_url:
            argv.append(f"--app={app_url}")
        elif url:
            argv.append(url)
        return argv, {}, "chrome"

    if firefox_exe:
        prof_dir = ensure_firefox_profile_prefs(home, wsl1=False)
        argv = [
            firefox_exe,
            "--profile",
            prof_dir,
            "--width",
            str(win_w),
            "--height",
            str(win_h),
        ]
        target = app_url or url
        if target:
            argv.append(target)
        return argv, {}, "firefox"

    return [], {}, "missing"
