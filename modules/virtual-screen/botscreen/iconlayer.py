"""统一轻量虚拟桌面壳：壁纸 + 桌面图标/文件 + 顶部任务栏 + Dock + 桌面/图标右键菜单。

功能
----
* `botscreen-desktop`：壁纸、固定 Dock（背景层，窗口可覆盖）、应用与 `~/Desktop`
  文件图标、框选、拖拽移动、右键操作；
* `botscreen-topbar`：实时窗口任务栏（每个标签带 × 关闭按钮）+ 右侧时钟；
* `botscreen-menu` + `botscreen-dialog`：桌面/图标右键菜单与重命名/添加文件输入框。

桌面仍由纯 python-xlib + Pillow 单进程实现，不依赖 tint2 / xfdesktop / gvfs。
"""
from __future__ import annotations

import argparse
import json
import os
import select
import shlex
import shutil
import signal
import subprocess
import sys
import time
from typing import Callable, Dict, List, Optional, Tuple

from PIL import Image, ImageDraw, ImageFont
from Xlib import X, XK, Xatom, display as xdisplay, protocol

from .config import (
    SCREEN_HEIGHT,
    SCREEN_WIDTH,
    TOPBAR_HEIGHT,
    browser_launch_spec,
    is_wsl1,
    wsl1_browser_install_status,
)

TILE_W, TILE_H = 100, 96
ICON_PX = 48
ICON_TOP = 6
TEXT_BASELINE = 58
COL_GAP = 18
ROW_GAP = 16
ORIGIN = (18, TOPBAR_HEIGHT + 14)

DOCK_W = 216
DOCK_H = 60
DOCK_BOTTOM_GAP = 10
DOCK_ICON_PX = 40

MENU_W = 208
MENU_ROW_H = 30
MENU_SEP_H = 9
MENU_PAD_Y = 6

DIALOG_W = 480
DIALOG_H = 166

MOVE_THRESHOLD = 4
MAX_DESKTOP_ICONS = 80

IMAGE_EXTS = {
    ".png", ".jpg", ".jpeg", ".webp", ".gif", ".bmp", ".svg", ".ico", ".tif", ".tiff",
}
TEXT_EXTS = {
    ".txt", ".md", ".markdown", ".csv", ".json", ".log", ".yaml", ".yml", ".toml",
    ".ini", ".conf", ".py", ".js", ".mjs", ".ts", ".tsx", ".jsx", ".html", ".htm",
    ".css", ".sh", ".xml", ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx",
}

FONT_CANDIDATES = (
    "/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc",
    "/usr/share/fonts/noto-cjk/NotoSansCJK-Regular.ttc",
    "/usr/share/fonts/noto-cjk/NotoSansCJK-Regular.ttc",
    "/usr/share/fonts/truetype/wqy/wqy-microhei.ttc",
    "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
)

SKIP_TASKBAR_CLASSES = {
    "botscreen-desktop",
    "botscreen-topbar",
    "botscreen-dock",
    "botscreen-menu",
    "botscreen-dialog",
    "botscreen-toast",
    "xfdesktop",
    "tint2",
    "xfce4-panel",
}
SKIP_TASKBAR_TYPES = {
    "_NET_WM_WINDOW_TYPE_DESKTOP",
    "_NET_WM_WINDOW_TYPE_DOCK",
    "_NET_WM_WINDOW_TYPE_SPLASH",
    "_NET_WM_WINDOW_TYPE_NOTIFICATION",
    "_NET_WM_WINDOW_TYPE_TOOLTIP",
}

_FONT_CACHE: Dict[int, ImageFont.ImageFont] = {}
_ICON_CACHE: Dict[Tuple[str, int], Optional[Image.Image]] = {}


def _font(size: int = 13) -> ImageFont.ImageFont:
    cached = _FONT_CACHE.get(size)
    if cached is not None:
        return cached
    for path in FONT_CANDIDATES:
        if os.path.exists(path):
            try:
                f = ImageFont.truetype(path, size)
                _FONT_CACHE[size] = f
                return f
            except OSError:
                continue
    f = ImageFont.load_default()
    _FONT_CACHE[size] = f
    return f


def _resized_icon(path: str, size: int) -> Optional[Image.Image]:
    key = (path, size)
    if key in _ICON_CACHE:
        return _ICON_CACHE[key]
    icon: Optional[Image.Image] = None
    if os.path.exists(path):
        try:
            icon = Image.open(path).convert("RGBA").resize((size, size), Image.LANCZOS)
        except OSError:
            icon = None
    _ICON_CACHE[key] = icon
    return icon


def _chrome_bin() -> str:
    for name in ("google-chrome", "chromium", "chromium-browser"):
        if shutil.which(name):
            return name
    return "google-chrome"


def _terminal_cmd() -> str:
    if shutil.which("xfce4-terminal"):
        return "xfce4-terminal --geometry=105x24"
    if shutil.which("xterm"):
        return f"xterm -fa Monospace -fs 11 -geometry 105x24+60+{TOPBAR_HEIGHT + 16}"
    return "x-terminal-emulator"


def _filemgr_cmd(target: str) -> str:
    q_target = shlex.quote(target)
    for name in ("pcmanfm", "thunar", "nautilus", "nemo"):
        if shutil.which(name):
            return f"{name} {q_target}"
    return f"xdg-open {q_target}"


def _open_path_cmd(path: str) -> str:
    if os.path.isdir(path):
        return _filemgr_cmd(path)
    return f"xdg-open {shlex.quote(path)}"


def _chrome_cmd(_home: str) -> str:
    return "__browser__"


def _search_cmd(_home: str, _assets: str) -> str:
    return "__search__"


def _desktop_dir(home: str) -> str:
    return os.path.join(home, "Desktop")


def file_icon_name(path: str) -> str:
    if os.path.isdir(path):
        return "folder.png"
    ext = os.path.splitext(path)[1].lower()
    if ext in IMAGE_EXTS:
        return "image.png"
    if ext in TEXT_EXTS:
        return "textfile.png"
    return "file.png"


def desktop_app_items(home: str) -> List[dict]:
    return [
        {
            "id": "app-browser", "label": "浏览器", "name": "浏览器",
            "icon": "chrome.png", "cmd": _chrome_cmd(home), "is_app": True, "kind": "app",
        },
        {
            "id": "app-terminal", "label": "终端", "name": "终端",
            "icon": "terminal.png", "cmd": _terminal_cmd(), "is_app": True, "kind": "app",
        },
        {
            "id": "app-home", "label": "主文件夹", "name": "主文件夹",
            "icon": "folder.png", "cmd": _filemgr_cmd(home), "is_app": True, "kind": "dir", "path": home,
        },
        {
            "id": "app-fs", "label": "文件系统", "name": "文件系统",
            "icon": "drive.png", "cmd": _filemgr_cmd("/"), "is_app": True, "kind": "dir", "path": "/",
        },
    ]


def scan_desktop_files(home: str) -> List[dict]:
    desktop_dir = _desktop_dir(home)
    try:
        os.makedirs(desktop_dir, exist_ok=True)
    except OSError:
        return []
    entries: List[dict] = []
    try:
        with os.scandir(desktop_dir) as it:
            for entry in it:
                name = entry.name
                if name.startswith(".") or name.startswith("~$"):
                    continue
                path = os.path.join(desktop_dir, name)
                is_dir = False
                try:
                    is_dir = entry.is_dir(follow_symlinks=True)
                except OSError:
                    pass
                entries.append(
                    {
                        "entry_name": name,
                        "entry_is_dir": is_dir,
                        "entry_mtime": entry.stat(follow_symlinks=False).st_mtime if entry.is_symlink() else 0,
                    }
                )
    except OSError:
        return []
    entries.sort(key=lambda e: (not e["entry_is_dir"], e["entry_name"].lower()))
    items: List[dict] = []
    for ent in entries[:MAX_DESKTOP_ICONS]:
        name = ent["entry_name"]
        path = os.path.join(desktop_dir, name)
        items.append(
            {
                "id": f"file:{name}",
                "label": name,
                "name": name,
                "icon": file_icon_name(path),
                "cmd": _open_path_cmd(path),
                "is_app": False,
                "kind": "dir" if ent["entry_is_dir"] else "file",
                "path": path,
            }
        )
    return items


def desktop_items(home: str) -> List[dict]:
    return desktop_app_items(home) + scan_desktop_files(home)


def topbar_launchers(home: str) -> List[dict]:
    """保留函数供旧调用方兼容；顶部栏已移除快捷启动按钮。"""
    return []


def dock_items(home: str, assets: str) -> List[dict]:
    return [
        {"id": "browser", "label": "浏览器", "icon": "chrome.png", "cmd": _chrome_cmd(home)},
        {"id": "terminal", "label": "终端", "icon": "terminal.png", "cmd": _terminal_cmd()},
        {"id": "files", "label": "文件", "icon": "folder.png", "cmd": _filemgr_cmd(home)},
    ]


def _fallback_wallpaper(sw: int, sh: int) -> Image.Image:
    """无壁纸资源时生成统一的深蓝灰渐变背景。"""
    img = Image.new("RGB", (sw, sh), (15, 22, 32))
    draw = ImageDraw.Draw(img)
    for y in range(sh):
        t = y / max(1, sh - 1)
        draw.line(
            [(0, y), (sw, y)],
            fill=(int(16 + 10 * t), int(24 + 14 * t), int(36 + 18 * t)),
        )
    return img


def render_tile(
    wall: Image.Image,
    x: int,
    y: int,
    icon_path: str,
    label: str,
    selected: bool = False,
) -> Image.Image:
    """裁壁纸做底 + 选中高亮 + 图标和带阴影文字，保证与桌面无缝融合。"""
    tile = wall.crop((x, y, x + TILE_W, y + TILE_H)).convert("RGBA")
    if selected:
        overlay = Image.new("RGBA", (TILE_W, TILE_H), (0, 0, 0, 0))
        od = ImageDraw.Draw(overlay)
        od.rounded_rectangle(
            [3, 1, TILE_W - 4, TILE_H - 2],
            radius=10,
            fill=(64, 140, 255, 92),
            outline=(132, 188, 255, 230),
            width=1,
        )
        tile = Image.alpha_composite(tile, overlay)

    icon = _resized_icon(icon_path, ICON_PX)
    if icon is not None:
        tile.alpha_composite(icon, ((TILE_W - ICON_PX) // 2, ICON_TOP))

    draw = ImageDraw.Draw(tile)
    font = _font(13)
    shown = _truncate_text(draw, label, font, TILE_W - 8)
    width = draw.textlength(shown, font=font)
    tx = (TILE_W - width) / 2
    for dx, dy in ((-1, 0), (1, 0), (0, -1), (0, 1), (-1, -1), (1, 1)):
        draw.text((tx + dx, TEXT_BASELINE + dy), shown, font=font, fill=(0, 0, 0, 235))
    draw.text((tx, TEXT_BASELINE), shown, font=font, fill=(250, 252, 255, 255))
    return tile.convert("RGB")


def render_dock(
    wall: Image.Image,
    dock_x: int,
    dock_y: int,
    items: List[dict],
    assets: str,
) -> Tuple[Image.Image, List[dict]]:
    """渲染底部圆角 Dock（用对应区域壁纸合成实现 24 位色深圆角透明效果）。"""
    base = wall.crop((dock_x, dock_y, dock_x + DOCK_W, dock_y + DOCK_H)).convert("RGBA")
    overlay = Image.new("RGBA", (DOCK_W, DOCK_H), (0, 0, 0, 0))
    draw = ImageDraw.Draw(overlay)
    draw.rounded_rectangle(
        [0, 0, DOCK_W - 1, DOCK_H - 1],
        radius=16,
        fill=(11, 14, 19, 214),
        outline=(64, 76, 92, 210),
        width=1,
    )
    img = Image.alpha_composite(base, overlay)

    count = max(1, len(items))
    pad_x = 18
    inner_w = DOCK_W - pad_x * 2
    slot_w = inner_w / count
    hits: List[dict] = []
    for idx, item in enumerate(items):
        sx0 = int(pad_x + idx * slot_w)
        sx1 = int(pad_x + (idx + 1) * slot_w)
        ix = sx0 + (sx1 - sx0 - DOCK_ICON_PX) // 2
        iy = (DOCK_H - DOCK_ICON_PX) // 2
        ic = _resized_icon(os.path.join(assets, item["icon"]), DOCK_ICON_PX)
        if ic is not None:
            img.alpha_composite(ic, (ix, iy))
        hits.append({"x0": sx0, "x1": sx1, "cmd": item["cmd"], "label": item["label"]})
    return img.convert("RGB"), hits


def _truncate_text(draw: ImageDraw.ImageDraw, text: str, font: ImageFont.ImageFont, max_w: float) -> str:
    if draw.textlength(text, font=font) <= max_w:
        return text
    ell = "…"
    out = text
    while len(out) > 1 and draw.textlength(out + ell, font=font) > max_w:
        out = out[:-1]
    return out + ell


def _load_small_icon(path: str, size: int = 16) -> Optional[Image.Image]:
    return _resized_icon(path, size)


def _layout_path(home: str) -> str:
    return os.path.join(home, ".config", "botscreen", "desktop-layout.json")


def load_layout(home: str) -> Dict[str, Tuple[int, int]]:
    out: Dict[str, Tuple[int, int]] = {}
    try:
        with open(_layout_path(home), "r", encoding="utf-8") as fh:
            raw = json.load(fh)
        if isinstance(raw, dict):
            for key, val in raw.items():
                if isinstance(val, (list, tuple)) and len(val) == 2:
                    out[str(key)] = (int(val[0]), int(val[1]))
    except (OSError, ValueError, TypeError):
        pass
    return out


def save_layout(home: str, positions: Dict[str, Tuple[int, int]]) -> None:
    path = _layout_path(home)
    try:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump({k: [int(v[0]), int(v[1])] for k, v in positions.items()}, fh, ensure_ascii=False)
        os.replace(tmp, path)
    except OSError:
        pass


def _unique_child(parent: str, name: str) -> str:
    target = os.path.join(parent, name)
    if not os.path.exists(target):
        return target
    stem, ext = os.path.splitext(name)
    if not ext and stem == name:
        stem, ext = name, ""
    idx = 2
    while True:
        candidate = os.path.join(parent, f"{stem} {idx}{ext}")
        if not os.path.exists(candidate):
            return candidate
        idx += 1


def _trash_path(home: str, path: str) -> Tuple[bool, str]:
    if not os.path.exists(path) and not os.path.islink(path):
        return False, "文件已不存在"
    gio = shutil.which("gio")
    if gio:
        try:
            run_env = dict(os.environ)
            run_env["HOME"] = home
            run_env.pop("XDG_DATA_HOME", None)
            res = subprocess.run(
                [gio, "trash", path],
                env=run_env,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=8,
            )
            if res.returncode == 0:
                return True, ""
        except (OSError, subprocess.SubprocessError):
            pass
    try:
        trash_root = os.path.join(home, ".local", "share", "Trash")
        files_dir = os.path.join(trash_root, "files")
        info_dir = os.path.join(trash_root, "info")
        os.makedirs(files_dir, exist_ok=True)
        os.makedirs(info_dir, exist_ok=True)
        base = os.path.basename(path.rstrip("/")) or "item"
        dest = _unique_child(files_dir, base)
        shutil.move(path, dest)
        info = os.path.join(info_dir, os.path.basename(dest) + ".trashinfo")
        try:
            from urllib.parse import quote
            with open(info, "w", encoding="utf-8") as fh:
                fh.write("[Trash Info]\n")
                fh.write(f"Path={quote(path)}\n")
                fh.write("DeletionDate=" + time.strftime("%Y-%m-%dT%H:%M:%S") + "\n")
        except OSError:
            pass
        return True, ""
    except OSError as exc:
        return False, f"移入回收站失败: {exc}"


def _human_size(size: int) -> str:
    value = float(size)
    for unit in ("B", "KB", "MB", "GB"):
        if value < 1024 or unit == "GB":
            return f"{value:.0f} {unit}" if unit == "B" else f"{value:.1f} {unit}"
        value /= 1024
    return f"{size} B"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--display", default=os.environ.get("DISPLAY", ":0"))
    ap.add_argument("--home", required=True)
    ap.add_argument("--assets", required=True)
    ap.add_argument("--double-click-ms", type=int, default=450)
    args = ap.parse_args()

    dpy = xdisplay.Display(args.display)
    screen = dpy.screen()
    root = screen.root
    depth = screen.root_depth
    sw, sh = screen.width_in_pixels, screen.height_in_pixels

    def _atom(name: str):
        try:
            return dpy.get_atom(name)
        except Exception:  # noqa: BLE001
            from Xlib.Xatom import Atom as _A
            return _A(dpy.intern_atom(name))

    a_wm_type = _atom("_NET_WM_WINDOW_TYPE")
    a_desktop = _atom("_NET_WM_WINDOW_TYPE_DESKTOP")
    a_dock = _atom("_NET_WM_WINDOW_TYPE_DOCK")
    a_popup_menu = _atom("_NET_WM_WINDOW_TYPE_POPUP_MENU")
    a_wm_state = _atom("_NET_WM_STATE")
    a_state_above = _atom("_NET_WM_STATE_ABOVE")
    a_state_below = _atom("_NET_WM_STATE_BELOW")
    a_state_sticky = _atom("_NET_WM_STATE_STICKY")
    a_state_skip_tb = _atom("_NET_WM_STATE_SKIP_TASKBAR")
    a_state_skip_pg = _atom("_NET_WM_STATE_SKIP_PAGER")
    a_state_hidden = _atom("_NET_WM_STATE_HIDDEN")
    a_client_list = _atom("_NET_CLIENT_LIST")
    a_active_win = _atom("_NET_ACTIVE_WINDOW")
    a_net_wm_name = _atom("_NET_WM_NAME")
    a_net_close = _atom("_NET_CLOSE_WINDOW")
    a_change_state = _atom("WM_CHANGE_STATE")

    wall_path = os.path.join(args.assets, "wallpaper.png")
    try:
        wall = Image.open(wall_path).convert("RGB").resize((sw, sh), Image.LANCZOS)
    except OSError:
        wall = _fallback_wallpaper(sw, sh)

    # 图标落点约束：顶部让开任务栏，底部给 Dock 留视觉空间（全屏窗口仍可盖住 Dock）。
    ICON_MIN_X, ICON_MIN_Y = 6, TOPBAR_HEIGHT + 6
    ICON_MAX_X = max(ICON_MIN_X, sw - TILE_W - 6)
    ICON_MAX_Y = max(ICON_MIN_Y, sh - TILE_H - DOCK_H - DOCK_BOTTOM_GAP - 8)

    desktop_dir = _desktop_dir(args.home)
    try:
        os.makedirs(desktop_dir, exist_ok=True)
    except OSError:
        pass

    gc = root.create_gc()

    # ---- 1. 桌面窗口 ---------------------------------------------------------
    desktop_win = root.create_window(
        0, 0, sw, sh, 0, depth, X.InputOutput, X.CopyFromParent,
        background_pixel=screen.black_pixel,
        event_mask=(
            X.ExposureMask
            | X.ButtonPressMask
            | X.ButtonReleaseMask
            | X.PointerMotionMask
        ),
    )
    desktop_win.set_wm_class("botscreen-desktop", "BotScreen")
    desktop_win.set_wm_name("BotScreen Desktop")
    desktop_win.change_property(a_wm_type, Xatom.ATOM, 32, [a_desktop])
    desktop_win.change_property(
        a_wm_state, Xatom.ATOM, 32, [a_state_below, a_state_sticky, a_state_skip_tb, a_state_skip_pg]
    )
    desktop_win.map()

    # ---- 2. 顶部任务栏 -------------------------------------------------------
    bar_h = TOPBAR_HEIGHT
    topbar_win = root.create_window(
        0, 0, sw, bar_h, 0, depth, X.InputOutput, X.CopyFromParent,
        background_pixel=screen.black_pixel,
        event_mask=X.ExposureMask | X.ButtonPressMask,
    )
    topbar_win.set_wm_class("botscreen-topbar", "BotScreen")
    topbar_win.set_wm_name("BotScreen Topbar")
    topbar_win.change_property(a_wm_type, Xatom.ATOM, 32, [a_dock])
    topbar_win.change_property(
        a_wm_state, Xatom.ATOM, 32, [a_state_above, a_state_sticky, a_state_skip_tb, a_state_skip_pg]
    )
    topbar_win.change_property(a_strut := _atom("_NET_WM_STRUT"), Xatom.CARDINAL, 32, [0, 0, bar_h, 0])
    topbar_win.change_property(
        _atom("_NET_WM_STRUT_PARTIAL"), Xatom.CARDINAL, 32,
        [0, 0, bar_h, 0, 0, 0, 0, 0, 0, sw - 1, 0, 0],
    )
    topbar_win.map()
    topbar_win.configure(x=0, y=0, width=sw, height=bar_h, stack_mode=X.Above)

    # ---- 3. 底部 Dock：固定绘制在桌面背景层，不再是独立窗口 --------------------
    # Dock 与壁纸同属桌面窗口：普通窗口、最大化窗口、全屏窗口覆盖到屏幕底部时，
    # Dock 会像桌面图标一样被自然盖住；窗口移开后随桌面重绘重新露出，位置始终固定。
    dock_x = (sw - DOCK_W) // 2
    dock_y = sh - DOCK_H - DOCK_BOTTOM_GAP
    dock_img, dock_hits = render_dock(wall, dock_x, dock_y, dock_items(args.home, args.assets), args.assets)

    # ---- 4. 右键菜单窗口 -----------------------------------------------------
    menu_win = root.create_window(
        0, 0, MENU_W, 10, 0, depth, X.InputOutput, X.CopyFromParent,
        override_redirect=True,
        background_pixel=screen.black_pixel,
        event_mask=X.ExposureMask | X.ButtonPressMask | X.PointerMotionMask | X.LeaveWindowMask,
    )
    menu_win.set_wm_class("botscreen-menu", "BotScreen")
    menu_win.change_property(a_wm_type, Xatom.ATOM, 32, [a_popup_menu])
    menu_state: Dict[str, object] = {"open": False, "hover": -1, "rows": [], "entries": [], "target": None}

    # ---- 5. 输入对话框（重命名 / 添加文件） -----------------------------------
    dialog_win = root.create_window(
        0, 0, DIALOG_W, DIALOG_H, 0, depth, X.InputOutput, X.CopyFromParent,
        override_redirect=True,
        background_pixel=screen.black_pixel,
        event_mask=X.ExposureMask | X.ButtonPressMask | X.KeyPressMask,
    )
    dialog_win.set_wm_class("botscreen-dialog", "BotScreen")
    dialog_win.change_property(a_wm_type, Xatom.ATOM, 32, [a_popup_menu])
    dialog_state: Dict[str, object] = {
        "open": False, "title": "", "prompt": "", "value": "",
        "on_ok": None, "hits": [], "select_all": False,
    }

    # ---- 6. 提示条 -----------------------------------------------------------
    toast_win = root.create_window(
        0, 0, 10, 10, 0, depth, X.InputOutput, X.CopyFromParent,
        override_redirect=True,
        background_pixel=screen.black_pixel,
        event_mask=X.ExposureMask | X.ButtonPressMask,
    )
    toast_win.set_wm_class("botscreen-toast", "BotScreen")
    toast_win.change_property(a_wm_type, Xatom.ATOM, 32, [a_popup_menu])
    toast_state: Dict[str, object] = {"open": False, "text": "", "level": "info", "until": 0.0, "w": 10, "h": 34}

    # 监听根窗口属性变更（窗口打开/关闭/焦点切换实时同步顶部任务栏）
    try:
        root.change_attributes(event_mask=X.PropertyChangeMask)
    except Exception:  # noqa: BLE001
        pass
    dpy.sync()

    # ---- 桌面图标状态 / 持久化位置 -------------------------------------------
    positions = load_layout(args.home)
    desktop_items_state: List[dict] = []
    selected_ids = set()
    desktop_dir_sig: Optional[int] = None

    def clamp_pos(x: int, y: int) -> Tuple[int, int]:
        return max(ICON_MIN_X, min(ICON_MAX_X, int(x))), max(ICON_MIN_Y, min(ICON_MAX_Y, int(y)))

    def next_free_position(occupied: List[Tuple[int, int]]) -> Tuple[int, int]:
        for col in range(12):
            for row in range(5):
                x = ORIGIN[0] + col * (TILE_W + COL_GAP)
                y = ORIGIN[1] + row * (TILE_H + ROW_GAP)
                if all(abs(x - ox) >= 44 or abs(y - oy) >= 40 for ox, oy in occupied):
                    return clamp_pos(x, y)
        return clamp_pos(ORIGIN[0] + len(occupied) * 24, sh - TILE_H - 96)

    def reload_desktop_items() -> None:
        nonlocal desktop_dir_sig
        try:
            desktop_dir_sig = os.stat(desktop_dir).st_mtime_ns
        except OSError:
            desktop_dir_sig = None
        raw_items = desktop_app_items(args.home) + scan_desktop_files(args.home)
        known_ids = {it["id"] for it in raw_items}
        # 清理已删除文件的位置记录，避免布局文件无限增长。
        for stale in [k for k in positions if k.startswith("file:") and k not in known_ids]:
            positions.pop(stale, None)
        occupied: List[Tuple[int, int]] = []
        present_ids = set()
        unplaced: List[dict] = []
        # 第一遍：先固定所有已有位置，避免新文件抢占后面带位置文件的格子。
        for item in raw_items:
            iid = item["id"]
            saved = positions.get(iid)
            if saved is not None:
                pos = clamp_pos(saved[0], saved[1])
                positions[iid] = pos
                occupied.append(pos)
                item["x"], item["y"] = pos
                present_ids.add(iid)
            else:
                unplaced.append(item)
        # 第二遍：新出现的文件/应用自动找最近的空格子。
        for item in unplaced:
            pos = next_free_position(occupied)
            positions[item["id"]] = pos
            occupied.append(pos)
            item["x"], item["y"] = pos
            present_ids.add(item["id"])
        selected_ids.intersection_update(present_ids)
        desktop_items_state[:] = raw_items

    def find_item(item_id: Optional[str]) -> Optional[dict]:
        if not item_id:
            return None
        for it in desktop_items_state:
            if it["id"] == item_id:
                return it
        return None

    def item_at(px: int, py: int) -> Optional[dict]:
        for it in reversed(desktop_items_state):
            if it["x"] <= px < it["x"] + TILE_W and it["y"] <= py < it["y"] + TILE_H:
                return it
        return None

    def icons_in_rect(x0: int, y0: int, x1: int, y1: int) -> set:
        lx, hx = min(x0, x1), max(x0, x1)
        ly, hy = min(y0, y1), max(y0, y1)
        return {
            it["id"] for it in desktop_items_state
            if lx < it["x"] + TILE_W and hx > it["x"] and ly < it["y"] + TILE_H and hy > it["y"]
        }

    def persist_layout() -> None:
        save_layout(args.home, {it["id"]: (it["x"], it["y"]) for it in desktop_items_state})

    # 拖拽 / 框选状态
    drag_state: Dict[str, object] = {
        "mode": None,  # None | pending_icon | icon | select
        "start": (0, 0),
        "cur": (0, 0),
        "icon_id": None,
        "orig": {},
        "moved": False,
        "base": set(),
    }

    def paint_desktop() -> None:
        composite = wall.copy()
        for it in desktop_items_state:
            x, y = it["x"], it["y"]
            tile = render_tile(
                wall, x, y,
                os.path.join(args.assets, it["icon"]),
                it["label"],
                selected=it["id"] in selected_ids,
            )
            composite.paste(tile, (x, y))
        # Dock 固定贴在桌面背景层（非独立窗口），窗口盖上来时自然被遮住。
        composite.paste(dock_img, (dock_x, dock_y))
        if drag_state["mode"] == "select" and drag_state["moved"]:
            sx, sy = drag_state["start"]
            cx, cy = drag_state["cur"]
            x0, x1 = sorted((sx, cx))
            y0, y1 = sorted((sy, cy))
            overlay = Image.new("RGBA", (sw, sh), (0, 0, 0, 0))
            od = ImageDraw.Draw(overlay)
            od.rectangle([x0, y0, x1, y1], fill=(72, 142, 255, 58), outline=(155, 202, 255, 235), width=1)
            composite = Image.alpha_composite(composite.convert("RGBA"), overlay).convert("RGB")
        data = composite.tobytes("raw", "BGRX")
        stride = sw * 4
        band = 32
        for y0 in range(0, sh, band):
            hb = min(band, sh - y0)
            desktop_win.put_image(
                gc, 0, y0, sw, hb, X.ZPixmap, depth, 0,
                data[y0 * stride:(y0 + hb) * stride],
            )
        dpy.sync()

    # ---- 右键菜单 ------------------------------------------------------------
    def paint_menu() -> None:
        if not menu_state["open"]:
            return
        entries: List[dict] = list(menu_state["entries"])  # type: ignore[arg-type]
        menu_h = MENU_PAD_Y * 2 + sum(MENU_SEP_H if e["kind"] == "sep" else MENU_ROW_H for e in entries)
        img = Image.new("RGB", (MENU_W, menu_h), (20, 26, 35))
        draw = ImageDraw.Draw(img)
        draw.rectangle([0, 0, MENU_W - 1, menu_h - 1], outline=(64, 78, 96), width=1)
        f_menu = _font(13)
        cy = MENU_PAD_Y
        rows: List[dict] = []
        for idx, entry in enumerate(entries):
            if entry["kind"] == "sep":
                my = cy + MENU_SEP_H // 2
                draw.line([(10, my), (MENU_W - 10, my)], fill=(48, 60, 76))
                cy += MENU_SEP_H
                continue
            y0, y1 = cy, cy + MENU_ROW_H
            hovered = idx == menu_state["hover"]
            if hovered:
                draw.rounded_rectangle([5, y0 + 2, MENU_W - 6, y1 - 2], radius=5, fill=(44, 112, 210))
            draw.text(
                (14, y0 + 6), entry["label"], font=f_menu,
                fill=(245, 249, 255) if hovered else (218, 228, 238),
            )
            rows.append({"idx": idx, "id": entry["id"], "y0": y0, "y1": y1})
            cy = y1
        menu_state["rows"] = rows
        menu_win.put_image(gc, 0, 0, MENU_W, menu_h, X.ZPixmap, depth, 0, img.tobytes("raw", "BGRX"))
        dpy.sync()

    def close_menu() -> None:
        if not menu_state["open"]:
            return
        menu_state["open"] = False
        menu_state["hover"] = -1
        menu_state["target"] = None
        try:
            menu_win.unmap()
            dpy.sync()
        except Exception:  # noqa: BLE001
            pass

    def open_menu(px: int, py: int, entries: List[dict], target: Optional[str] = None) -> None:
        menu_h = MENU_PAD_Y * 2 + sum(MENU_SEP_H if e["kind"] == "sep" else MENU_ROW_H for e in entries)
        max_x = max(0, sw - MENU_W - 6)
        max_y = max(TOPBAR_HEIGHT + 4, sh - menu_h - 8)
        mx = max(6, min(max_x, int(px)))
        my = max(TOPBAR_HEIGHT + 4, min(max_y, int(py)))
        menu_state.update(open=True, hover=-1, entries=entries, target=target)
        menu_win.configure(x=mx, y=my, width=MENU_W, height=menu_h, stack_mode=X.Above)
        menu_win.map()
        paint_menu()

    def desktop_menu_entries() -> List[dict]:
        return [
            {"kind": "item", "id": "new_file", "label": "新建文本文件"},
            {"kind": "item", "id": "new_folder", "label": "新建文件夹"},
            {"kind": "item", "id": "add_file", "label": "添加文件…"},
            {"kind": "sep"},
            {"kind": "item", "id": "select_all", "label": "全选"},
            {"kind": "item", "id": "show_desktop", "label": "显示桌面"},
            {"kind": "item", "id": "refresh", "label": "刷新桌面"},
        ]

    def icon_menu_entries(item: dict) -> List[dict]:
        entries = [{"kind": "item", "id": "open", "label": "打开"}]
        if not item["is_app"]:
            entries.extend([
                {"kind": "item", "id": "rename", "label": "重命名"},
                {"kind": "item", "id": "trash", "label": "移到回收站"},
                {"kind": "sep"},
            ])
        entries.append({"kind": "item", "id": "properties", "label": "属性"})
        return entries

    # ---- 对话框 --------------------------------------------------------------
    def paint_dialog() -> None:
        if not dialog_state["open"]:
            return
        img = Image.new("RGB", (DIALOG_W, DIALOG_H), (22, 28, 37))
        draw = ImageDraw.Draw(img)
        draw.rectangle([0, 0, DIALOG_W - 1, DIALOG_H - 1], outline=(72, 88, 108), width=1)
        draw.text((20, 14), str(dialog_state["title"]), font=_font(15), fill=(240, 246, 252))
        draw.text((20, 42), str(dialog_state["prompt"]), font=_font(12), fill=(160, 174, 190))

        field = [20, 66, DIALOG_W - 21, 102]
        draw.rounded_rectangle(field, radius=8, fill=(14, 19, 26), outline=(76, 136, 224), width=1)
        value = str(dialog_state["value"])
        f_in = _font(14)
        max_text_w = DIALOG_W - 56
        shown = value
        if draw.textlength(shown, font=f_in) > max_text_w:
            while len(shown) > 1 and draw.textlength("…" + shown, font=f_in) > max_text_w:
                shown = shown[1:]
            shown = "…" + shown
        selected_all = bool(dialog_state.get("select_all")) and bool(value)
        if selected_all:
            tw_sel = draw.textlength(shown, font=f_in)
            draw.rounded_rectangle([27, 71, 35 + tw_sel, 97], radius=4, fill=(44, 112, 210))
        color = (236, 242, 249) if value else (112, 126, 142)
        draw.text((32, 75), shown if value else "请输入…", font=f_in, fill=color)
        if value and not selected_all:
            caret_x = 32 + draw.textlength(shown, font=f_in) + 1
            draw.line([(caret_x, 73), (caret_x, 95)], fill=(130, 190, 255), width=1)

        f_btn = _font(13)
        cancel = [DIALOG_W - 188, 118, DIALOG_W - 106, 148]
        ok = [DIALOG_W - 94, 118, DIALOG_W - 20, 148]
        draw.rounded_rectangle(cancel, radius=8, fill=(34, 43, 56), outline=(60, 74, 92))
        draw.rounded_rectangle(ok, radius=8, fill=(44, 112, 210), outline=(84, 146, 235))
        for rect, label, fg in ((cancel, "取消", (220, 230, 240)), (ok, "确定", (255, 255, 255))):
            tw = draw.textlength(label, font=f_btn)
            draw.text(
                (rect[0] + (rect[2] - rect[0] - tw) / 2, rect[1] + 8),
                label, font=f_btn, fill=fg,
            )
        dialog_state["hits"] = [
            {"id": "cancel", "x0": cancel[0], "x1": cancel[2], "y0": cancel[1], "y1": cancel[3]},
            {"id": "ok", "x0": ok[0], "x1": ok[2], "y0": ok[1], "y1": ok[3]},
        ]
        raw = img.tobytes("raw", "BGRX")
        stride = DIALOG_W * 4
        band = 56
        for y0 in range(0, DIALOG_H, band):
            hb = min(band, DIALOG_H - y0)
            dialog_win.put_image(
                gc, 0, y0, DIALOG_W, hb, X.ZPixmap, depth, 0,
                raw[y0 * stride:(y0 + hb) * stride],
            )
        dpy.sync()

    def close_dialog() -> None:
        if not dialog_state["open"]:
            return
        dialog_state["open"] = False
        dialog_state["on_ok"] = None
        try:
            dialog_win.unmap()
            dpy.sync()
        except Exception:  # noqa: BLE001
            pass

    def open_dialog(title: str, prompt: str, initial: str, on_ok: Callable[[str], object]) -> None:
        x = max(0, (sw - DIALOG_W) // 2)
        y = max(TOPBAR_HEIGHT + 10, (sh - DIALOG_H) // 2 - 30)
        dialog_state.update(
            open=True, title=title, prompt=prompt, value=initial, on_ok=on_ok, hits=[],
            select_all=False,
        )
        dialog_win.configure(x=x, y=y, width=DIALOG_W, height=DIALOG_H, stack_mode=X.Above)
        dialog_win.map()
        try:
            dialog_win.set_input_focus(X.RevertToParent, X.CurrentTime)
        except Exception:  # noqa: BLE001
            pass
        paint_dialog()

    def confirm_dialog() -> None:
        callback = dialog_state.get("on_ok")
        value = str(dialog_state.get("value") or "")
        if callable(callback):
            keep_going = callback(value)
            if keep_going is False:
                return
        close_dialog()

    # ---- 任务栏 --------------------------------------------------------------
    def query_tasks() -> Tuple[List[dict], int]:
        tasks: List[dict] = []
        active_id = 0
        try:
            act_prop = root.get_full_property(a_active_win, 0)
            if act_prop and act_prop.value:
                active_id = int(act_prop.value[0])
            prop = root.get_full_property(a_client_list, 0)
            wids = list(prop.value) if (prop and prop.value) else []
        except Exception:  # noqa: BLE001
            return tasks, active_id

        for wid in wids:
            if int(wid) in (desktop_win.id, topbar_win.id, menu_win.id, toast_win.id, dialog_win.id):
                continue
            try:
                w = dpy.create_resource_object("window", int(wid))
                t_prop = w.get_full_property(a_wm_type, 0)
                if t_prop and t_prop.value:
                    tnames = {dpy.get_atom_name(int(a)) for a in t_prop.value}
                    if tnames & SKIP_TASKBAR_TYPES:
                        continue
                cls_raw = w.get_wm_class()
                cls_lower = [str(c).lower() for c in cls_raw] if cls_raw else []
                if any(c in SKIP_TASKBAR_CLASSES for c in cls_lower):
                    continue
                s_prop = w.get_full_property(a_wm_state, 0)
                states = set(int(a) for a in (s_prop.value if (s_prop and s_prop.value) else []))
                if int(a_state_skip_tb) in states:
                    continue
                minimized = int(a_state_hidden) in states
                title = ""
                np = w.get_full_property(a_net_wm_name, 0)
                if np and np.value:
                    title = np.value.decode("utf-8", errors="ignore").strip() if isinstance(np.value, bytes) else str(np.value).strip()
                if not title:
                    raw_n = w.get_wm_name()
                    if isinstance(raw_n, bytes):
                        title = raw_n.decode("utf-8", errors="ignore").strip()
                    elif raw_n:
                        title = str(raw_n).strip()
                if not title:
                    title = cls_raw[1] if (cls_raw and len(cls_raw) > 1) else "Window"
                tasks.append({
                    "wid": int(wid),
                    "title": title[:60],
                    "active": int(wid) == active_id and not minimized,
                    "minimized": minimized,
                })
            except Exception:  # noqa: BLE001
                continue
        return tasks, active_id

    topbar_hits: List[dict] = []
    last_bar_sig = None

    def paint_topbar(force: bool = False) -> None:
        nonlocal topbar_hits, last_bar_sig
        tasks, active_id = query_tasks()
        clock_str = time.strftime("%m-%d %H:%M")
        sig = (clock_str, active_id, tuple((t["wid"], t["title"], t["active"], t["minimized"]) for t in tasks))
        if not force and sig == last_bar_sig:
            return
        last_bar_sig = sig

        img = Image.new("RGB", (sw, bar_h), (16, 21, 29))
        draw = ImageDraw.Draw(img)
        draw.line([(0, bar_h - 1), (sw, bar_h - 1)], fill=(38, 48, 61))

        f_btn = _font(12)
        f_clk = _font(12)
        hits: List[dict] = []

        # 顶部栏左侧不再放浏览器/终端/文件夹快捷按钮，窗口标签直接从左侧开始。
        cx = 8
        clk_w = int(draw.textlength(clock_str, font=f_clk)) + 20
        right_limit = sw - clk_w - 8

        if tasks and right_limit > cx + 80:
            avail = right_limit - cx
            max_tabs = min(len(tasks), 8)
            tab_w = max(96, min(190, (avail - (max_tabs - 1) * 6) // max_tabs))
            for task in tasks[:max_tabs]:
                if cx + tab_w > right_limit:
                    break
                by0, by1 = 5, bar_h - 6
                if task["active"]:
                    fill = (35, 55, 76)
                    outline = (70, 179, 157)
                    fg = (242, 247, 252)
                elif task["minimized"]:
                    fill = (21, 27, 36)
                    outline = (42, 52, 66)
                    fg = (130, 146, 164)
                else:
                    fill = (26, 33, 44)
                    outline = (48, 60, 76)
                    fg = (202, 214, 226)
                draw.rounded_rectangle([cx, by0, cx + tab_w, by1], radius=6, fill=fill, outline=outline)
                if task["active"]:
                    draw.rectangle([cx + 8, by1 - 2, cx + tab_w - 8, by1], fill=(70, 179, 157))
                dot_c = (70, 179, 157) if task["active"] else ((100, 116, 139) if task["minimized"] else (96, 165, 250))
                draw.ellipse([cx + 8, (bar_h - 6) // 2, cx + 14, (bar_h + 6) // 2], fill=dot_c)
                txt = _truncate_text(draw, task["title"], f_btn, tab_w - 46)
                draw.text((cx + 20, (bar_h - 15) // 2), txt, font=f_btn, fill=fg)

                # × 关闭按钮热区固定在标签右端
                close_x0 = cx + tab_w - 24
                mid_y = bar_h // 2 + 1
                gx = close_x0 + 12
                x_color = (238, 244, 250) if task["active"] else (176, 190, 206)
                draw.line([(gx - 4, mid_y - 4), (gx + 4, mid_y + 4)], fill=x_color, width=1)
                draw.line([(gx - 4, mid_y + 4), (gx + 4, mid_y - 4)], fill=x_color, width=1)

                hits.append({
                    "kind": "window", "x0": cx, "x1": close_x0 - 1,
                    "wid": task["wid"], "active": task["active"],
                })
                hits.append({
                    "kind": "close", "x0": close_x0, "x1": cx + tab_w,
                    "wid": task["wid"], "active": task["active"],
                })
                cx += tab_w + 6

        draw.text((sw - clk_w + 8, (bar_h - 15) // 2), clock_str, font=f_clk, fill=(203, 213, 225))
        topbar_hits = hits

        raw = img.tobytes("raw", "BGRX")
        topbar_win.put_image(gc, 0, 0, sw, bar_h, X.ZPixmap, depth, 0, raw)
        dpy.sync()

    def focus_or_toggle_window(wid: int, is_active: bool) -> None:
        try:
            target = dpy.create_resource_object("window", int(wid))
            if is_active:
                ev = protocol.event.ClientMessage(
                    window=target,
                    client_type=a_change_state,
                    data=(32, [3, 0, 0, 0, 0]),
                )
            else:
                ev = protocol.event.ClientMessage(
                    window=target,
                    client_type=a_active_win,
                    data=(32, [2, X.CurrentTime, 0, 0, 0]),
                )
            root.send_event(ev, event_mask=X.SubstructureRedirectMask | X.SubstructureNotifyMask)
            dpy.flush()
            dpy.sync()
        except Exception:  # noqa: BLE001
            pass

    def close_window(wid: int) -> None:
        try:
            target = dpy.create_resource_object("window", int(wid))
            ev = protocol.event.ClientMessage(
                window=target,
                client_type=a_net_close,
                data=(32, [X.CurrentTime, 2, 0, 0, 0]),
            )
            root.send_event(ev, event_mask=X.SubstructureRedirectMask | X.SubstructureNotifyMask)
            dpy.flush()
            dpy.sync()
        except Exception:  # noqa: BLE001
            pass

    def minimize_all_windows() -> None:
        tasks, _ = query_tasks()
        for task in tasks:
            if not task["minimized"]:
                try:
                    target = dpy.create_resource_object("window", int(task["wid"]))
                    ev = protocol.event.ClientMessage(
                        window=target,
                        client_type=a_change_state,
                        data=(32, [3, 0, 0, 0, 0]),
                    )
                    root.send_event(ev, event_mask=X.SubstructureRedirectMask | X.SubstructureNotifyMask)
                except Exception:  # noqa: BLE001
                    continue
        try:
            dpy.flush()
            dpy.sync()
        except Exception:  # noqa: BLE001
            pass

    # ---- 提示条 --------------------------------------------------------------
    def paint_toast() -> None:
        if not toast_state["open"]:
            return
        text = str(toast_state["text"] or "")
        level = str(toast_state["level"] or "info")
        tw = int(toast_state["w"] or 160)
        th = int(toast_state["h"] or 34)
        bg = (48, 22, 26) if level == "warn" else (19, 32, 46)
        border = (212, 86, 98) if level == "warn" else (70, 179, 157)
        fg = (254, 226, 226) if level == "warn" else (226, 240, 248)
        img = Image.new("RGB", (tw, th), bg)
        draw = ImageDraw.Draw(img)
        draw.rectangle([0, 0, tw - 1, th - 1], outline=border, width=1)
        draw.text((14, (th - 16) // 2), text, font=_font(13), fill=fg)
        toast_win.put_image(gc, 0, 0, tw, th, X.ZPixmap, depth, 0, img.tobytes("raw", "BGRX"))
        dpy.sync()

    def hide_toast() -> None:
        if not toast_state["open"]:
            return
        toast_state["open"] = False
        toast_state["until"] = 0.0
        try:
            toast_win.unmap()
            dpy.sync()
        except Exception:  # noqa: BLE001
            pass

    def show_toast(text: str, *, level: str = "info", duration: float = 4.0) -> None:
        f_toast = _font(13)
        probe = ImageDraw.Draw(Image.new("RGB", (10, 10)))
        max_w = max(240, sw - 80)
        shown = _truncate_text(probe, text, f_toast, max_w - 28)
        tw = max(140, min(max_w, int(probe.textlength(shown, font=f_toast)) + 28))
        th = 34
        tx = max(10, (sw - tw) // 2)
        ty = TOPBAR_HEIGHT + 10
        toast_state.update(open=True, text=shown, level=level, until=time.monotonic() + duration, w=tw, h=th)
        try:
            toast_win.configure(x=tx, y=ty, width=tw, height=th, stack_mode=X.Above)
            toast_win.map()
            paint_toast()
        except Exception:  # noqa: BLE001
            pass

    # ---- 应用启动 ------------------------------------------------------------
    env = dict(os.environ)
    env["DISPLAY"] = args.display
    env["HOME"] = args.home
    launched_procs: List[dict] = []

    def poll_launched_procs(now_m: float) -> None:
        keep: List[dict] = []
        for entry in launched_procs:
            proc = entry["proc"]
            rc = proc.poll()
            if rc is None:
                if now_m - entry["started_at"] < 6.0:
                    keep.append(entry)
                continue
            age = now_m - entry["started_at"]
            if rc != 0 and age <= 3.5:
                label = entry["label"]
                print(f"iconlayer: {label} exited early rc={rc} ({age:.2f}s)", file=sys.stderr, flush=True)
                show_toast(f"{label} 启动失败 (exit {rc})", level="warn", duration=6.0)
        launched_procs[:] = keep

    def launch_cmd(cmd: str, label: str) -> None:
        launch_env = dict(env)
        try:
            if cmd in ("__browser__", "__search__"):
                if cmd == "__search__":
                    search_html = os.path.join(args.assets, "search.html")
                    win_h = max(360, min(560, SCREEN_HEIGHT - TOPBAR_HEIGHT - 24))
                    argv, extra_env, engine = browser_launch_spec(
                        args.home,
                        app_url=f"file://{search_html}",
                        x=190,
                        y=TOPBAR_HEIGHT + 24,
                        width=900,
                        height=win_h,
                    )
                else:
                    argv, extra_env, engine = browser_launch_spec(args.home)
                if engine == "missing_wsl1_browser":
                    st = wsl1_browser_install_status()
                    if st == "installing":
                        show_toast("WSL1 兼容浏览器（Firefox）正在后台安装，请稍候 20 秒再点…", level="info", duration=5.5)
                    else:
                        show_toast("WSL1 暂不支持 Chromium，正在后台安装 Firefox ESR（请稍候重试）", level="warn", duration=6.0)
                    print(f"iconlayer: {label} deferred (wsl1 browser status={st or 'missing'})", flush=True)
                    return
                if not argv:
                    show_toast("未找到可用浏览器（Chromium / Firefox）", level="warn", duration=5.5)
                    print(f"iconlayer: {label} failed: no browser binary found", file=sys.stderr, flush=True)
                    return
                launch_env.update(extra_env)
                if engine == "firefox" and is_wsl1():
                    show_toast(f"正在启动{label}…", level="info", duration=3.0)
                proc = subprocess.Popen(
                    argv,
                    env=launch_env,
                    cwd=args.home,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    start_new_session=True,
                )
                launched_procs.append({"proc": proc, "label": label, "started_at": time.monotonic()})
                print(f"iconlayer: launch {label} ({engine}) -> {' '.join(argv)}", flush=True)
                return

            proc = subprocess.Popen(
                cmd, shell=True, env=launch_env, cwd=args.home,
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                start_new_session=True,
            )
            launched_procs.append({"proc": proc, "label": label, "started_at": time.monotonic()})
            print(f"iconlayer: launch {label} -> {cmd}", flush=True)
        except OSError as exc:
            print(f"iconlayer: launch failed {exc}", file=sys.stderr, flush=True)
            show_toast(f"{label} 启动失败: {exc}", level="warn", duration=5.5)

    def open_item(item: dict) -> None:
        launch_cmd(item["cmd"], item["label"])

    # ---- 图标 / 桌面菜单动作 --------------------------------------------------
    def begin_rename(item: dict) -> None:
        src = item.get("path")
        if item["is_app"] or not src:
            show_toast("应用图标不支持重命名", level="warn")
            return

        def _do(value: str):
            new_name = value.strip()
            if not new_name or new_name in (".", "..") or "/" in new_name or new_name.startswith("."):
                show_toast("名称不能为空，也不能包含 / 或以 . 开头", level="warn")
                return False
            dest = os.path.join(desktop_dir, new_name)
            if dest == src:
                return True
            if os.path.exists(dest):
                show_toast("同名文件已存在", level="warn")
                return False
            old_pos = positions.get(item["id"])
            try:
                os.rename(src, dest)
            except OSError as exc:
                show_toast(f"重命名失败: {exc}", level="warn")
                return False
            if old_pos is not None:
                positions[f"file:{new_name}"] = old_pos
            reload_desktop_items()
            persist_layout()
            paint_desktop()
            return True

        open_dialog("重命名", "输入新的名称", str(item["name"]), _do)

    def begin_add_file() -> None:
        def _do(value: str):
            raw = value.strip().strip('"').strip("'")
            if not raw:
                show_toast("请输入文件路径", level="warn")
                return False
            src = os.path.expanduser(raw)
            if not os.path.isabs(src):
                src = os.path.join(args.home, src)
            src = os.path.abspath(src)
            if not os.path.exists(src):
                show_toast("路径不存在", level="warn")
                return False
            if os.path.dirname(src) == os.path.abspath(desktop_dir):
                show_toast("该文件已经在桌面", level="warn")
                return False
            base = os.path.basename(src.rstrip("/")) or "新文件"
            dest = _unique_child(desktop_dir, base)
            try:
                if os.path.isdir(src):
                    shutil.copytree(src, dest, symlinks=True)
                else:
                    shutil.copy2(src, dest)
            except (OSError, shutil.Error) as exc:
                show_toast(f"添加失败: {exc}", level="warn")
                return False
            reload_desktop_items()
            paint_desktop()
            show_toast(f"已添加到桌面：{os.path.basename(dest)}")
            return True

        open_dialog("添加文件", "输入文件或文件夹路径（支持 ~/Downloads/…）", "", _do)

    def run_menu_action(action_id: str, target_id: Optional[str]) -> None:
        close_menu()
        item = find_item(target_id)
        if item is not None:
            if action_id == "open":
                open_item(item)
            elif action_id == "rename":
                begin_rename(item)
            elif action_id == "trash":
                ok, err = _trash_path(args.home, str(item.get("path") or ""))
                if ok:
                    reload_desktop_items()
                    paint_desktop()
                    show_toast(f"已移到回收站：{item['name']}")
                else:
                    show_toast(err or "删除失败", level="warn")
            elif action_id == "properties":
                path = item.get("path")
                if path and os.path.exists(path):
                    kind = "文件夹" if os.path.isdir(path) else "文件"
                    try:
                        size = 0 if os.path.isdir(path) else os.path.getsize(path)
                        detail = _human_size(size)
                    except OSError:
                        detail = "大小不可用"
                    show_toast(f"{item['name']} · {kind} · {detail}")
                else:
                    show_toast(f"{item['name']} · 应用快捷方式")
            return

        if action_id == "new_folder":
            target = _unique_child(desktop_dir, "新建文件夹")
            try:
                os.makedirs(target, exist_ok=True)
                reload_desktop_items()
                paint_desktop()
                show_toast(f"已新建文件夹：{os.path.basename(target)}")
            except OSError as exc:
                show_toast(f"新建失败: {exc}", level="warn")
        elif action_id == "new_file":
            target = _unique_child(desktop_dir, "新建文本文档.txt")
            try:
                with open(target, "x", encoding="utf-8"):
                    pass
                reload_desktop_items()
                paint_desktop()
                show_toast(f"已新建文件：{os.path.basename(target)}")
            except OSError as exc:
                show_toast(f"新建失败: {exc}", level="warn")
        elif action_id == "add_file":
            begin_add_file()
        elif action_id == "select_all":
            selected_ids.clear()
            selected_ids.update(it["id"] for it in desktop_items_state)
            paint_desktop()
        elif action_id == "show_desktop":
            minimize_all_windows()
        elif action_id == "refresh":
            reload_desktop_items()
            paint_desktop()
            paint_topbar(force=True)

    # 初始化桌面图标并首次绘制
    reload_desktop_items()
    paint_desktop()
    paint_topbar(force=True)

    # ---- 双击 / 拖拽 / 框选交互 ------------------------------------------------
    last_click: Dict[str, float] = {}
    running = {"ok": True}

    def _stop(*_a) -> None:
        running["ok"] = False

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)

    print(
        f"iconlayer: unified desktop ({len(desktop_items_state)} icons + {bar_h}px topbar + "
        f"{DOCK_W}x{DOCK_H} dock + context menu + icon drag/box select) on {args.display} ({sw}x{sh})",
        flush=True,
    )

    fd = dpy.fileno()
    last_poll = time.monotonic()
    last_desktop_check = 0.0

    def tick_periodic(now_m: float) -> None:
        nonlocal last_poll, last_desktop_check
        if launched_procs:
            poll_launched_procs(now_m)
        if toast_state["open"] and now_m >= float(toast_state["until"] or 0.0):
            hide_toast()
        if now_m - last_poll >= 1.0:
            last_poll = now_m
            paint_topbar(force=False)
        if now_m - last_desktop_check >= 1.0:
            last_desktop_check = now_m
            try:
                sig = os.stat(desktop_dir).st_mtime_ns
            except OSError:
                sig = None
            if sig is not None and sig != desktop_dir_sig:
                if drag_state["mode"] is None and not dialog_state["open"]:
                    reload_desktop_items()
                    paint_desktop()

    key_back = 65288
    key_enter = 65293
    key_escape = 65307
    key_kp_enter = 65421
    key_a = XK.string_to_keysym("a")
    key_v = XK.string_to_keysym("v")

    def read_clipboard_text() -> str:
        try:
            res = subprocess.run(
                ["xclip", "-o", "-selection", "clipboard"],
                env={**os.environ, "DISPLAY": args.display},
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                timeout=1.5,
            )
            if res.returncode == 0:
                text = res.stdout.decode("utf-8", errors="ignore").replace("\r", " ").replace("\n", " ").strip()
                return text
        except (OSError, subprocess.SubprocessError):
            pass
        return ""

    def event_text(ev) -> str:
        index = 1 if (ev.state & X.ShiftMask) else 0
        keysym = dpy.keycode_to_keysym(ev.detail, index)
        text = dpy.lookup_string(keysym)
        if text and len(text) == 1 and text.isprintable():
            return text
        return ""

    while running["ok"]:
        try:
            if dpy.pending_events() == 0:
                readable, _, _ = select.select([fd], [], [], 0.4)
                now_m = time.monotonic()
                if not readable:
                    tick_periodic(now_m)
                    continue
            while dpy.pending_events() > 0 and running["ok"]:
                ev = dpy.next_event()
                wid_ev = ev.window.id if hasattr(ev, "window") else 0
                if ev.type == X.Expose:
                    if ev.count != 0:
                        continue
                    if wid_ev == desktop_win.id:
                        paint_desktop()
                    elif wid_ev == topbar_win.id:
                        paint_topbar(force=True)
                    elif wid_ev == menu_win.id:
                        paint_menu()
                    elif wid_ev == dialog_win.id:
                        paint_dialog()
                    elif wid_ev == toast_win.id:
                        paint_toast()
                elif ev.type == X.PropertyNotify:
                    if ev.atom in (a_client_list, a_active_win):
                        if ev.atom == a_active_win and menu_state["open"]:
                            close_menu()
                        paint_topbar(force=False)
                elif ev.type == X.MotionNotify:
                    if wid_ev == menu_win.id and menu_state["open"]:
                        py = ev.event_y
                        next_hover = -1
                        for row in menu_state["rows"]:
                            if row["y0"] <= py < row["y1"]:
                                next_hover = row["idx"]
                                break
                        if next_hover != menu_state["hover"]:
                            menu_state["hover"] = next_hover
                            paint_menu()
                    elif wid_ev == desktop_win.id and (ev.state & X.Button1Mask) and drag_state["mode"]:
                        px, py = ev.event_x, ev.event_y
                        mode = drag_state["mode"]
                        start_x, start_y = drag_state["start"]
                        dx, dy = px - start_x, py - start_y
                        if mode == "pending_icon":
                            if abs(dx) > MOVE_THRESHOLD or abs(dy) > MOVE_THRESHOLD:
                                drag_state["mode"] = "icon"
                                drag_state["moved"] = True
                                if drag_state["icon_id"]:
                                    last_click.pop(str(drag_state["icon_id"]), None)
                                mode = "icon"
                        if mode == "icon":
                            orig: Dict[str, Tuple[int, int]] = drag_state["orig"]  # type: ignore[assignment]
                            for it in desktop_items_state:
                                if it["id"] in orig:
                                    nx, ny = clamp_pos(orig[it["id"]][0] + dx, orig[it["id"]][1] + dy)
                                    it["x"], it["y"] = nx, ny
                            paint_desktop()
                        elif mode == "select":
                            drag_state["cur"] = (px, py)
                            if not drag_state["moved"] and (abs(dx) > 2 or abs(dy) > 2):
                                drag_state["moved"] = True
                            if drag_state["moved"]:
                                base: set = drag_state["base"]  # type: ignore[assignment]
                                selected_ids.clear()
                                selected_ids.update(base)
                                selected_ids.update(icons_in_rect(start_x, start_y, px, py))
                                paint_desktop()
                elif ev.type == X.LeaveNotify and wid_ev == menu_win.id and menu_state["open"]:
                    if menu_state["hover"] != -1:
                        menu_state["hover"] = -1
                        paint_menu()
                elif ev.type == X.KeyPress and wid_ev == dialog_win.id and dialog_state["open"]:
                    keysym = dpy.keycode_to_keysym(ev.detail, 1 if (ev.state & X.ShiftMask) else 0)
                    plain_keysym = dpy.keycode_to_keysym(ev.detail, 0)
                    ctrl_down = bool(ev.state & X.ControlMask)
                    if ctrl_down and plain_keysym == key_v:
                        clip = read_clipboard_text()
                        if clip:
                            cur = str(dialog_state.get("value") or "")
                            dialog_state["value"] = clip if dialog_state.get("select_all") else cur + clip
                            dialog_state["select_all"] = False
                            paint_dialog()
                        continue
                    if ctrl_down and plain_keysym == key_a:
                        dialog_state["select_all"] = bool(dialog_state.get("value"))
                        paint_dialog()
                        continue
                    if keysym in (key_escape,):
                        close_dialog()
                    elif keysym in (key_enter, key_kp_enter):
                        confirm_dialog()
                    elif keysym == key_back:
                        if dialog_state.get("select_all"):
                            dialog_state["value"] = ""
                            dialog_state["select_all"] = False
                        else:
                            dialog_state["value"] = str(dialog_state.get("value") or "")[:-1]
                        paint_dialog()
                    elif keysym == 65535:  # Delete
                        dialog_state["value"] = ""
                        dialog_state["select_all"] = False
                        paint_dialog()
                    else:
                        ch = event_text(ev)
                        if ch:
                            if dialog_state.get("select_all"):
                                dialog_state["value"] = ch
                                dialog_state["select_all"] = False
                            else:
                                dialog_state["value"] = str(dialog_state.get("value") or "") + ch
                            paint_dialog()
                elif ev.type == X.ButtonPress:
                    # 对话框打开时是模态：点窗外只关闭对话框
                    if dialog_state["open"] and wid_ev != dialog_win.id:
                        close_dialog()
                        close_menu()
                        continue
                    if wid_ev == dialog_win.id and dialog_state["open"]:
                        if ev.detail == 1:
                            px, py = ev.event_x, ev.event_y
                            for hit in dialog_state["hits"]:  # type: ignore[assignment]
                                if hit["x0"] <= px <= hit["x1"] and hit["y0"] <= py <= hit["y1"]:
                                    if hit["id"] == "ok":
                                        confirm_dialog()
                                    else:
                                        close_dialog()
                                    break
                        continue
                    if wid_ev == toast_win.id:
                        hide_toast()
                    elif wid_ev == menu_win.id:
                        if ev.detail == 1:
                            py = ev.event_y
                            for row in menu_state["rows"]:
                                if row["y0"] <= py < row["y1"]:
                                    run_menu_action(str(row["id"]), menu_state.get("target"))  # type: ignore[arg-type]
                                    break
                        else:
                            close_menu()
                    elif wid_ev == desktop_win.id:
                        px, py = ev.event_x, ev.event_y
                        if ev.detail == 3:
                            if menu_state["open"]:
                                close_menu()
                            item = item_at(px, py)
                            if item is not None:
                                selected_ids.clear()
                                selected_ids.add(item["id"])
                                paint_desktop()
                                open_menu(px, py, icon_menu_entries(item), target=item["id"])
                            else:
                                selected_ids.clear()
                                paint_desktop()
                                open_menu(px, py, desktop_menu_entries())
                        elif ev.detail == 1:
                            if menu_state["open"]:
                                close_menu()
                                continue
                            item = item_at(px, py)
                            if item is not None:
                                if item["id"] not in selected_ids:
                                    selected_ids.clear()
                                    selected_ids.add(item["id"])
                                orig = {
                                    it["id"]: (it["x"], it["y"])
                                    for it in desktop_items_state if it["id"] in selected_ids
                                }
                                drag_state.update(
                                    mode="pending_icon", start=(px, py), cur=(px, py),
                                    icon_id=item["id"], orig=orig, moved=False, base=set(),
                                )
                                paint_desktop()
                            else:
                                # Dock 已并入桌面背景：点到 Dock 时按 Dock 热区启动应用。
                                if dock_x <= px < dock_x + DOCK_W and dock_y <= py < dock_y + DOCK_H:
                                    rel_x = px - dock_x
                                    for hit in dock_hits:
                                        if hit["x0"] <= rel_x <= hit["x1"]:
                                            launch_cmd(hit["cmd"], hit["label"])
                                            break
                                    continue
                                base = set(selected_ids) if (ev.state & X.ShiftMask) else set()
                                if not base:
                                    selected_ids.clear()
                                drag_state.update(
                                    mode="select", start=(px, py), cur=(px, py),
                                    icon_id=None, orig={}, moved=False, base=base,
                                )
                                paint_desktop()
                        else:
                            close_menu()
                    elif wid_ev == topbar_win.id:
                        close_menu()
                        if ev.detail == 1:
                            px = ev.event_x
                            for hit in topbar_hits:
                                if hit["x0"] <= px <= hit["x1"]:
                                    if hit["kind"] == "launch":
                                        launch_cmd(hit["cmd"], hit["label"])
                                    elif hit["kind"] == "window":
                                        focus_or_toggle_window(hit["wid"], hit["active"])
                                    elif hit["kind"] == "close":
                                        close_window(hit["wid"])
                                    break
                elif ev.type == X.ButtonRelease and wid_ev == desktop_win.id:
                    if ev.detail != 1 or not drag_state["mode"]:
                        continue
                    mode = drag_state["mode"]
                    moved = bool(drag_state["moved"])
                    if mode in ("pending_icon", "icon"):
                        iid = str(drag_state.get("icon_id") or "")
                        item = find_item(iid)
                        if moved:
                            persist_layout()
                        elif mode == "pending_icon" and item is not None:
                            now_ms = time.time() * 1000.0
                            prev_ms = last_click.get(iid, 0.0)
                            last_click[iid] = now_ms
                            if now_ms - prev_ms <= args.double_click_ms:
                                last_click[iid] = 0.0
                                open_item(item)
                        drag_state.update(mode=None, icon_id=None, orig={}, moved=False)
                        paint_desktop()
                    elif mode == "select":
                        drag_state.update(mode=None, start=(0, 0), cur=(0, 0), moved=False, base=set())
                        paint_desktop()
            tick_periodic(time.monotonic())
        except Exception as exc:  # noqa: BLE001
            print(f"iconlayer: loop error: {exc}", file=sys.stderr, flush=True)
            break

    for w in (toast_win, dialog_win, menu_win, topbar_win, desktop_win):
        try:
            w.destroy()
        except Exception:  # noqa: BLE001
            pass
    try:
        dpy.close()
    except Exception:  # noqa: BLE001
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
