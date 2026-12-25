"""按需 32×32 脏 tile 增量帧推流引擎 + 5 秒空闲自动休眠。

设计原则
--------
* **平时零抓屏、零编码开销**：无观看连接时不运行任何后台抓屏协程，不持有 XShm 缓冲区。
* **32×32 tile 内存比对**：有观看者接入时按可调档位（默认 30fps≈33ms）采样 `XShmGetImage`：
  - 整帧字节完全一致时短路跳过，网络零流量、CPU 接近 0；
  - **静止自适应降采样**：连续数帧无变化后采样间隔按 2× 放大到上限（默认 150ms），
    键鼠注入或任何像素变化立刻回到 30fps 满档；
  - 每个观看者维护自己的**待补发 tile 掩码**：慢消费端丢帧不会退化成整屏关键帧，而是把
    丢掉的 block 记进掩码，下一帧只补真正变过的 tile（对标 RFB 的 damage 语义）。
* **整屏帧按 4 带并行 webp q45 编码**：1280×720 约 32 KiB，比 jpeg q72 的 77 KiB 小 58%，
  单块 base64 也更小；只有订阅/重连/脏 tile >85% 才退化整屏。
* **二进制帧传输（Hermes 风格）**：tile 内部持原始字节，WS/HTTP 流式下发 `DSH1` 组帧
  （魔数 + 头长 + JSON 头 + 负载），不再每帧 base64 膨胀 33% 再走 JSON 解析；
  观看者每人的队列只有 2 帧深，慢链路丢旧帧、脏区记账，不积压不整屏重传。
* **断开 5 秒自动休眠**：最后一个观看者断开满 5 秒后清空上一帧缓存并卸载 XShm 抓屏连接。
"""

from __future__ import annotations

import asyncio
import base64
import io
import json
import struct
import time
from dataclasses import dataclass, field
from concurrent.futures import ThreadPoolExecutor
from typing import TYPE_CHECKING, Dict, List, Optional, Set, Tuple

from PIL import Image

from .config import (
    CAPTURE_IDLE_HIBERNATE,
    FULL_DIRTY_RATIO,
    FULL_FRAME_BANDS,
    IDLE_BACKOFF_AFTER,
    IDLE_MAX_INTERVAL_MS,
    INPUT_REPAINT_GRACE,
    KEYFRAME_FORMAT,
    SCREEN_HEIGHT,
    SCREEN_WIDTH,
    TILE_SIZE,
    get_stream_interval_ms,
    runtime_quality_levels,
    runtime_quality_scale,
    get_runtime_quality_mode,
)
from .driver import RawFrame
from .state import State

if TYPE_CHECKING:
    from .screen import ScreenWorker


#: 整屏分带编码的常驻线程池。不要每次整帧都新建池（全屏变化时那等于 30 次/秒建线程）。
_ENC_POOL = ThreadPoolExecutor(max_workers=4, thread_name_prefix="dsh-enc")

#: 二进制帧魔数：`DSH1` + uint32 LE 头部长度 + JSON 头部 + 顺序拼接的 tile 负载。
FRAME_MAGIC = b"DSH1"

try:  # numpy 把 60fps 档的脏块检测从 ~11ms 压到 ~0.5ms；缺失时退回纯 Python 整带比对
    import numpy as _np
except Exception:  # pragma: no cover - 环境缺 numpy 时走慢路径
    _np = None


def _numpy_row_spans(
    prev: RawFrame,
    curr: RawFrame,
    tile_size: int,
    cols: int,
    rows: int,
    w: int,
    h: int,
) -> Optional[Tuple[List[List[Tuple[int, int]]], int]]:
    """用 numpy 一次性算出脏块网格，返回按行合并后的列跨度。失败时返回 None 走回退路径。"""
    stride = curr.stride
    if curr.bpp not in (24, 32) or stride % 4 != 0 or w % 4 != 0:
        return None
    np = _np
    if np is None:  # 调用方已判过，这里只是让类型检查器安心
        return None
    words = stride // 4
    # 只有「每行字节数正好是 64 像素整数倍」时才能 reshape 到网格，否则交给纯 Python 回退
    if words != cols * tile_size:
        return None
    try:
        a = np.frombuffer(prev.data, dtype=np.uint32, count=h * words)
        b = np.frombuffer(curr.data, dtype=np.uint32, count=h * words)
    except (ValueError, BufferError):
        return None
    # 逐带（64 行 = 64×1280 words）先做 C 层等值比较：干净带零临时分配、直接跳过。
    # 原实现一次性建 h×stride 的 bool 大数组再 any 归约，单帧要 12ms，是 60fps 拖窗跑不满的主因。
    tile_words = tile_size  # 4 字节/像素 → 64px 对应 64 words
    row_spans: List[List[Tuple[int, int]]] = []
    dirty = 0
    for r in range(rows):
        y0 = r * tile_size
        y1 = min(h, y0 + tile_size)
        seg_a = a[y0 * words: y1 * words]
        seg_b = b[y0 * words: y1 * words]
        if np.array_equal(seg_a, seg_b):
            row_spans.append([])
            continue
        band = (seg_a != seg_b).reshape(y1 - y0, cols, tile_words).any(axis=(0, 2))
        spans: List[Tuple[int, int]] = []
        start = -1
        for c in range(cols):
            if band[c]:
                dirty += 1
                if start < 0:
                    start = c
            elif start >= 0:
                spans.append((start, c))
                start = -1
        if start >= 0:
            spans.append((start, cols))
        row_spans.append(spans)
    return row_spans, dirty


def diff_grid_rects(
    prev: RawFrame,
    curr: RawFrame,
    tile_size: int = TILE_SIZE,
) -> Tuple[List[Tuple[int, int, int, int]], int, int]:
    """在 64×64 网格上做零拷贝内存比对，并将相邻脏块合并为矩形列表。

    返回 `(rects, dirty_cells, total_cells)`，其中每个 `rect` 为 `(x, y, w, h)`。
    """
    w, h = curr.width, curr.height
    cols = max(1, (w + tile_size - 1) // tile_size)
    rows = max(1, (h + tile_size - 1) // tile_size)
    total = rows * cols

    if (
        prev.width != w
        or prev.height != h
        or prev.stride != curr.stride
        or prev.bpp != curr.bpp
    ):
        return [(0, 0, w, h)], total, total

    if prev.data == curr.data:
        return [], 0, total

    bpp_bytes = 2 if curr.bpp == 16 else 4
    stride = curr.stride
    mv_prev = memoryview(prev.data)
    mv_curr = memoryview(curr.data)

    dirty_Count = 0
    row_spans: List[List[Tuple[int, int]]] = []

    if _np is not None:
        fast = _numpy_row_spans(prev, curr, tile_size, cols, rows, w, h)
        if fast is not None:
            row_spans, dirty_Count = fast

    for r in range(rows if not row_spans else 0):
        y0 = r * tile_size
        y1 = min(h, y0 + tile_size)
        # 整带一次 memcmp（64 行 ≈ 245KB）：干净带直接跳过，省掉 20 次单元格比对
        if mv_curr[y0 * stride : y1 * stride] == mv_prev[y0 * stride : y1 * stride]:
            row_spans.append([])
            continue
        spans: List[Tuple[int, int]] = []
        run_start: Optional[int] = None
        for c in range(cols):
            x0 = c * tile_size
            x1 = min(w, x0 + tile_size)
            b0 = x0 * bpp_bytes
            b1 = x1 * bpp_bytes
            cell_dirty = False
            for y in range(y0, y1):
                row_off = y * stride
                if mv_curr[row_off + b0 : row_off + b1] != mv_prev[row_off + b0 : row_off + b1]:
                    cell_dirty = True
                    break
            if cell_dirty:
                dirty_Count += 1
                if run_start is None:
                    run_start = c
            elif run_start is not None:
                spans.append((run_start, c))
                run_start = None
        if run_start is not None:
            spans.append((run_start, cols))
        row_spans.append(spans)

    if dirty_Count == 0:
        return [], 0, total

    # 纵向合并同列跨度的连续行，减少编码次数与 JSON 包头开销
    active: Dict[Tuple[int, int], Tuple[int, int]] = {}  # (c0, c1) -> (r0, r1)
    merged_cells: List[Tuple[int, int, int, int]] = []
    for r, spans in enumerate(row_spans):
        next_active: Dict[Tuple[int, int], Tuple[int, int]] = {}
        span_set = set(spans)
        for key, (r0, r1) in active.items():
            if key in span_set:
                next_active[key] = (r0, r + 1)
                span_set.remove(key)
            else:
                merged_cells.append((key[0], r0, key[1], r1))
        for key in span_set:
            next_active[key] = (r, r + 1)
        active = next_active
    for key, (r0, r1) in active.items():
        merged_cells.append((key[0], r0, key[1], r1))

    rects: List[Tuple[int, int, int, int]] = []
    for c0, r0, c1, r1 in merged_cells:
        x0 = c0 * tile_size
        y0 = r0 * tile_size
        x1 = min(w, c1 * tile_size)
        y1 = min(h, r1 * tile_size)
        rects.append((x0, y0, x1 - x0, y1 - y0))
    return rects, dirty_Count, total


# ---- tile 掩码：慢客户端的补发账本（64×64→32×32 网格，1280×720 只有 920 字节） ----------

def _grid_shape(width: int, height: int, tile: int = TILE_SIZE) -> Tuple[int, int]:
    return max(1, (width + tile - 1) // tile), max(1, (height + tile - 1) // tile)


def _mask_from_rects(rects, cols: int, rows: int, tile: int = TILE_SIZE) -> bytearray:
    mask = bytearray(cols * rows)
    for x, y, w, h in rects:
        c0, c1 = x // tile, min(cols, (x + w + tile - 1) // tile)
        r0, r1 = y // tile, min(rows, (y + h + tile - 1) // tile)
        for r in range(r0, r1):
            base = r * cols
            for c in range(c0, c1):
                mask[base + c] = 1
    return mask


def _or_mask(dst: bytearray, src: bytearray) -> None:
    for i, v in enumerate(src):
        if v:
            dst[i] = 1


def _or_rects(dst: bytearray, rects, cols: int, rows: int, tile: int = TILE_SIZE) -> None:
    if rects:
        _or_mask(dst, _mask_from_rects(rects, cols, rows, tile))


def _mask_count(mask: bytearray) -> int:
    return sum(1 for v in mask if v)


def _rects_from_mask(mask: bytearray, cols: int, rows: int, width: int, height: int,
                     tile: int = TILE_SIZE) -> List[Tuple[int, int, int, int]]:
    """把掩码合并成矩形：先按行并成 span，再把连续行同 span 纵向合并。"""
    row_spans: List[List[Tuple[int, int]]] = []
    for r in range(rows):
        spans: List[Tuple[int, int]] = []
        run_start: Optional[int] = None
        base = r * cols
        for c in range(cols):
            if mask[base + c]:
                if run_start is None:
                    run_start = c
            elif run_start is not None:
                spans.append((run_start, c))
                run_start = None
        if run_start is not None:
            spans.append((run_start, cols))
        row_spans.append(spans)

    active: Dict[Tuple[int, int], Tuple[int, int]] = {}
    merged: List[Tuple[int, int, int, int]] = []
    for r, spans in enumerate(row_spans):
        next_active: Dict[Tuple[int, int], Tuple[int, int]] = {}
        span_set = set(spans)
        for key, (r0, r1) in active.items():
            if key in span_set:
                next_active[key] = (r0, r + 1)
                span_set.remove(key)
            else:
                merged.append((key[0], r0, key[1], r1))
        for key in span_set:
            next_active[key] = (r, r + 1)
        active = next_active
    for key, (r0, r1) in active.items():
        merged.append((key[0], r0, key[1], r1))

    rects: List[Tuple[int, int, int, int]] = []
    for c0, r0, c1, r1 in merged:
        x0, y0 = c0 * tile, r0 * tile
        x1, y1 = min(width, c1 * tile), min(height, r1 * tile)
        rects.append((x0, y0, x1 - x0, y1 - y0))
    return rects


# ---- 编码 -------------------------------------------------------------------

def _encode_tiles(img: Image.Image, rects, fmt: str, quality: int, subsampling: int = 1) -> Tuple[List[dict], str]:
    tiles: List[dict] = []
    mime = "image/webp" if fmt == "webp" else "image/jpeg"
    for rx, ry, rw, rh in rects:
        crop = img.crop((rx, ry, rx + rw, ry + rh))
        buf = io.BytesIO()
        if fmt == "webp":
            crop.save(buf, format="WEBP", quality=quality, method=0)
        else:
            crop.save(buf, format="JPEG", quality=quality, optimize=False, subsampling=subsampling)
        tiles.append({
            "x": rx, "y": ry, "w": rw, "h": rh,
            # 内部一律持原始字节：二进制传输直接拼、文本传输（SSE）再 base64，省一次无条件膨胀
            "b": buf.getvalue(),
        })
    return tiles, mime


# 大面积脏块（拖窗/滚动）用 JPEG 编码：同尺寸下 webp method=0 要 10.8ms，JPEG 只要 2.5ms，
# 是 60fps 档在拖窗场景跑不满的直接原因。小面积脏块（打字、光标）仍走 webp 省流量。
LARGE_RECT_PIXELS = 96 * 96 * 4


def _encode_rects_fast(img: Image.Image, rects, fmt: str, quality: int) -> Tuple[List[dict], str]:
    """60fps 档专用：大块脏区横切成 4 条并行编码。

    同一块 576x352 脏区：webp 串行 4.8ms / 4 条并行 2.7ms / JPEG 1.3ms，体积 webp 3KiB vs JPEG 13KiB。
    并行 webp 已经塞得进 16ms 预算，所以 60fps 档也能维持 30fps 档的流量水平。
    """
    if fmt != "webp":
        return _encode_rects_adaptive(img, rects, fmt, quality)
    small = [r for r in rects if r[2] * r[3] < LARGE_RECT_PIXELS]
    big = [r for r in rects if r[2] * r[3] >= LARGE_RECT_PIXELS]
    strips: List[Tuple[int, int, int, int]] = []
    for x, y, w, h in big:
        parts = 4 if h >= 4 * 32 else (2 if h >= 2 * 32 else 1)
        bh = (h + parts - 1) // parts
        yy = y
        while yy < y + h:
            strips.append((x, yy, w, min(bh, y + h - yy)))
            yy += bh
    jobs = small + strips
    if not jobs:
        return [], "image/webp"

    def one(r: Tuple[int, int, int, int]) -> dict:
        return _encode_tiles(img, [r], "webp", quality)[0][0]

    if len(jobs) == 1:
        tiles = [one(jobs[0])]
    else:
        tiles = list(_ENC_POOL.map(one, jobs))
    return tiles, "image/webp"


def _encode_rects_adaptive(img: Image.Image, rects, fmt: str, quality: int) -> Tuple[List[dict], str]:
    """按脏块面积分流：小rect走原格式，大rect走 JPEG（快 4 倍），客户端按内容嗅探解码，无需改协议。"""
    small, big = [], []
    for r in rects:
        (big if r[2] * r[3] >= LARGE_RECT_PIXELS else small).append(r)
    tiles: List[dict] = []
    if small:
        tiles.extend(_encode_tiles(img, small, fmt, quality)[0])
    if big:
        # high 档保持 4:4:4，避免远程拖窗时小字被色度抽样抹糊；balanced/low 仍用 4:2:0 省流量
        jq = max(45, quality - 14)
        subsampling = 0 if get_runtime_quality_mode() == "high" else 2
        tiles.extend(_encode_tiles(img, big, "jpeg", jq, subsampling=subsampling)[0])
    if big and small:
        return tiles, "mixed"
    return tiles, ("image/webp" if fmt == "webp" else "image/jpeg")



def _build_full(img: Image.Image, seq: int, ts_ms: int) -> dict:
    """整屏帧：横向 4 带并行 webp 编码，单块 ≤ ~10 KiB，避免一帧 100 KiB 的 base64。"""
    w, h = img.size
    band_h = max(16, (h + FULL_FRAME_BANDS - 1) // FULL_FRAME_BANDS)
    rects = []
    y = 0
    while y < h:
        bh = min(band_h, h - y)
        rects.append((0, y, w, bh))
        y += bh
    if len(rects) > 1:
        parts = list(_ENC_POOL.map(
            lambda r: _encode_tiles(img, [r], KEYFRAME_FORMAT, runtime_quality_levels()[0])[0][0],
            rects,
        ))
    else:
        parts = [_encode_tiles(img, [rects[0]], KEYFRAME_FORMAT, runtime_quality_levels()[0])[0][0]]
    return {
        "type": "frame",
        "seq": seq,
        "full": True,
        "w": w,
        "h": h,
        "mime": "image/webp" if KEYFRAME_FORMAT == "webp" else "image/jpeg",
        "tiles": parts,
        "ts": ts_ms,
    }


def _preview_bytes(img: Image.Image) -> bytes:
    """预览图（轮询降级模式用）。分辨率/JPEG 质量跟随画质档位。

    旧实现永远压成 320 宽 q60：App 一旦回退到整帧轮询，画质三档完全看不出差别。
    现在 high=960w q80 / balanced=720w q65 / low=480w q45。
    """
    mode = get_runtime_quality_mode()
    target_w, q = {"high": (960, 80), "balanced": (720, 65), "low": (480, 45)}.get(mode, (960, 80))
    w, h = img.size
    if w > target_w:
        img = img.resize((target_w, max(1, round(h * target_w / w))), Image.BILINEAR)
    buf = io.BytesIO()
    img.save(buf, format="JPEG", quality=q, optimize=False)
    return buf.getvalue()


def _scale_raw(raw, scale: float):
    """按画质档位把抓到的整帧缩到目标分辨率，返回新的 RawFrame（BGRX/32bpp）。

    缩放放在 diff 之前：脏格检测、编码、传输都按缩小后的尺寸走，CPU 与带宽一起降。
    """
    from .driver import RawFrame

    nw = max(2, int(raw.width * scale) // 2 * 2)
    nh = max(2, int(raw.height * scale) // 2 * 2)
    img = raw.to_image().resize((nw, nh), Image.BILINEAR)
    if _np is None:
        b, g, r = img.split()
        data = Image.merge("RGB", (b, g, r)).tobytes("raw", "BGRX")
    else:
        rgb = _np.asarray(img)
        bgrx = _np.empty((nh, nw, 4), dtype=_np.uint8)
        bgrx[:, :, 0] = rgb[:, :, 2]
        bgrx[:, :, 1] = rgb[:, :, 1]
        bgrx[:, :, 2] = rgb[:, :, 0]
        bgrx[:, :, 3] = 255
        data = bgrx.tobytes()
    return RawFrame(data=data, width=nw, height=nh, stride=nw * 4, bpp=32)


def public_packet(pkt: dict) -> dict:
    """去掉网关内部字段（_rects 等），tile 负载转 base64 —— 只给文本传输（SSE/老版 WS）。"""
    out = {k: v for k, v in pkt.items() if not k.startswith("_")}
    out["tiles"] = [
        {
            "x": t["x"], "y": t["y"], "w": t["w"], "h": t["h"],
            "d": base64.b64encode(t["b"]).decode("ascii"),
        }
        for t in (pkt.get("tiles") or [])
    ]
    return out


def frame_bytes(pkt: dict) -> bytes:
    """二进制帧：`DSH1` + uint32 LE 头长 + JSON 头 + tile 负载顺序拼接。

    JSON 头里的 tile 只带几何和 `(o, l)` 偏移长度，像素字节不进 JSON ——
    相比 base64+JSON 省掉 33% 膨胀和每帧一次 JSON 解析。
    """
    blobs: List[bytes] = []
    metas: List[dict] = []
    off = 0
    for t in pkt.get("tiles") or []:
        payload = t["b"]
        metas.append({
            "x": t["x"], "y": t["y"], "w": t["w"], "h": t["h"],
            "o": off, "l": len(payload),
        })
        blobs.append(payload)
        off += len(payload)
    header = {
        "type": "frame",
        "seq": pkt.get("seq"),
        "full": bool(pkt.get("full")),
        "w": pkt.get("w"),
        "h": pkt.get("h"),
        "mime": pkt.get("mime"),
        "ts": pkt.get("ts"),
        "tiles": metas,
    }
    hj = json.dumps(header, separators=(",", ":")).encode("utf-8")
    return FRAME_MAGIC + struct.pack("<I", len(hj)) + hj + b"".join(blobs)


@dataclass(eq=False)
class Subscriber:
    fmt: str = "webp"
    needs_keyframe: bool = True
    #: 只留 2 帧：链路慢时宁可丢旧帧（脏区记进 pending），也不要积压出几帧的延迟
    queue: asyncio.Queue = field(default_factory=lambda: asyncio.Queue(maxsize=2))
    #: 该观看者还没收到的脏 tile 账本；丢帧只更账本，不升级成整屏关键帧
    pending: bytearray = field(default_factory=bytearray)


class TileStreamHub:
    """单张虚拟屏的按需分块增量推流中心。"""

    def __init__(self, worker: "ScreenWorker") -> None:
        self.worker = worker
        self._subscribers: Set[Subscriber] = set()
        self._pump_task: Optional[asyncio.Task] = None
        self._hibernate_task: Optional[asyncio.Task] = None
        self._preview_task: Optional[asyncio.Task] = None
        self._prev_raw: Optional[RawFrame] = None
        self._seq: int = 0
        #: 兜底自愈：距上次强制整帧的毫秒时间戳（0 = 还没发过）与自上次整帧后是否发生过画面变化
        self._last_keyframe_ms: int = 0
        self._dirty_since_keyframe: bool = False
        self._stream_scale: float = 1.0
        self._nudge = asyncio.Event()

    @property
    def active_subscribers(self) -> int:
        return len(self._subscribers)

    @property
    def capture_active(self) -> bool:
        return self._pump_task is not None and not self._pump_task.done()

    def notify_input(self) -> None:
        """键鼠注入后立即唤醒下一次采样，降低交互视觉延迟。"""
        self._nudge.set()

    async def subscribe(self, fmt: str = "webp") -> Subscriber:
        fmt_norm = "jpeg" if fmt == "jpeg" else "webp"
        if self._hibernate_task is not None:
            self._hibernate_task.cancel()
            self._hibernate_task = None

        await self.worker.ensure_awake()
        cols, rows = _grid_shape(SCREEN_WIDTH, SCREEN_HEIGHT)
        sub = Subscriber(fmt=fmt_norm, needs_keyframe=True, pending=bytearray(cols * rows))
        self._subscribers.add(sub)
        self.worker.lock.viewers = len(self._subscribers)

        if self._pump_task is None or self._pump_task.done():
            self._pump_task = asyncio.create_task(self._pump_loop())
        else:
            self._nudge.set()
        return sub

    def unsubscribe(self, sub: Subscriber) -> None:
        if sub not in self._subscribers:
            return
        self._subscribers.discard(sub)
        self.worker.lock.viewers = len(self._subscribers)
        if not self._subscribers:
            if self._pump_task is not None and not self._pump_task.done():
                self._pump_task.cancel()
            self._pump_task = None
            if self._hibernate_task is not None:
                self._hibernate_task.cancel()
            try:
                loop = asyncio.get_running_loop()
                self._hibernate_task = loop.create_task(self._hibernate_after_idle())
            except RuntimeError:
                self._prev_raw = None
                self.worker.driver.close_capture()

    async def shutdown(self) -> None:
        if self._pump_task is not None:
            self._pump_task.cancel()
            self._pump_task = None
        if self._hibernate_task is not None:
            self._hibernate_task.cancel()
            self._hibernate_task = None
        if self._preview_task is not None:
            self._preview_task.cancel()
            self._preview_task = None
        for sub in list(self._subscribers):
            self._subscribers.discard(sub)
        self.worker.lock.viewers = 0
        self._prev_raw = None
        await asyncio.to_thread(self.worker.driver.close_capture)

    def _schedule_preview_refresh(self, img: Image.Image, *, force: bool = False) -> None:
        """异步刷新预览图缓存：不阻塞 _pump_loop 推流主热路径。"""
        now = time.time()
        if not force and self.worker.last_preview is not None and (now - (self.worker.last_preview_at or 0)) < 1.0:
            return
        if self._preview_task is not None and not self._preview_task.done():
            return

        async def _run(frame_img: Image.Image) -> None:
            try:
                data = await asyncio.to_thread(_preview_bytes, frame_img)
                self.worker.last_preview = data
                self.worker.last_preview_at = time.time()
            except Exception:  # noqa: BLE001
                pass

        try:
            loop = asyncio.get_running_loop()
            self._preview_task = loop.create_task(_run(img))
        except RuntimeError:
            pass

    async def _hibernate_after_idle(self) -> None:
        try:
            await asyncio.sleep(CAPTURE_IDLE_HIBERNATE)
            if self._subscribers:
                return
            self._prev_raw = None
            await asyncio.to_thread(self.worker.driver.close_capture)
            lock = self.worker.lock
            if (
                lock.state is State.HUMAN_TAKEOVER
                and not lock.help_reason
                and (time.time() - lock.last_human_input) >= max(1.0, CAPTURE_IDLE_HIBERNATE - 0.5)
            ):
                await lock.release()
        except asyncio.CancelledError:
            return

    @staticmethod
    def _clear_pending(sub: Subscriber, cols: int, rows: int) -> None:
        size = cols * rows
        if len(sub.pending) != size:
            sub.pending = bytearray(size)
        else:
            sub.pending[:] = b"\x00" * size

    def _enqueue(self, sub: Subscriber, pkt: dict) -> None:
        """入队；队列满时丢最旧的一帧，但把它的脏区记回该观看者的账本，绝不升级整屏重传。"""
        cols, rows = _grid_shape(SCREEN_WIDTH, SCREEN_HEIGHT)
        if sub.queue.full():
            try:
                old = sub.queue.get_nowait()
                if isinstance(old, dict):
                    if old.get("full"):
                        sub.needs_keyframe = True
                    else:
                        _or_rects(sub.pending, old.get("_rects"), cols, rows)
            except asyncio.QueueEmpty:
                pass
        try:
            sub.queue.put_nowait(pkt)
        except asyncio.QueueFull:
            if pkt.get("full"):
                sub.needs_keyframe = True
            else:
                _or_rects(sub.pending, pkt.get("_rects"), cols, rows)

    @staticmethod
    def _sample_interval(base: float, idle_streak: int) -> float:
        """静止自适应采样间隔：连续无变化时按 2× 逐级放大，封顶 IDLE_MAX_INTERVAL_MS。"""
        if idle_streak <= IDLE_BACKOFF_AFTER:
            return base
        grown = base * (2 ** (idle_streak - IDLE_BACKOFF_AFTER))
        return min(max(base, IDLE_MAX_INTERVAL_MS / 1000.0), grown)

    async def _pump_loop(self) -> None:
        idle_streak = 0
        try:
            while self._subscribers:
                # 下限 12ms（≈83fps）：原 20ms 会把 60fps 硬顶成 50fps
                base_interval = max(0.012, get_stream_interval_ms() / 1000.0)
                interval = self._sample_interval(base_interval, idle_streak)
                t0 = time.perf_counter()
                self._nudge.clear()
                if not self.worker.healthy() or self.worker.lock.state is State.FROZEN:
                    await asyncio.sleep(interval)
                    continue

                try:
                    curr_raw = await asyncio.to_thread(self.worker.driver.grab_raw)
                except Exception:  # noqa: BLE001
                    await asyncio.sleep(interval)
                    continue

                # 画质档位 → 推流分辨率。切档会改变帧尺寸，必须强制整帧让客户端重建画布
                scale = runtime_quality_scale()
                if scale != self._stream_scale:
                    self._stream_scale = scale
                    self._prev_raw = None
                    for s0 in self._subscribers:
                        s0.needs_keyframe = True
                if scale < 0.999:
                    try:
                        curr_raw = await asyncio.to_thread(_scale_raw, curr_raw, scale)
                    except Exception:  # noqa: BLE001
                        await asyncio.sleep(interval)
                        continue

                subs = list(self._subscribers)
                if not subs:
                    break

                frame_changed = self._prev_raw is None or curr_raw.data != self._prev_raw.data
                cols, rows = _grid_shape(curr_raw.width, curr_raw.height)
                round_mask: Optional[bytearray] = None
                if frame_changed:
                    self._dirty_since_keyframe = True
                    if self._prev_raw is None:
                        rects = [(0, 0, curr_raw.width, curr_raw.height)]
                    else:
                        rects, _dirty, _total = diff_grid_rects(self._prev_raw, curr_raw, TILE_SIZE)
                    round_mask = _mask_from_rects(rects, cols, rows)

                self._seq += 1
                seq = self._seq
                ts_ms = int(time.time() * 1000)

                # 兜底自愈：只在发生过画面变化后，于画面短暂停稳（≥8s）或持续高变化兜底（≥20s）时补一次整帧，
                # 既消除增量漂移拖影，又避免每 5s 在滚动/拖窗热路径里硬插一次整屏重编码造成周期性掉帧。
                if subs and self._dirty_since_keyframe:
                    kf_age = ts_ms - self._last_keyframe_ms
                    if (idle_streak >= 2 and kf_age >= 8000) or kf_age >= 20000:
                        self._last_keyframe_ms = ts_ms
                        for s in subs:
                            s.needs_keyframe = True

                key_subs = [s for s in subs if s.needs_keyframe]
                delta_groups: Dict[Tuple[str, bytes], List[Subscriber]] = {}
                for s in subs:
                    if s.needs_keyframe:
                        continue
                    if round_mask is not None:
                        _or_mask(s.pending, round_mask)
                    if any(s.pending):
                        delta_groups.setdefault((s.fmt, bytes(s.pending)), []).append(s)

                if not key_subs and not delta_groups:
                    self._prev_raw = curr_raw
                    idle_streak = 0 if frame_changed else idle_streak + 1
                    next_interval = self._sample_interval(base_interval, idle_streak)
                    # 不能留 10ms 地板：工作耗时 12ms 时会把 60fps 拖成 45fps
                    wait_s = max(0.0, next_interval - (time.perf_counter() - t0))
                    try:
                        await asyncio.wait_for(self._nudge.wait(), timeout=wait_s)
                        await asyncio.sleep(INPUT_REPAINT_GRACE)
                        idle_streak = 0
                    except asyncio.TimeoutError:
                        pass
                    continue

                img = await asyncio.to_thread(curr_raw.to_image)

                # 预览图改为后台异步刷新（≤1次/秒）：绝不在推流主循环里同步 resize+JPEG 编码导致周期性掉帧
                self._schedule_preview_refresh(img, force=(self.worker.last_preview is None))

                if key_subs:
                    full_pkt = await asyncio.to_thread(_build_full, img, seq, ts_ms)
                    if len(key_subs) == len(subs):
                        self._last_keyframe_ms = ts_ms
                        self._dirty_since_keyframe = False
                    for s in key_subs:
                        s.needs_keyframe = False
                        if len(s.pending) == cols * rows:
                            self._clear_pending(s, cols, rows)
                        self._enqueue(s, full_pkt)

                for (fmt, mask_bytes), group in delta_groups.items():
                    mask = bytearray(mask_bytes)
                    rects = _rects_from_mask(mask, cols, rows, curr_raw.width, curr_raw.height)
                    if not rects:
                        continue
                    coverage = _mask_count(mask) / max(1, cols * rows)
                    if coverage > FULL_DIRTY_RATIO:
                        full_pkt = await asyncio.to_thread(_build_full, img, seq, ts_ms)
                        if len(group) == len(subs):
                            self._last_keyframe_ms = ts_ms
                            self._dirty_since_keyframe = False
                        for s in group:
                            self._clear_pending(s, cols, rows)
                            self._enqueue(s, full_pkt)
                        continue
                    quality = runtime_quality_levels()[1] if fmt == "webp" else runtime_quality_levels()[2]
                    # 统一走多核分带并行编码（_ENC_POOL），30fps 与 60fps 拖窗/滚动都能显著缩短单帧编码耗时
                    tiles, mime = await asyncio.to_thread(_encode_rects_fast, img, rects, fmt, quality)
                    pkt = {
                        "type": "frame",
                        "seq": seq,
                        "full": False,
                        "w": curr_raw.width,
                        "h": curr_raw.height,
                        "mime": mime,
                        "tiles": tiles,
                        "ts": ts_ms,
                        "_rects": rects,
                    }
                    for s in group:
                        self._clear_pending(s, cols, rows)
                        self._enqueue(s, pkt)

                self._prev_raw = curr_raw
                idle_streak = 0 if frame_changed else idle_streak + 1
                next_interval = self._sample_interval(base_interval, idle_streak)
                # 不能留 10ms 地板：工作耗时 12ms 时会把 60fps 拖成 45fps
                wait_s = max(0.0, next_interval - (time.perf_counter() - t0))
                try:
                    await asyncio.wait_for(self._nudge.wait(), timeout=wait_s)
                    await asyncio.sleep(INPUT_REPAINT_GRACE)
                    idle_streak = 0
                except asyncio.TimeoutError:
                    pass
        except asyncio.CancelledError:
            return
