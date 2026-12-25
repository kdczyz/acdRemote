#!/usr/bin/env python3
"""Generate the acdRemote macOS application icon from the four-tile brand mark."""
from pathlib import Path
import subprocess

import numpy as np
from PIL import Image, ImageDraw, ImageFilter

ROOT = Path(__file__).resolve().parent.parent
BUILD = ROOT / "build"
ICONSET = BUILD / "icon.iconset"


def rounded_mask(size, box, radius):
    mask = Image.new("L", (size, size), 0)
    ImageDraw.Draw(mask).rounded_rectangle(box, radius=radius, fill=255)
    return mask


def make_icon(size=1024):
    scale = 2
    canvas = size * scale
    box = (102 * scale, 102 * scale, 922 * scale, 922 * scale)
    radius = 184 * scale

    # Outer soft shadow.
    shadow = Image.new("RGBA", (canvas, canvas), (0, 0, 0, 0))
    ImageDraw.Draw(shadow).rounded_rectangle(
        (box[0], box[1] + 16 * scale, box[2], box[3] + 16 * scale),
        radius=radius,
        fill=(5, 12, 26, 95),
    )
    shadow = shadow.filter(ImageFilter.GaussianBlur(26 * scale))

    # Navy vertical gradient for the rounded square.
    grad = np.zeros((canvas, canvas, 3), dtype=np.uint8)
    top = np.array([25, 38, 58], dtype=np.float32)
    bottom = np.array([10, 18, 32], dtype=np.float32)
    for y in range(canvas):
        ratio = min(1.0, max(0.0, (y - box[1]) / max(1, box[3] - box[1])))
        grad[y, :, :] = (top * (1 - ratio) + bottom * ratio).astype(np.uint8)
    surface = Image.fromarray(grad, "RGB").convert("RGBA")
    surface.putalpha(rounded_mask(canvas, box, radius))

    # Subtle diagonal brand-blue glow.
    glow = Image.new("RGBA", (canvas, canvas), (0, 0, 0, 0))
    ImageDraw.Draw(glow).ellipse(
        (510 * scale, 560 * scale, 1040 * scale, 1080 * scale),
        fill=(15, 98, 254, 85),
    )
    glow = glow.filter(ImageFilter.GaussianBlur(120 * scale))
    glow.putalpha(Image.composite(glow.getchannel("A"), Image.new("L", (canvas, canvas), 0), rounded_mask(canvas, box, radius)))
    surface = Image.alpha_composite(surface, glow)

    icon = Image.alpha_composite(shadow, surface)
    draw = ImageDraw.Draw(icon)

    # Four brand tiles.
    gap = 58 * scale
    tile = 276 * scale
    left_x = 102 * scale + (820 * scale - (tile * 2 + gap)) // 2
    top_y = 102 * scale + (820 * scale - (tile * 2 + gap)) // 2
    tiles = [
        ((left_x, top_y), (255, 255, 255, 255)),
        ((left_x + tile + gap, top_y), (168, 188, 211, 235)),
        ((left_x, top_y + tile + gap), (168, 188, 211, 235)),
        ((left_x + tile + gap, top_y + tile + gap), (59, 130, 246, 255)),
    ]
    for (x, y), color in tiles:
        draw.rounded_rectangle((x, y, x + tile, y + tile), radius=72 * scale, fill=color)

    # Thin highlight on the top edge for a native icon feel.
    draw.rounded_rectangle(box, radius=radius, outline=(255, 255, 255, 36), width=3 * scale)

    return icon.resize((size, size), Image.Resampling.LANCZOS)


def main():
    BUILD.mkdir(parents=True, exist_ok=True)
    ICONSET.mkdir(parents=True, exist_ok=True)
    icon = make_icon(1024)
    icon.save(BUILD / "icon.png")
    icon.save(BUILD / "icon-1024.png")

    sizes = {16: [16, 32], 32: [32, 64], 128: [128, 256], 256: [256, 512], 512: [512, 1024]}
    for base, outputs in sizes.items():
        for pixels in outputs:
            suffix = "@2x" if pixels == base * 2 else ""
            icon.resize((pixels, pixels), Image.Resampling.LANCZOS).save(ICONSET / f"icon_{base}x{base}{suffix}.png")

    subprocess.run(["iconutil", "-c", "icns", str(ICONSET), "-o", str(BUILD / "icon.icns")], check=True)
    print(f"Generated {BUILD / 'icon.icns'}")


if __name__ == "__main__":
    main()
