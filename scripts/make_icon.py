#!/usr/bin/env python3
"""生成 1024x1024 App 图标（纯标准库，无第三方依赖）。
图案：白底 + 黑色无限环一笔线条，代表「回环续签」。
"""
import math
import struct
import sys
import zlib
from pathlib import Path

SIZE = 1024
OUT = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).resolve().parent.parent / "Resources/Assets.xcassets/AppIcon.appiconset/AppIcon-1024.png"


def glyph_alpha(x, y):
    # 伯努利双纽线：(x²+y²)² = 2a²(x²−y²)，用隐函数梯度近似距离画描边
    cx = cy = SIZE / 2
    a = SIZE * 0.30
    dx = x - cx
    dy = (y - cy) * 1.55  # 纵向压扁，和概念图一致的横向无限环
    r2 = dx * dx + dy * dy
    f = r2 * r2 - 2 * a * a * (dx * dx - dy * dy)
    gx = 4 * dx * r2 - 4 * a * a * dx
    gy = 4 * dy * r2 + 4 * a * a * dy
    grad = math.hypot(gx, gy)
    if grad == 0:
        return 0.0
    dist = abs(f) / grad
    half = SIZE * 0.021  # 线宽约 43px
    if dist <= half:
        return 1.0
    if dist <= half + 2.0:
        return 1.0 - (dist - half) / 2.0
    return 0.0


def render():
    rows = []
    for y in range(SIZE):
        row = bytearray()
        row.append(0)
        for x in range(SIZE):
            a = glyph_alpha(x + 0.5, y + 0.5)
            v = int(255 * (1.0 - a))
            row += bytes((v, v, v, 255))
        rows.append(bytes(row))
    raw = b"".join(rows)

    def chunk(tag, data):
        c = struct.pack(">I", len(data)) + tag + data
        return c + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)

    png = b"\x89PNG\r\n\x1a\n"
    png += chunk(b"IHDR", struct.pack(">IIBBBBB", SIZE, SIZE, 8, 6, 0, 0, 0))
    png += chunk(b"IDAT", zlib.compress(raw, 9))
    png += chunk(b"IEND", b"")
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_bytes(png)
    print(f"icon written: {OUT} ({len(png)} bytes)")


if __name__ == "__main__":
    render()
