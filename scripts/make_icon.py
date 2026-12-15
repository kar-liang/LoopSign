#!/usr/bin/env python3
"""生成 1024x1024 App 图标（纯标准库，无第三方依赖）。
图案：深青→靛蓝渐变底 + 回环圆环（带缺口与箭头）+ 中心圆点，代表「本地回环 + 自动续签」。
"""
import math
import struct
import sys
import zlib
from pathlib import Path

SIZE = 1024
OUT = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).resolve().parent.parent / "Resources/Assets.xcassets/AppIcon.appiconset/AppIcon-1024.png"


def lerp(a, b, t):
    return a + (b - a) * t


def background(x, y):
    t = (x + y) / (2 * SIZE)
    # 左上深青 -> 右下靛蓝
    r = lerp(0.04, 0.11, t)
    g = lerp(0.24, 0.12, t)
    b = lerp(0.32, 0.42, t)
    # 左上角柔光
    d = math.hypot(x - SIZE * 0.22, y - SIZE * 0.18) / (SIZE * 0.75)
    glow = max(0.0, 1.0 - d) ** 2 * 0.22
    r = min(1.0, r + glow * 0.3)
    g = min(1.0, g + glow * 0.85)
    b = min(1.0, b + glow * 0.9)
    return r, g, b


def glyph_alpha(x, y):
    cx = cy = SIZE / 2
    dx, dy = x - cx, y - cy
    r = math.hypot(dx, dy)
    ang = math.degrees(math.atan2(dy, dx))  # -180..180

    # 中心圆点
    if r <= 74:
        return 1.0
    # 圆环：半径 196..286，右侧留 64° 缺口
    if 196 <= r <= 286:
        gap = 34
        if not (-gap <= ang <= gap):
            # 边缘 2px 抗锯齿
            edge = min(r - 196, 286 - r, 2.0) / 2.0
            return min(1.0, edge)
    # 缺口上沿的箭头（顺时针指向下方）
    # 箭头底部在 (cx + 286*cos(-34°), cy + 286*sin(-34°)) 附近，朝切线方向
    ax = cx + 241 * math.cos(math.radians(-34))
    ay = cy + 241 * math.sin(math.radians(-34))
    ux, uy = dx - (ax - cx), dy - (ay - cy)
    # 旋转到局部坐标：径向 u，切向 v（顺时针向下为正）
    rad = math.radians(-34)
    ur = ux * math.cos(rad) + uy * math.sin(rad)
    ut = -ux * math.sin(rad) + uy * math.cos(rad)
    if abs(ur) <= 74 and -18 <= ut <= 74:
        # 等腰三角形：底边在 ut=-18，顶点在 ut=74
        half = 74 * (74 - ut) / (74 + 18)
        if abs(ur) <= half:
            return 1.0
    return 0.0


def render():
    rows = []
    for y in range(SIZE):
        row = bytearray()
        row.append(0)  # filter type 0
        for x in range(SIZE):
            r, g, b = background(x, y)
            a = glyph_alpha(x + 0.5, y + 0.5)
            if a > 0:
                # 图标前景：近白带一点冷色
                gr, gg, gb = 0.96, 0.99, 1.0
                r = lerp(r, gr, a)
                g = lerp(g, gg, a)
                b = lerp(b, gb, a)
            row += bytes((int(r * 255), int(g * 255), int(b * 255), 255))
        rows.append(bytes(row))
    raw = b"".join(rows)

    def chunk(tag, data):
        c = struct.pack(">I", len(data)) + tag + data
        return c + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)

    png = b"\x89PNG\r\n\x1a\n"
    png += chunk(b"IHDR", struct.pack(">IIBBBBB", SIZE, SIZE, 8, 6, 0, 0, 0))
    png += chunk(b"IDAT", zlib.compress(raw, 9))
    png += chunk(b"IEND", b"")
    return png


if __name__ == "__main__":
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_bytes(render())
    print(f"wrote {OUT} ({OUT.stat().st_size} bytes)")
