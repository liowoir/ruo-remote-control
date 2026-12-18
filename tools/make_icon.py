"""Draws the Flux icon (no dependencies) and writes flux.ico (16..256 px, PNG-compressed) + a 256 px preview PNG.

Design: rounded-square tile with a deep blue -> violet gradient, a monitor outline, and a lightning bolt
streaking through it (speed + remote screen).
"""
import math
import struct
import sys
import zlib

SS = 4  # supersampling per axis


def lerp(a, b, t):
    return a + (b - a) * t


def mix(c1, c2, t):
    return tuple(lerp(a, b, t) for a, b in zip(c1, c2))


def rounded_rect_sdf(x, y, cx, cy, hw, hh, r):
    dx = abs(x - cx) - (hw - r)
    dy = abs(y - cy) - (hh - r)
    ox, oy = max(dx, 0.0), max(dy, 0.0)
    return math.hypot(ox, oy) + min(max(dx, dy), 0.0) - r


def in_poly(x, y, pts):
    inside = False
    j = len(pts) - 1
    for i in range(len(pts)):
        xi, yi = pts[i]
        xj, yj = pts[j]
        if (yi > y) != (yj > y) and x < (xj - xi) * (y - yi) / (yj - yi) + xi:
            inside = not inside
        j = i
    return inside


BOLT = [(0.585, 0.155), (0.345, 0.545), (0.505, 0.545), (0.415, 0.845), (0.695, 0.430), (0.535, 0.430), (0.640, 0.155)]


def shade(u, v):
    """Colour (r,g,b,a) of the icon at normalized coordinates u,v in [0,1]."""
    # Background tile.
    d = rounded_rect_sdf(u, v, 0.5, 0.5, 0.47, 0.47, 0.20)
    if d > 0:
        return (0, 0, 0, 0)
    t = (u * 0.35 + v * 0.65)
    col = mix((24, 44, 112), (92, 36, 142), t)  # deep blue -> violet
    # Soft highlight at the top.
    glow = max(0.0, 1.0 - math.hypot(u - 0.35, v - 0.18) / 0.55)
    col = mix(col, (70, 120, 220), glow * 0.35)
    # Monitor outline + stand.
    mon = rounded_rect_sdf(u, v, 0.5, 0.45, 0.30, 0.22, 0.05)
    if -0.035 < mon < 0.0:
        col = mix(col, (205, 230, 255), 0.85)
    elif mon <= -0.035:
        col = mix(col, (12, 20, 48), 0.55)  # dark screen
    if abs(u - 0.5) < 0.025 and 0.67 < v < 0.75:
        col = mix(col, (205, 230, 255), 0.85)
    if rounded_rect_sdf(u, v, 0.5, 0.765, 0.13, 0.022, 0.02) < 0:
        col = mix(col, (205, 230, 255), 0.85)
    # Lightning bolt with a cyan glow.
    if in_poly(u, v, BOLT):
        k = (v - 0.15) / 0.7
        col = mix((255, 236, 120), (79, 195, 247), max(0.0, min(1.0, k)))
    return (col[0], col[1], col[2], 255)


def render(size):
    px = bytearray()
    for y in range(size):
        px.append(0)  # PNG filter: none
        for x in range(size):
            acc = [0.0, 0.0, 0.0, 0.0]
            for sy in range(SS):
                for sx in range(SS):
                    u = (x + (sx + 0.5) / SS) / size
                    v = (y + (sy + 0.5) / SS) / size
                    r, g, b, a = shade(u, v)
                    acc[0] += r * a
                    acc[1] += g * a
                    acc[2] += b * a
                    acc[3] += a
            n = SS * SS
            a = acc[3] / n
            if a > 0:
                px += bytes((int(acc[0] / acc[3] + 0.5), int(acc[1] / acc[3] + 0.5), int(acc[2] / acc[3] + 0.5), int(a + 0.5)))
            else:
                px += b"\0\0\0\0"
    return bytes(px)


def png(size, raw):
    def chunk(tag, data):
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)
    ihdr = struct.pack(">IIBBBBB", size, size, 8, 6, 0, 0, 0)
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"IDAT", zlib.compress(raw, 9)) + chunk(b"IEND", b"")


def main(out_ico, out_png):
    sizes = [16, 24, 32, 48, 64, 128, 256]
    images = [png(s, render(s)) for s in sizes]
    header = struct.pack("<HHH", 0, 1, len(sizes))
    offset = 6 + 16 * len(sizes)
    entries = b""
    for s, data in zip(sizes, images):
        entries += struct.pack("<BBBBHHII", s % 256, s % 256, 0, 0, 1, 32, len(data), offset)
        offset += len(data)
    with open(out_ico, "wb") as f:
        f.write(header + entries + b"".join(images))
    with open(out_png, "wb") as f:
        f.write(images[-1])


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
