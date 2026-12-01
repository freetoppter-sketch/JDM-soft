"""Generate the JDM Soft favicon (pure Python, no dependencies)."""
from __future__ import annotations

import math
import struct
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "jdmsoft" / "ui" / "favicon.ico"
MASTER = 512

SHIELD = [
    (0.500, 0.090), (0.805, 0.205), (0.795, 0.470), (0.756, 0.585),
    (0.690, 0.690), (0.600, 0.780), (0.500, 0.835), (0.400, 0.780),
    (0.310, 0.690), (0.244, 0.585), (0.205, 0.470), (0.195, 0.205),
]
CHECK = [(0.335, 0.490), (0.455, 0.610), (0.680, 0.355)]
CHECK_WIDTH = 0.075


def _point_in_polygon(x: float, y: float, poly) -> bool:
    inside = False
    j = len(poly) - 1
    for i in range(len(poly)):
        xi, yi = poly[i]
        xj, yj = poly[j]
        if (yi > y) != (yj > y) and x < (xj - xi) * (y - yi) / (yj - yi + 1e-12) + xi:
            inside = not inside
        j = i
    return inside


def _segment_distance(px, py, ax, ay, bx, by) -> float:
    dx, dy = bx - ax, by - ay
    length_sq = dx * dx + dy * dy
    t = 0.0 if length_sq == 0 else max(0.0, min(1.0, ((px - ax) * dx + (py - ay) * dy) / length_sq))
    cx, cy = ax + t * dx, ay + t * dy
    return math.hypot(px - cx, py - cy)


def _mix(c1, c2, t):
    return tuple(int(round(c1[i] + (c2[i] - c1[i]) * t)) for i in range(3))


def pixel(x: float, y: float):
    """Return RGBA for normalized coordinates (0..1)."""
    # Rounded-square background.
    margin = 0.035
    radius = 0.22
    cx = min(max(x, margin + radius), 1 - margin - radius)
    cy = min(max(y, margin + radius), 1 - margin - radius)
    distance = math.hypot(x - cx, y - cy)
    if x < margin or x > 1 - margin or y < margin or y > 1 - margin:
        return (0, 0, 0, 0)
    if distance > radius:
        return (0, 0, 0, 0)
    if radius - distance < 0.004:
        return (200, 255, 69, 255)
    # Background gradient with subtle vignette.
    bg = _mix((13, 22, 32), (7, 12, 17), (x + y) / 2)
    if _point_in_polygon(x, y, SHIELD):
        # Shield gradient + inner edge.
        shade = _mix((214, 255, 114), (72, 226, 183), (y - 0.09) / 0.75)
        if min(_point_in_polygon(x, y, [
            (sx * 0.93 + 0.035, sy * 0.93 + 0.045) for sx, sy in SHIELD
        ]), True) and not _point_in_polygon(x, y, [
            (sx * 0.86 + 0.07, sy * 0.86 + 0.065) for sx, sy in SHIELD
        ]):
            shade = _mix(shade, (28, 48, 32), 0.35)
        # Check mark carved into the shield.
        check_dist = min(
            _segment_distance(x, y, CHECK[i][0], CHECK[i][1], CHECK[i + 1][0], CHECK[i + 1][1])
            for i in range(len(CHECK) - 1)
        )
        if check_dist < CHECK_WIDTH / 2:
            shade = (10, 17, 22)
        return (*shade, 255)
    # Outer glow around the shield.
    glow = min(
        math.hypot(x - sx, y - sy) for sx, sy in SHIELD
    )
    if glow < 0.05:
        alpha = int(70 * (1 - glow / 0.05))
        return (200, 255, 69, alpha)
    return (*bg, 255)


def make_master() -> list[list[tuple[int, int, int, int]]]:
    rows = []
    for y in range(MASTER):
        row = []
        ny = (y + 0.5) / MASTER
        for x in range(MASTER):
            nx = (x + 0.5) / MASTER
            row.append(pixel(nx, ny))
        rows.append(row)
    return rows


def downsample(master, size: int):
    factor = MASTER / size
    rows = []
    for y in range(size):
        row = []
        for x in range(size):
            rs = gs = bs = alpha_sum = 0.0
            total = 0
            for sy in range(int(y * factor), int((y + 1) * factor)):
                for sx in range(int(x * factor), int((x + 1) * factor)):
                    r, g, b, a = master[sy][sx]
                    rs += r * a
                    gs += g * a
                    bs += b * a
                    alpha_sum += a
                    total += 1
            if alpha_sum:
                row.append((int(rs / alpha_sum), int(gs / alpha_sum), int(bs / alpha_sum), int(alpha_sum / total)))
            else:
                row.append((0, 0, 0, 0))
        rows.append(row)
    return rows


def png_bytes(rows) -> bytes:
    height = len(rows)
    width = len(rows[0])
    raw = bytearray()
    for row in rows:
        raw.append(0)
        for pixel in row:
            raw.extend(pixel)
    def chunk(tag: bytes, data: bytes) -> bytes:
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)
    header = struct.pack(">IIBBBBB", width, height, 8, 6, 0, 0, 0)
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", header) + chunk(b"IDAT", zlib.compress(bytes(raw), 9)) + chunk(b"IEND", b"")


def ico_bytes(images) -> bytes:
    count = len(images)
    header = struct.pack("<HHH", 0, 1, count)
    offset = 6 + 16 * count
    entries = b""
    payload = b""
    for size, data in images:
        entries += struct.pack("<BBBBHHII", 0 if size >= 256 else size, 0 if size >= 256 else size,
                              0, 0, 1, 32, len(data), offset)
        payload += data
        offset += len(data)
    return header + entries + payload


def main() -> None:
    print("Rendering master icon…")
    master = make_master()
    sizes = [16, 24, 32, 48, 64, 128, 256]
    images = []
    for size in sizes:
        print(f"  {size}x{size}")
        images.append((size, png_bytes(downsample(master, size))))
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_bytes(ico_bytes(images))
    print(f"Wrote {OUT} ({OUT.stat().st_size} bytes)")
    svg = ROOT / "jdmsoft" / "ui" / "logo.svg"
    svg.write_text(
        """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 120 120">
  <rect x="6" y="6" width="108" height="108" rx="26" fill="#0b141d" stroke="#c8ff45" stroke-opacity=".5"/>
  <path d="M60 20l34 14v28c0 22-15 38-34 46-19-8-34-24-34-46V34l34-14z" fill="url(#g)"/>
  <path d="M44 60l11 11 22-24" fill="none" stroke="#0b141d" stroke-width="8" stroke-linecap="round" stroke-linejoin="round"/>
  <defs><linearGradient id="g" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#d6ff72"/><stop offset="1" stop-color="#48e2b7"/></linearGradient></defs>
</svg>""",
        encoding="utf-8",
    )
    print(f"Wrote {svg}")


if __name__ == "__main__":
    main()
