#!/usr/bin/env python3
"""Render every lesson's architecture diagram from its ``docs/architecture.yaml``.

Author: Animesh Kumar Dubey

Usage (from the repository root):

    python3 tools/render_diagrams.py                 # write docs/architecture.{svg,png} everywhere
    python3 tools/render_diagrams.py --check         # validate specs and layouts, write nothing
    python3 tools/render_diagrams.py --only docker/multi-stage-builds

A diagram is described once, as data, so the PNG and the SVG always show the
same picture and nobody positions boxes by hand:

```yaml
title: Multi-stage build for the Go orders service
subtitle: builder stage compiles, the final stage is distroless (10.9 MB)
columns:
  - name: Build context
    color: gray                 # gray, blue, green, amber, red, purple, teal
    boxes:
      - id: src
        title: Source
        lines: [go.mod, main.go]
  - name: Image
    color: blue
    boxes:
      - {id: final, title: distroless/static, lines: [nonroot user, one binary]}
arrows:
  - {from: src, to: final, label: COPY --from=builder}
notes:                          # optional, printed under the columns
  - Every number above is measured by tests/regression.
key:                            # only for a box color that is no column's color
  red: request refused
```

Columns are laid out left to right, boxes top to bottom, text is wrapped to
the box width, and arrows are routed with right angles between box edges; an
arrow that would cross another box goes around it instead (``route_arrows``).
A color key is drawn at the bottom of every diagram: each column's color with
the column's name, then the meanings given under ``key``. ``--check`` fails
(exit 1) on unknown ids, duplicate ids, empty boxes, a box color missing from
the key or a label too long to fit. The output is deterministic: no dates, no randomness.

Requirements: Python 3.10+, Pillow, PyYAML, DejaVu fonts.
"""

from __future__ import annotations

import argparse
import sys
from dataclasses import dataclass, field
from pathlib import Path
from xml.sax.saxutils import escape

import yaml
from PIL import Image, ImageDraw, ImageFont

ROOT = Path(__file__).resolve().parent.parent
FONT_DIRS = [Path("/usr/share/fonts/truetype/dejavu"), Path("/usr/share/fonts/dejavu"),
             Path("/Library/Fonts"), Path("C:/Windows/Fonts")]

PALETTE = {
    #        stroke      fill        zone fill
    "gray": ("#5f6b7a", "#f3f5f8", "#fafbfc"),
    "blue": ("#2f6fb0", "#e8f1fb", "#f6faff"),
    "green": ("#2e8b57", "#e7f6ee", "#f5fcf8"),
    "amber": ("#b7791f", "#fdf3e1", "#fffbf3"),
    "red": ("#c0392b", "#fdeaea", "#fff7f7"),
    "purple": ("#6b46c1", "#f0eafd", "#faf8ff"),
    "teal": ("#127a7a", "#e3f5f5", "#f5fcfc"),
}
INK, QUIET, EDGE = "#1d2430", "#4a5565", "#3d4756"

TITLE, SUB, ZONE, BOX_T, BOX_L, ARROW = 24, 15, 16, 16, 13, 12
COL_W, BOX_W, GAP_X, GAP_Y, PAD = 300, 250, 70, 26, 18


def _font_path(bold: bool) -> str:
    name = "DejaVuSans-Bold.ttf" if bold else "DejaVuSans.ttf"
    for d in FONT_DIRS:
        if (d / name).exists():
            return str(d / name)
    raise SystemExit(f"font {name} not found; install fonts-dejavu-core")


_FONTS: dict[tuple[int, bool], ImageFont.FreeTypeFont] = {}


def font(size: int, bold: bool = False, scale: int = 1) -> ImageFont.FreeTypeFont:
    key = (size * scale, bold)
    if key not in _FONTS:
        _FONTS[key] = ImageFont.truetype(_font_path(bold), size * scale)
    return _FONTS[key]


def text_w(s: str, size: int, bold: bool = False) -> float:
    return font(size, bold).getlength(s)


def wrap(s: str, size: int, width: float, bold: bool = False) -> list[str]:
    words, lines, cur = str(s).split(), [], ""
    for w in words:
        cand = (cur + " " + w).strip()
        if text_w(cand, size, bold) <= width or not cur:
            cur = cand
        else:
            lines.append(cur)
            cur = w
    if cur:
        lines.append(cur)
    return lines or [""]


@dataclass
class Op:
    kind: str
    args: dict = field(default_factory=dict)


@dataclass
class Box:
    id: str
    x0: float
    y0: float
    x1: float
    y1: float
    col: int


class Canvas:
    def __init__(self, width: int, height: int):
        self.w, self.h, self.ops = width, height, []

    def rect(self, x0, y0, x1, y1, fill, stroke, sw=2.0, r=12, dash=False):
        self.ops.append(Op("rect", dict(x0=x0, y0=y0, x1=x1, y1=y1, fill=fill, stroke=stroke, sw=sw, r=r, dash=dash)))

    def text(self, x, y, s, size, bold=False, color=INK, bg=None):
        self.ops.append(Op("text", dict(x=x, y=y, s=s, size=size, bold=bold, color=color, bg=bg)))

    def path(self, pts, color=EDGE, sw=2.2, head=True):
        self.ops.append(Op("path", dict(pts=pts, color=color, sw=sw, head=head)))


def _arrow_head(p0, p1, size=10):
    (x0, y0), (x1, y1) = p0, p1
    dx, dy = x1 - x0, y1 - y0
    n = max((dx * dx + dy * dy) ** 0.5, 1e-6)
    ux, uy = dx / n, dy / n
    bx, by = x1 - ux * size, y1 - uy * size
    return [(x1, y1), (bx - uy * size * 0.5, by + ux * size * 0.5), (bx + uy * size * 0.5, by - ux * size * 0.5)]


def render_png(c: Canvas, path: Path, scale: int = 2) -> None:
    img = Image.new("RGB", (c.w * scale, c.h * scale), "white")
    d = ImageDraw.Draw(img)
    s = scale
    for op in c.ops:
        a = op.args
        if op.kind == "rect":
            d.rounded_rectangle([a["x0"] * s, a["y0"] * s, a["x1"] * s, a["y1"] * s], radius=a["r"] * s,
                                fill=a["fill"], outline=a["stroke"], width=int(a["sw"] * s))
        elif op.kind == "text":
            f = font(a["size"], a["bold"], s)
            if a["bg"]:
                w = f.getlength(a["s"])
                d.rectangle([a["x"] * s - 4 * s, a["y"] * s - 2 * s, a["x"] * s + w + 4 * s,
                             a["y"] * s + (a["size"] + 6) * s], fill=a["bg"])
            d.text((a["x"] * s, a["y"] * s), a["s"], font=f, fill=a["color"])
        elif op.kind == "path":
            pts = [(x * s, y * s) for x, y in a["pts"]]
            d.line(pts, fill=a["color"], width=int(a["sw"] * s), joint="curve")
            if a["head"]:
                d.polygon(_arrow_head(pts[-2], pts[-1], 10 * s), fill=a["color"])
    img = img.resize((c.w, c.h), Image.LANCZOS)
    img.save(path, optimize=True)


def render_svg(c: Canvas, path: Path) -> None:
    out = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{c.w}" height="{c.h}" viewBox="0 0 {c.w} {c.h}" '
           f'font-family="DejaVu Sans, Verdana, sans-serif">', f'<rect width="{c.w}" height="{c.h}" fill="white"/>']
    for op in c.ops:
        a = op.args
        if op.kind == "rect":
            dash = ' stroke-dasharray="6 5"' if a["dash"] else ""
            out.append(f'<rect x="{a["x0"]:.1f}" y="{a["y0"]:.1f}" width="{a["x1"] - a["x0"]:.1f}" '
                       f'height="{a["y1"] - a["y0"]:.1f}" rx="{a["r"]}" fill="{a["fill"]}" stroke="{a["stroke"]}" '
                       f'stroke-width="{a["sw"]}"{dash}/>')
        elif op.kind == "text":
            if a["bg"]:
                w = text_w(a["s"], a["size"], a["bold"])
                out.append(f'<rect x="{a["x"] - 4:.1f}" y="{a["y"] - 2:.1f}" width="{w + 8:.1f}" '
                           f'height="{a["size"] + 8}" fill="{a["bg"]}"/>')
            weight = ' font-weight="bold"' if a["bold"] else ""
            out.append(f'<text x="{a["x"]:.1f}" y="{a["y"] + a["size"] * 0.93:.1f}" font-size="{a["size"]}"'
                       f'{weight} fill="{a["color"]}">{escape(a["s"])}</text>')
        elif op.kind == "path":
            pts = " ".join(f"{x:.1f},{y:.1f}" for x, y in a["pts"])
            out.append(f'<polyline points="{pts}" fill="none" stroke="{a["color"]}" stroke-width="{a["sw"]}" '
                       f'stroke-linejoin="round"/>')
            if a["head"]:
                hp = " ".join(f"{x:.1f},{y:.1f}" for x, y in _arrow_head(a["pts"][-2], a["pts"][-1]))
                out.append(f'<polygon points="{hp}" fill="{a["color"]}"/>')
    out.append("</svg>")
    path.write_text("\n".join(out) + "\n", encoding="utf-8")


LANE = 18  # distance between two arrows that go around the columns


def _segments(pts):
    return [(min(a[0], b[0]), min(a[1], b[1]), max(a[0], b[0]), max(a[1], b[1])) for a, b in zip(pts, pts[1:])]


def _hits(seg, rect, m=0.0) -> bool:
    return seg[2] > rect[0] - m and seg[0] < rect[2] + m and seg[3] > rect[1] - m and seg[1] < rect[3] + m


def _overlap(p, q, m=7) -> float:
    """Length two parallel segments run on top of each other."""
    if p[0] == p[2] and q[0] == q[2] and abs(p[0] - q[0]) < m:
        return max(0.0, min(p[3], q[3]) - max(p[1], q[1]))
    if p[1] == p[3] and q[1] == q[3] and abs(p[1] - q[1]) < m:
        return max(0.0, min(p[2], q[2]) - max(p[0], q[0]))
    return 0.0


def _plain_route(src: Box, dst: Box):
    """The usual path: straight down a column, or across one gap with two bends."""
    if src.col == dst.col:
        x = (src.x0 + src.x1) / 2
        return [(x, src.y1), (x, dst.y0)] if dst.y0 >= src.y1 else [(x, src.y0), (x, dst.y1)]
    right = dst.col > src.col
    sy, ty = (src.y0 + src.y1) / 2, (dst.y0 + dst.y1) / 2
    sx, tx = (src.x1, dst.x0) if right else (src.x0, dst.x1)
    mx = (sx + tx) / 2 if abs(dst.col - src.col) == 1 else (sx + (GAP_X / 2 if right else -GAP_X / 2))
    return [(sx, sy), (mx, sy), (mx, ty), (tx, ty)] if abs(sy - ty) > 1 else [(sx, sy), (tx, ty)]


def _other_routes(src: Box, dst: Box, boxes: dict, top: float, bottom: float, width: float):
    """Paths with other ports, beside a column, or around the columns in a lane under or above them."""
    offs = (0, -16, 16, -32, 32)
    mids = (0, -16, 16, -32, 32)

    def ports(b, side):
        h = (b.y1 - b.y0) / 2 - 12
        return [((b.x1 if side > 0 else b.x0), (b.y0 + b.y1) / 2 + o) for o in offs if abs(o) <= h]

    def gap(b, side):
        return (b.x1 if side > 0 else b.x0) + side * ((COL_W - BOX_W) / 2 + GAP_X / 2)

    last = {b.col: max(o.y1 for o in boxes.values() if o.col == b.col) for b in boxes.values()}
    first = {b.col: min(o.y0 for o in boxes.values() if o.col == b.col) for b in boxes.values()}
    out = []
    if src.col == dst.col:
        for side in (1, -1):
            edge = src.x1 if side > 0 else src.x0
            for p in ports(src, side):
                for q in ports(dst, side):
                    for m in (15, 38, 50, 62):
                        x = edge + side * m
                        if 8 < x < width - 8:
                            out.append([p, (x, p[1]), (x, q[1]), q])
        return out
    side = 1 if dst.col > src.col else -1
    if abs(dst.col - src.col) == 1:
        for p in ports(src, side):
            for q in ports(dst, -side):
                if abs(p[1] - q[1]) <= 1:
                    out.append([p, q])
                    continue
                for m in mids:
                    x = gap(src, side) + m
                    out.append([p, (x, p[1]), (x, q[1]), q])
        return out
    # one bend-free crossing of the columns in between, in a gap between their boxes
    for p in ports(src, side):
        for q in ports(dst, -side):
            levels = {p[1], q[1]}
            for b in boxes.values():
                if min(src.col, dst.col) < b.col < max(src.col, dst.col):
                    levels |= {b.y1 + GAP_Y / 2, b.y0 - GAP_Y / 2}
            for y in sorted(levels):
                x1, x2 = gap(src, side), gap(dst, -side)
                path = [p, (x1, p[1]), (x1, y), (x2, y), (x2, q[1]), q]
                out.append([a for i, a in enumerate(path) if i == 0 or a != path[i - 1]])
    for lane in range(5):
        for under in (True, False):
            y = bottom + 14 + lane * LANE if under else top - 14 - lane * LANE
            starts, ends = [], []
            for b, bag, sd in ((src, starts, side), (dst, ends, -side)):
                edge = b.y1 if under else b.y0
                if edge == (last if under else first)[b.col]:
                    for dx in ((0, -40, 40) if under else (100, 80, 60)):
                        x = (b.x0 + b.x1) / 2 + dx
                        bag.append([(x, edge), (x, y)])
                for port in ports(b, sd):
                    for m in mids:
                        x = gap(b, sd) + m
                        bag.append([port, (x, port[1]), (x, y)])
            out += [a + b[::-1] for a in starts for b in ends]
    return out


def route_arrows(arrows, boxes: dict, fixed: list, top: float, bottom: float, width: float):
    """Choose a path and a label place for every arrow; returns [(points, label x, label y)].

    An arrow keeps its usual path unless that path touches another box or a
    heading, or runs on top of an arrow between other boxes; then the cheapest
    other path is taken. The choice depends only on the spec, never on chance.
    """
    rects = {k: (b.x0, b.y0, b.x1, b.y1) for k, b in boxes.items()}

    def cost(i, pts, routes):
        a, segs, c = arrows[i], _segments(pts), 0.0
        for k, r in rects.items():
            m = -1 if k in (a[0], a[1]) else 5
            c += sum(4000 for s in segs if _hits(s, r, m))
        c += sum(1500 for s in segs for r in fixed if _hits(s, r, 2))
        for j, other in routes.items():
            if j == i:
                continue
            b, shared = arrows[j], arrows[j][0] == a[0] or arrows[j][1] == a[1]
            for s in segs:
                for t in _segments(other):
                    o = _overlap(s, t)
                    if o > 1:
                        c += 0 if shared else 600 + o
                    elif _hits(s, t, -0.5) or (s[0] <= t[0] <= s[2] and t[1] <= s[1] <= t[3] and s[1] == s[3]) or (
                            t[0] <= s[0] <= t[2] and s[1] <= t[1] <= s[3] and t[1] == t[3]):
                        c += 0 if shared else 60
        c += sum((s[2] - s[0]) + (s[3] - s[1]) for s in segs) * 0.12 + 12 * len(segs)
        return c

    routes = {i: _plain_route(boxes[a[0]], boxes[a[1]]) for i, a in enumerate(arrows)}
    for _ in range(4):
        changed = False
        for i, a in enumerate(arrows):
            now = cost(i, routes[i], routes)
            if now < 500:
                continue
            best = min(_other_routes(boxes[a[0]], boxes[a[1]], boxes, top, bottom, width) or [routes[i]],
                       key=lambda p: cost(i, p, routes))
            if cost(i, best, routes) + 1 < now:
                routes[i], changed = best, True
        if not changed:
            break
    placed, out = [], []
    for i, (src, dst, label) in enumerate(arrows):
        pts = routes[i]
        if not label:
            out.append((pts, 0, 0))
            continue
        w, h = text_w(label, ARROW), ARROW + 6
        plain = pts == _plain_route(boxes[src], boxes[dst])
        if boxes[src].col == boxes[dst].col and plain:
            places = [(pts[0][0] + 11, (pts[0][1] + pts[1][1]) / 2 - 8)]
        elif plain:
            places = [(min(pts[0][0], pts[-1][0]) + 6, pts[0][1] - ARROW - 10)]
        else:
            places = []
        for a, b in zip(pts, pts[1:]):
            if a[1] == b[1]:
                x0, x1 = sorted((a[0], b[0]))
                for x in (x0 + 6, (x0 + x1 - w) / 2, x1 - w - 14):
                    places += [(x, a[1] - ARROW - 10), (x, a[1] + 5)]
            else:
                y0, y1 = sorted((a[1], b[1]))
                for f in (0.5, 0.3, 0.7):
                    places += [(a[0] + 11, y0 + (y1 - y0) * f - 8), (a[0] - w - 11, y0 + (y1 - y0) * f - 8)]

        def place_cost(p):
            r = (p[0] - 4, p[1] - 1, p[0] + w + 4, p[1] + h)
            c = sum(300 for b in rects.values() if _hits(r, b, -1)) + sum(300 for b in fixed + placed if _hits(r, b))
            for j, o in routes.items():
                c += sum(40 if j == i else 90 for s in _segments(o) if _hits(s, r))
            if r[0] < 4 or r[2] > width - 4:
                c += 1000
            return c
        best = min(range(len(places)), key=lambda k: (place_cost(places[k]) + (0 if k == 0 else 20), k))
        x, y = places[best]
        placed.append((x - 4, y - 1, x + w + 4, y + h))
        out.append((pts, x, y))
    return out


def color_key(spec: dict, where: str, errors: list[str]) -> list[tuple[str, str]]:
    """(color, meaning) of every box color: the columns, then the extra colors under ``key``."""
    cols = spec.get("columns") or []
    items = [(c.get("color", "gray"), str(c.get("name", ""))) for c in cols if c.get("boxes")]
    extra = {str(k): str(v) for k, v in (spec.get("key") or {}).items()}
    known = {c for c, _ in items} | set(extra)
    for c in cols:
        for b in c.get("boxes") or []:
            if b.get("color") and b["color"] not in known:
                errors.append(f"{where}: box {b.get('id')!r} is {b['color']}, which the key does not explain")
    return items + list(extra.items())


def draw_key(c: Canvas, y: float, items: list[tuple[str, str]], width: float) -> float:
    """Draw the key (or only measure it when ``c`` is None); returns the y under it."""
    x0, x = 150, 150
    rows: list[list] = [[]]
    for color, meaning in items:
        w = 34 + text_w(meaning, BOX_L) + 26
        if x + w - 26 > width - 40 and rows[-1]:
            rows.append([])
            x = x0
        rows[-1].append((x, color, meaning))
        x += w
    if c:
        c.text(40, y, "Color key", BOX_L, True)
        for i, row in enumerate(rows):
            for x, color, meaning in row:
                stroke, fill, _ = PALETTE.get(color, PALETTE["gray"])
                c.rect(x, y + i * 24, x + 26, y + i * 24 + 16, fill, stroke, 2.0, 4)
                c.text(x + 34, y + i * 24, meaning, BOX_L)
        yl = y + len(rows) * 24
        c.path([(x0, yl + 8), (x0 + 40, yl + 8)])
        t = "a call, data or the next step, in the arrow's direction"
        c.text(x0 + 50, yl, t, BOX_L)
        x = x0 + 50 + text_w(t, BOX_L) + 26
        c.rect(x, yl, x + 26, yl + 16, "white", PALETTE["gray"][0], 1.5, 4, dash=True)
        c.text(x + 34, yl, "one group of boxes", BOX_L)
    return y + (len(rows) + 1) * 24


def layout(spec: dict, where: str) -> tuple[Canvas, list[str]]:
    errors: list[str] = []
    cols = spec.get("columns") or []
    if not spec.get("title"):
        errors.append(f"{where}: missing title")
    if not cols:
        errors.append(f"{where}: no columns")
        return Canvas(10, 10), errors
    width = max(len(cols) * COL_W + (len(cols) - 1) * GAP_X + 2 * 40, 900)
    title_lines = wrap(spec.get("title", ""), TITLE, width - 80, True)[:2]
    sub_lines = wrap(spec.get("subtitle", ""), SUB, width - 80)[:2] if spec.get("subtitle") else []
    top = 24 + len(title_lines) * (TITLE + 8) + len(sub_lines) * (SUB + 6) + 22
    inner = BOX_W - 2 * PAD
    boxes: dict[str, Box] = {}
    col_heights, drawn = [], []
    for ci, col in enumerate(cols):
        x = 40 + ci * (COL_W + GAP_X)
        y = top + 44
        for b in col.get("boxes") or []:
            bid = str(b.get("id", ""))
            if not bid:
                errors.append(f"{where}: a box in column {col.get('name')!r} has no id")
            if bid in boxes:
                errors.append(f"{where}: duplicate box id {bid!r}")
            tl = wrap(b.get("title", ""), BOX_T, inner, True)
            ll = [w for line in (b.get("lines") or []) for w in wrap(line, BOX_L, inner)]
            if not b.get("title"):
                errors.append(f"{where}: box {bid!r} has no title")
            h = PAD + len(tl) * (BOX_T + 6) + (6 if ll else 0) + len(ll) * (BOX_L + 6) + PAD - 6
            bx0 = x + (COL_W - BOX_W) / 2
            boxes[bid] = Box(bid, bx0, y, bx0 + BOX_W, y + h, ci)
            drawn.append((bid, tl, ll, col.get("color", "gray"), b.get("color")))
            y += h + GAP_Y
        col_heights.append(y)
        if col.get("color", "gray") not in PALETTE:
            errors.append(f"{where}: unknown color {col.get('color')!r}")
    zone_bottom = max(col_heights) + 10
    arrows = []
    for a in spec.get("arrows") or []:
        src, dst, label = str(a.get("from")), str(a.get("to")), str(a.get("label", "") or "")
        if src not in boxes or dst not in boxes:
            errors.append(f"{where}: arrow {a.get('from')!r} -> {a.get('to')!r} names an unknown box")
            continue
        limit = COL_W - BOX_W / 2 - 10 if boxes[src].col == boxes[dst].col else GAP_X + (COL_W - BOX_W) + 5
        if label and text_w(label, ARROW) > limit:
            errors.append(f"{where}: arrow label {label!r} is too long")
        arrows.append((src, dst, label))
    names = [(40 + ci * (COL_W + GAP_X) + 12, top + 10,
              40 + ci * (COL_W + GAP_X) + 14 + text_w(wrap(col.get("name", ""), ZONE, COL_W - 24, True)[0], ZONE, True),
              top + 32) for ci, col in enumerate(cols)]
    routed = route_arrows(arrows, boxes, names, top, zone_bottom, width)
    ys = [p[1] for pts, _, _ in routed for p in pts] or [top]
    ys += [ly for (_, _, label), (_, _, ly) in zip(arrows, routed) if label]
    lift = max(0.0, top - 8 - min(ys))  # room for arrows that pass above the columns
    if lift:
        top, zone_bottom = top + lift, zone_bottom + lift
        for b in boxes.values():
            b.y0, b.y1 = b.y0 + lift, b.y1 + lift
        routed = [([(x, y + lift) for x, y in pts], lx, ly + lift) for pts, lx, ly in routed]
        ys = [y + lift for y in ys]
    under = max(0.0, max(ys) + 4 - zone_bottom)  # and below them
    if under:
        under += 12
    notes = [w for n in (spec.get("notes") or []) for w in wrap("- " + n, SUB, width - 80)]
    key = color_key(spec, where, errors)
    key_top = zone_bottom + under + 24 + len(notes) * (SUB + 8) + 14
    height = int(draw_key(None, key_top, key, width) + 16)
    c = Canvas(int(width), height)
    for i, line in enumerate(title_lines):
        c.text(40, 24 + i * (TITLE + 8), line, TITLE, True)
    for i, line in enumerate(sub_lines):
        c.text(40, 30 + len(title_lines) * (TITLE + 8) + i * (SUB + 6), line, SUB, color=QUIET)
    for ci, col in enumerate(cols):
        stroke, _, zfill = PALETTE.get(col.get("color", "gray"), PALETTE["gray"])
        x = 40 + ci * (COL_W + GAP_X)
        c.rect(x, top, x + COL_W, zone_bottom, zfill, stroke, 1.5, 16, dash=True)
        name = wrap(col.get("name", ""), ZONE, COL_W - 24, True)[0]
        c.text(x + 12, top + 12, name, ZONE, True, stroke)
    for bid, tl, ll, ccolor, bcolor in drawn:
        b = boxes[bid]
        stroke, fill, _ = PALETTE.get(bcolor or ccolor, PALETTE["gray"])
        c.rect(b.x0, b.y0, b.x1, b.y1, fill, stroke, 2.0, 12)
        y = b.y0 + PAD - 4
        for t in tl:
            c.text(b.x0 + PAD, y, t, BOX_T, True)
            y += BOX_T + 6
        y += 6 if ll else 0
        for t in ll:
            c.text(b.x0 + PAD, y, t, BOX_L, color=QUIET)
            y += BOX_L + 6
    for pts, _, _ in routed:
        c.path(pts)
    for (_, _, label), (_, lx, ly) in zip(arrows, routed):
        if label:
            c.text(lx, ly, label, ARROW, color=QUIET, bg="white")
    for i, n in enumerate(notes):
        c.text(40, zone_bottom + under + 24 + i * (SUB + 8), n, SUB, color=QUIET)
    draw_key(c, key_top, key, width)
    return c, errors


def find_specs(only: str | None) -> list[Path]:
    specs = sorted(p for p in ROOT.rglob("docs/architecture.yaml")
                   if ".git" not in p.parts and "node_modules" not in p.parts)
    if only:
        target = (ROOT / only).resolve()
        specs = [p for p in specs if target in p.resolve().parents]
    return specs


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--check", action="store_true", help="validate only, write nothing")
    ap.add_argument("--only", help="a lesson or section folder, relative to the repository root")
    args = ap.parse_args(argv)
    problems = 0
    specs = find_specs(args.only)
    for spec_path in specs:
        rel = spec_path.relative_to(ROOT).as_posix()
        spec = yaml.safe_load(spec_path.read_text(encoding="utf-8")) or {}
        canvas, errors = layout(spec, rel)
        for e in errors:
            print("ERROR", e)
        problems += len(errors)
        if not errors and not args.check:
            render_svg(canvas, spec_path.with_suffix(".svg"))
            render_png(canvas, spec_path.with_suffix(".png"))
    print(f"{len(specs)} diagram(s), {problems} problem(s)")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
