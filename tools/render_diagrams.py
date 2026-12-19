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
```

Columns are laid out left to right, boxes top to bottom, text is wrapped to
the box width, and arrows are routed with right angles between box edges.
``--check`` fails (exit 1) on unknown ids, duplicate ids, empty boxes or a
label too long to fit. The output is deterministic: no dates, no randomness.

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
    notes = [w for n in (spec.get("notes") or []) for w in wrap("- " + n, SUB, width - 80)]
    height = int(zone_bottom + 30 + len(notes) * (SUB + 8) + 30)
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
    for a in spec.get("arrows") or []:
        src, dst = boxes.get(str(a.get("from"))), boxes.get(str(a.get("to")))
        if not src or not dst:
            errors.append(f"{where}: arrow {a.get('from')!r} -> {a.get('to')!r} names an unknown box")
            continue
        label = str(a.get("label", "") or "")
        if src.col == dst.col:
            down = dst.y0 >= src.y1
            x = (src.x0 + src.x1) / 2
            pts = [(x, src.y1), (x, dst.y0)] if down else [(x, src.y0), (x, dst.y1)]
            lx, ly = x + 8, (pts[0][1] + pts[1][1]) / 2 - 8
        else:
            right = dst.col > src.col
            sy, ty = (src.y0 + src.y1) / 2, (dst.y0 + dst.y1) / 2
            sx, tx = (src.x1, dst.x0) if right else (src.x0, dst.x1)
            mx = (sx + tx) / 2 if abs(dst.col - src.col) == 1 else (sx + (GAP_X / 2 if right else -GAP_X / 2))
            pts = [(sx, sy), (mx, sy), (mx, ty), (tx, ty)] if abs(sy - ty) > 1 else [(sx, sy), (tx, ty)]
            lx, ly = min(sx, tx) + 6, sy - ARROW - 10
        c.path(pts)
        if label:
            limit = GAP_X + (COL_W - BOX_W) + 5 if src.col != dst.col else COL_W - BOX_W / 2 - 10
            if text_w(label, ARROW) > limit:
                errors.append(f"{where}: arrow label {label!r} is too long")
            c.text(lx, ly, label, ARROW, color=QUIET, bg="white")
    for i, n in enumerate(notes):
        c.text(40, zone_bottom + 24 + i * (SUB + 8), n, SUB, color=QUIET)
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
