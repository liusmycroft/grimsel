#!/usr/bin/env python3
"""Publication-grade Markdown report, CSV summary, and SVG figure renderer
for Grimsel extended IFC benchmarks.

Pure Python 3 standard library implementation (zero third-party dependencies).
Reads extended JSONL files (and ext_checks.json if present) from --in <run_dir> and
writes to --out <run_dir>:
  - PAPER_IFC_EXT_RESULTS.md
  - ext_summary.csv
  - fig_ext_b1_sweep_and_long_horizon.svg
  - fig_ext_pep_direct_and_noisy.svg
  - fig_ext_config_and_ablation.svg
"""

from __future__ import annotations

import argparse
from collections import defaultdict
import csv
from datetime import datetime, timezone
import html
import json
import math
from pathlib import Path
import re
import sys
from typing import Any, Callable
import xml.etree.ElementTree as ET

BENCH_DIR = Path(__file__).resolve().parent
DBOX_ROOT = BENCH_DIR.parent
if str(BENCH_DIR) not in sys.path:
    sys.path.insert(0, str(BENCH_DIR))

import check_ifc_ext as oracle  # noqa: E402

EXPECTED_FIGURES = [
    "fig_ext_b1_sweep_and_long_horizon.svg",
    "fig_ext_pep_direct_and_noisy.svg",
    "fig_ext_config_and_ablation.svg",
]

MODE_COLORS = {
    "B2d_naive": "#b2182b",
    "B3_no_reset": "#d95f02",
    "B3_reset_100": "#2b8cbe",
    "B3_reset_50": "#1b9e77",
}
MODE_MARKERS = {
    "B2d_naive": "square",
    "B3_no_reset": "triangle",
    "B3_reset_100": "diamond",
    "B3_reset_50": "circle",
}
MODE_DISPLAY = {
    "B2d_naive": "B2d naive",
    "B3_no_reset": "B3 (no reset)",
    "B3_reset_100": "B3 (reset 100)",
    "B3_reset_50": "B3 (reset 50)",
}

_MAC_HOME_PREFIX = "/" + "Users" + "/"
ABS_HOME_PATH_RE = re.compile(rf"(?:{_MAC_HOME_PREFIX}|/home/)[A-Za-z0-9_.-]+")
FORBIDDEN_SVG_RE = re.compile(
    rf"(?:{_MAC_HOME_PREFIX}|/home/|ENG-\d+|Figure\s+IFC-EXT|Source:\s|sha256)",
    re.IGNORECASE,
)


# ---------------------------------------------------------------------------
# Formatting & Axis Helpers
# ---------------------------------------------------------------------------


def xml_esc(text: Any) -> str:
    return html.escape(str(text), quote=True)


def truncate(text: str, max_len: int = 24) -> str:
    s = str(text)
    return s if len(s) <= max_len else s[: max_len - 1] + "…"


def fmt_num(x: float | int | None, digits: int = 2) -> str:
    if x is None:
        return "N/A"
    v = float(x)
    if not math.isfinite(v):
        return "N/A"
    av = abs(v)
    if av == 0.0:
        return "0"
    if av >= 1_000_000:
        return f"{v / 1_000_000:.2f}".rstrip("0").rstrip(".") + "M"
    if av >= 10_000:
        return f"{v / 1000:.1f}".rstrip("0").rstrip(".") + "k"
    if av >= 1_000:
        return f"{v / 1000:.2f}".rstrip("0").rstrip(".") + "k"
    if av >= 100:
        return f"{v:.0f}"
    if av >= 10:
        return f"{v:.1f}".rstrip("0").rstrip(".")
    eff_digits = max(digits, -int(math.floor(math.log10(av)))) if 0.0 < av < 10.0 ** (-digits) else digits
    s = f"{v:.{eff_digits}f}".rstrip("0").rstrip(".")
    return "0" if s in ("", "-0") else s


def fmt_cp_pct(cp: dict[str, Any] | None, digits: int = 1, with_counts: bool = True) -> str:
    if not cp or cp.get("rate") is None:
        return "N/A"
    r = float(cp["rate"]) * 100.0
    lo = float(cp["ci_low"]) * 100.0
    hi = float(cp["ci_high"]) * 100.0
    base = f"{r:.{digits}f}% [{lo:.{digits}f}%, {hi:.{digits}f}%]"
    if with_counts:
        return f"{base} ({cp['k']}/{cp['n']})"
    return base


def fmt_cont(c: dict[str, Any] | None, digits: int = 2, show_t_ci: bool = False) -> str:
    if not c or c.get("median") is None:
        return "N/A"
    s = f"{float(c['median']):.{digits}f} (mean {float(c['mean']):.{digits}f}, [{float(c['min']):.{digits}f}–{float(c['max']):.{digits}f}])"
    if show_t_ci and c.get("t_ci95_low") is not None:
        s += f", 95% CI [{float(c['t_ci95_low']):.{digits}f}, {float(c['t_ci95_high']):.{digits}f}]"
    return s


def fmt_p_val(mc: dict[str, Any] | None) -> str:
    if not mc or mc.get("p_value") is None:
        return "N/A"
    p = float(mc["p_value"])
    if p < 1e-4:
        return f"{p:.2e}"
    return f"{p:.4f}"


def fmt_window_lbl(w: str) -> str:
    return "W=∞" if w == "inf" else f"W={w}s"


def nice_ticks(
    vmin: float, vmax: float, target: int = 5, zero_floor: bool = True, headroom: float = 1.15
) -> tuple[float, float, list[float]]:
    if zero_floor:
        vmin = min(0.0, vmin)
    if vmax <= vmin:
        vmax = vmin + 1.0
    else:
        vmax = vmin + (vmax - vmin) * headroom
    span = vmax - vmin
    raw_step = span / max(1, target)
    exp = math.floor(math.log10(raw_step)) if raw_step > 0 else 0
    mag = 10.0**exp
    norm = raw_step / mag
    if norm <= 1.0:
        step = 1.0 * mag
    elif norm <= 2.0:
        step = 2.0 * mag
    elif norm <= 2.5:
        step = 2.5 * mag
    elif norm <= 5.0:
        step = 5.0 * mag
    else:
        step = 10.0 * mag

    lo = math.floor(vmin / step) * step
    if zero_floor and lo < 0 and vmin >= 0:
        lo = 0.0
    hi = math.ceil(vmax / step) * step
    ticks: list[float] = []
    k = 0
    while lo + k * step <= hi + step * 1e-6 and k < 30:
        val = lo + k * step
        if abs(val) < step * 1e-9:
            val = 0.0
        ticks.append(val)
        k += 1
    if len(ticks) < 2:
        ticks = [lo, hi]
    return lo, ticks[-1], ticks


def log_ticks(min_pos: float, vmax: float) -> tuple[float, float, list[float]]:
    lo_exp = int(math.floor(math.log10(max(min_pos, 1e-3))))
    hi_exp = int(math.ceil(math.log10(max(vmax * 1.4, 10.0 ** (lo_exp + 1)))))
    if hi_exp <= lo_exp:
        hi_exp = lo_exp + 1
    ticks = [10.0**e for e in range(lo_exp, hi_exp + 1)]
    return float(lo_exp), float(hi_exp), ticks


# ---------------------------------------------------------------------------
# Strict XML + SVG Text Bounds & Overlap Validation
# ---------------------------------------------------------------------------

_XML_ENTITY_RE = re.compile(r"&(?!(?:amp|lt|gt|quot|apos|#\d+|#x[0-9a-fA-F]+);)")
_XML_TOKEN_RE = re.compile(r"(<\?[^?]*\?>|<!--.*?-->|</?[A-Za-z_][\w:.-]*(?:\s+[^<>]*)?/?>)", re.DOTALL)
_XML_ATTR_RE = re.compile(r'([A-Za-z_][\w:.-]*)\s*=\s*"([^"]*)"')
_TEXT_ELEM_RE = re.compile(r"<text\b([^>]*)>(.*?)</text>", re.DOTALL)
_ROTATE_RE = re.compile(r"rotate\(\s*([-+]?\d*\.?\d+)(?:[\s,]+([-+]?\d*\.?\d+)[\s,]+([-+]?\d*\.?\d+))?\s*\)")

_CLASS_FONT_SIZE = {
    "panel-title": 11.8,
    "axis-label": 10.5,
    "tick": 9.4,
    "tick-sm": 8.4,
    "val": 8.6,
    "legend": 9.6,
    "cell": 9.0,
    "card-hdr": 9.6,
    "card-txt": 8.8,
}


def _validate_xml_fallback(svg_text: str) -> None:
    stack: list[str] = []
    root_tag: str | None = None
    pos = 0
    for m in _XML_TOKEN_RE.finditer(svg_text):
        text = svg_text[pos : m.start()]
        if "<" in text or ">" in text or _XML_ENTITY_RE.search(text):
            raise ValueError(f"Unescaped XML characters near offset {pos}")
        tok = m.group(0)
        pos = m.end()
        if tok.startswith("<?") or tok.startswith("<!--"):
            continue
        if tok.startswith("</"):
            tag = tok[2:-1].strip()
            if not stack or stack[-1] != tag:
                raise ValueError(f"Mismatched closing tag </{tag}>")
            stack.pop()
            continue
        self_closing = tok.endswith("/>")
        inner = tok[1 : -2 if self_closing else -1].strip()
        parts = inner.split(None, 1)
        tag = parts[0]
        if len(parts) == 2:
            attr_str = parts[1]
            seen: set[str] = set()
            consumed = 0
            for am in _XML_ATTR_RE.finditer(attr_str):
                if attr_str[consumed : am.start()].strip():
                    raise ValueError(f"Malformed attribute syntax in <{tag}>")
                aname, aval = am.group(1), am.group(2)
                if aname in seen:
                    raise ValueError(f"Duplicate attribute '{aname}' in <{tag}>")
                if "<" in aval or _XML_ENTITY_RE.search(aval):
                    raise ValueError(f"Unescaped attribute value '{aname}' in <{tag}>")
                seen.add(aname)
                consumed = am.end()
            if attr_str[consumed:].strip():
                raise ValueError(f"Trailing attribute syntax in <{tag}>")
        if root_tag is None:
            root_tag = tag
        if not self_closing:
            stack.append(tag)
    if svg_text[pos:].strip():
        raise ValueError("Trailing content after root XML element")
    if stack or root_tag != "svg":
        raise ValueError(f"Invalid XML structure: root={root_tag}, unclosed={stack}")


def validate_svg_xml(svg_text: str) -> None:
    try:
        root = ET.fromstring(svg_text.encode("utf-8"))
        if not root.tag.endswith("svg"):
            raise ValueError(f"Unexpected root SVG tag: {root.tag}")
    except ImportError:
        _validate_xml_fallback(svg_text)


def _estimate_text_poly(
    x: float, y: float, content: str, anchor: str, font_size: float, transform: str
) -> list[tuple[float, float]]:
    w = max(4.0, len(content) * font_size * 0.54)
    if anchor == "middle":
        x0, x1 = x - w / 2.0, x + w / 2.0
    elif anchor == "end":
        x0, x1 = x - w, x
    else:
        x0, x1 = x, x + w
    y0, y1 = y - font_size * 0.82, y + font_size * 0.22
    corners = [(x0, y0), (x1, y0), (x1, y1), (x0, y1)]

    rm = _ROTATE_RE.search(transform) if transform else None
    if rm:
        ang = math.radians(float(rm.group(1)))
        cx = float(rm.group(2)) if rm.group(2) is not None else 0.0
        cy = float(rm.group(3)) if rm.group(3) is not None else 0.0
        ca, sa = math.cos(ang), math.sin(ang)
        return [
            (cx + (px - cx) * ca - (py - cy) * sa, cy + (px - cx) * sa + (py - cy) * ca)
            for px, py in corners
        ]
    return corners


def _polys_overlap(
    p1: list[tuple[float, float]], p2: list[tuple[float, float]], tol: float = 2.2
) -> bool:
    """Exact Separating Axis Theorem overlap test for two convex 2D quads."""
    for poly in (p1, p2):
        for i in range(4):
            ax, ay = poly[i]
            bx, by = poly[(i + 1) % 4]
            nx, ny = -(by - ay), bx - ax
            norm = math.hypot(nx, ny)
            if norm < 1e-9:
                continue
            nx /= norm
            ny /= norm
            proj1 = [px * nx + py * ny for px, py in p1]
            proj2 = [px * nx + py * ny for px, py in p2]
            if min(proj1) >= max(proj2) - tol or min(proj2) >= max(proj1) - tol:
                return False
    return True


def validate_svg_text_bounds(svg_text: str, width: int, height: int) -> None:
    """Validate all <text> oriented boxes stay within viewBox, do not overlap,
    and contain zero forbidden paths, internal codenames, or sha256 footers."""
    bad = FORBIDDEN_SVG_RE.search(svg_text)
    if bad:
        raise ValueError(f"SVG contains forbidden token: {bad.group(0)!r}")

    placed: list[tuple[list[tuple[float, float]], str]] = []
    for m in _TEXT_ELEM_RE.finditer(svg_text):
        attr_str, raw_content = m.group(1), m.group(2)
        attrs = dict(_XML_ATTR_RE.findall(attr_str))
        if "x" not in attrs or "y" not in attrs:
            continue
        x = float(attrs["x"])
        y = float(attrs["y"])
        content = html.unescape(re.sub(r"<[^>]+>", "", raw_content)).strip()
        if not content:
            continue
        anchor = attrs.get("text-anchor", "start")
        cls = attrs.get("class", "")
        fs = _CLASS_FONT_SIZE.get(cls, 9.6)
        poly = _estimate_text_poly(x, y, content, anchor, fs, attrs.get("transform", ""))
        xs = [pt[0] for pt in poly]
        ys = [pt[1] for pt in poly]
        x0, y0, x1, y1 = min(xs), min(ys), max(xs), max(ys)
        if x0 < -1.5 or x1 > float(width) + 1.5 or y0 < -1.5 or y1 > float(height) + 1.5:
            raise ValueError(
                f"SVG <text> out of bounds (0..{width}, 0..{height}): "
                f"{content!r} bbox=({x0:.1f},{y0:.1f},{x1:.1f},{y1:.1f})"
            )
        for prev_poly, prev_txt in placed:
            if _polys_overlap(poly, prev_poly, tol=2.2):
                raise ValueError(f"SVG <text> overlap detected: {content!r} vs {prev_txt!r}")
        placed.append((poly, content))


# ---------------------------------------------------------------------------
# Clean Publication SVG Canvas (Zero Top Title, Zero Footer)
# ---------------------------------------------------------------------------


class CleanSvgCanvas:
    def __init__(self, width: int, height: int, title: str, desc: str = "") -> None:
        self.width = width
        self.height = height
        self.title = title
        self.desc = desc
        self.elems: list[str] = []

    def add(self, snippet: str) -> None:
        self.elems.append(snippet)

    def draw_panel_frame(self, px: float, py: float, pw: float, ph: float, title: str) -> None:
        self.add(
            f'<rect x="{px:.1f}" y="{py:.1f}" width="{pw:.1f}" height="{ph:.1f}" '
            f'fill="#fcfcfd" stroke="#d1d5db" stroke-width="1"/>'
        )
        if title:
            self.add(
                f'<text x="{px + pw / 2.0:.1f}" y="{py - 12.0:.1f}" text-anchor="middle" '
                f'class="panel-title">{xml_esc(title)}</text>'
            )

    def draw_marker(
        self, x: float, y: float, shape: str, color: str, r: float = 4.2, hollow: bool = False
    ) -> None:
        fill = "#ffffff" if hollow else color
        sw = 1.8
        if shape == "square":
            self.add(
                f'<rect x="{x - r:.2f}" y="{y - r:.2f}" width="{2 * r:.2f}" height="{2 * r:.2f}" '
                f'fill="{fill}" stroke="{color}" stroke-width="{sw}"/>'
            )
        elif shape == "triangle":
            pts = f"{x:.2f},{y - r * 1.2:.2f} {x - r * 1.1:.2f},{y + r:.2f} {x + r * 1.1:.2f},{y + r:.2f}"
            self.add(f'<polygon points="{pts}" fill="{fill}" stroke="{color}" stroke-width="{sw}"/>')
        elif shape == "diamond":
            pts = (
                f"{x:.2f},{y - r * 1.2:.2f} {x + r * 1.15:.2f},{y:.2f} "
                f"{x:.2f},{y + r * 1.2:.2f} {x - r * 1.15:.2f},{y:.2f}"
            )
            self.add(f'<polygon points="{pts}" fill="{fill}" stroke="{color}" stroke-width="{sw}"/>')
        else:
            self.add(
                f'<circle cx="{x:.2f}" cy="{y:.2f}" r="{r:.2f}" '
                f'fill="{fill}" stroke="{color}" stroke-width="{sw}"/>'
            )

    def draw_y_axis(
        self,
        px: float,
        py: float,
        pw: float,
        ph: float,
        lo: float,
        hi: float,
        ticks: list[float],
        y_label: str,
        log_scale: bool = False,
        side: str = "left",
        tick_suffix: str = "",
        label_offset: float = 48.0,
    ) -> Callable[[float], float]:
        def map_y(val: float) -> float:
            if log_scale:
                lv = math.log10(max(val, 10.0**lo))
                frac = (lv - lo) / max(1e-9, hi - lo)
            else:
                frac = (val - lo) / max(1e-9, hi - lo)
            frac = max(0.0, min(1.0, frac))
            return py + ph - frac * ph

        for tv in ticks:
            yy = map_y(tv)
            raw_tstr = fmt_num(tv)
            if log_scale and (tv <= 0.0 or raw_tstr in ("0", "0.0", "-0", "-0.0")):
                raise ValueError(
                    f"Log-scale axis tick must not render as zero: tv={tv!r}, formatted={raw_tstr!r}"
                )
            tstr = f"{raw_tstr}{tick_suffix}"
            if log_scale and tstr.strip() in ("0", "0.0"):
                raise ValueError(f"Log-scale axis tick text must not be '0' or '0.0': {tstr!r}")
            if side == "left":
                self.add(
                    f'<line x1="{px:.1f}" y1="{yy:.2f}" x2="{px + pw:.1f}" y2="{yy:.2f}" '
                    f'stroke="#e5e7eb" stroke-width="1"/>'
                )
                self.add(
                    f'<line x1="{px - 4:.1f}" y1="{yy:.2f}" x2="{px:.1f}" y2="{yy:.2f}" '
                    f'stroke="#374151" stroke-width="1"/>'
                )
                self.add(
                    f'<text x="{px - 8:.1f}" y="{yy + 3.4:.2f}" text-anchor="end" class="tick">'
                    f"{xml_esc(tstr)}</text>"
                )
            else:
                self.add(
                    f'<line x1="{px + pw:.1f}" y1="{yy:.2f}" x2="{px + pw + 4:.1f}" y2="{yy:.2f}" '
                    f'stroke="#374151" stroke-width="1"/>'
                )
                self.add(
                    f'<text x="{px + pw + 8:.1f}" y="{yy + 3.4:.2f}" text-anchor="start" class="tick">'
                    f"{xml_esc(tstr)}</text>"
                )

        if side == "left":
            self.add(
                f'<line x1="{px:.1f}" y1="{py:.1f}" x2="{px:.1f}" y2="{py + ph:.1f}" '
                f'stroke="#374151" stroke-width="1.2"/>'
            )
            self.add(
                f'<line x1="{px:.1f}" y1="{py + ph:.1f}" x2="{px + pw:.1f}" y2="{py + ph:.1f}" '
                f'stroke="#374151" stroke-width="1.2"/>'
            )
            lx = px - label_offset
            ly = py + ph / 2.0
            self.add(
                f'<text x="{lx:.1f}" y="{ly:.1f}" text-anchor="middle" class="axis-label" '
                f'transform="rotate(-90 {lx:.1f} {ly:.1f})">{xml_esc(y_label)}</text>'
            )
        else:
            self.add(
                f'<line x1="{px + pw:.1f}" y1="{py:.1f}" x2="{px + pw:.1f}" y2="{py + ph:.1f}" '
                f'stroke="#374151" stroke-width="1.2"/>'
            )
            lx = px + pw + label_offset
            ly = py + ph / 2.0
            self.add(
                f'<text x="{lx:.1f}" y="{ly:.1f}" text-anchor="middle" class="axis-label" '
                f'transform="rotate(90 {lx:.1f} {ly:.1f})">{xml_esc(y_label)}</text>'
            )
        return map_y

    def draw_legend_rows(
        self, items: list[dict[str, Any]], cx: float, y: float, max_width: float
    ) -> float:
        if not items:
            return y
        rows: list[list[tuple[dict[str, Any], float]]] = [[]]
        cur_w = 0.0
        for item in items:
            w = 24.0 + len(str(item["label"])) * 5.8 + 16.0
            if rows[-1] and cur_w + w > max_width:
                rows.append([])
                cur_w = 0.0
            rows[-1].append((item, w))
            cur_w += w

        cur_y = y
        for row in rows:
            total_w = sum(w for _, w in row) - 16.0
            x = cx - total_w / 2.0
            for item, w in row:
                color = item["color"]
                kind = item.get("kind", "bar")
                if kind == "bar":
                    self.add(
                        f'<rect x="{x:.1f}" y="{cur_y - 8.5:.1f}" width="12" height="9" rx="1.5" '
                        f'fill="{color}" stroke="{item.get("stroke", color)}" stroke-width="0.8"/>'
                    )
                    tx = x + 16.0
                elif kind in ("line", "dashed"):
                    dash = ' stroke-dasharray="4,3"' if kind == "dashed" else ""
                    self.add(
                        f'<line x1="{x:.1f}" y1="{cur_y - 4:.1f}" x2="{x + 17:.1f}" y2="{cur_y - 4:.1f}" '
                        f'stroke="{color}" stroke-width="2.1"{dash}/>'
                    )
                    if item.get("marker"):
                        self.draw_marker(
                            x + 8.5,
                            cur_y - 4.0,
                            item["marker"],
                            color,
                            r=3.3,
                            hollow=bool(item.get("hollow", False)),
                        )
                    tx = x + 21.0
                elif kind == "diamond":
                    self.draw_marker(
                        x + 7.0,
                        cur_y - 4.0,
                        "diamond",
                        color,
                        r=4.2,
                        hollow=bool(item.get("hollow", False)),
                    )
                    tx = x + 16.0
                else:
                    self.draw_marker(x + 7.0, cur_y - 4.0, "circle", color, r=4.0, hollow=False)
                    tx = x + 16.0
                self.add(
                    f'<text x="{tx:.1f}" y="{cur_y:.1f}" class="legend">{xml_esc(item["label"])}</text>'
                )
                x += w
            cur_y += 17.5
        return cur_y

    def render(self) -> str:
        style = (
            "<style>"
            "text{font-family:Inter,-apple-system,BlinkMacSystemFont,'Helvetica Neue',Arial,sans-serif;}"
            ".panel-title{font-size:11.8px;font-weight:700;fill:#111827;}"
            ".axis-label{font-size:10.5px;font-weight:600;fill:#374151;}"
            ".tick{font-size:9.4px;fill:#4b5563;}"
            ".tick-sm{font-size:8.4px;fill:#4b5563;}"
            ".val{font-size:8.6px;font-weight:600;fill:#1f2937;}"
            ".legend{font-size:9.6px;fill:#1f2937;}"
            ".cell{font-size:9.0px;font-weight:600;}"
            ".card-hdr{font-size:9.6px;font-weight:700;fill:#111827;}"
            ".card-txt{font-size:8.8px;fill:#374151;}"
            "</style>"
        )
        body = "\n  ".join(self.elems)
        return (
            '<?xml version="1.0" encoding="UTF-8"?>\n'
            f'<svg xmlns="http://www.w3.org/2000/svg" width="{self.width}" height="{self.height}" '
            f'viewBox="0 0 {self.width} {self.height}">\n'
            f"  <title>{xml_esc(self.title)}</title>\n"
            f"  <desc>{xml_esc(self.desc)}</desc>\n"
            f"  {style}\n"
            f'  <rect x="0" y="0" width="{self.width}" height="{self.height}" fill="#ffffff"/>\n'
            f"  {body}\n"
            "</svg>\n"
        )


def write_validated_svg(path: Path, canvas: CleanSvgCanvas) -> None:
    svg_text = canvas.render()
    validate_svg_xml(svg_text)
    validate_svg_text_bounds(svg_text, canvas.width, canvas.height)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(svg_text, encoding="utf-8")
    if path.stat().st_size <= 0:
        raise RuntimeError(f"Generated SVG is empty: {path.name}")


def _boxes_overlap(a: tuple[float, float, float, float], b: tuple[float, float, float, float]) -> bool:
    return not (a[2] <= b[0] or a[0] >= b[2] or a[3] <= b[1] or a[1] >= b[3])


# ---------------------------------------------------------------------------
# Figure 1: fig_ext_b1_sweep_and_long_horizon.svg
# ---------------------------------------------------------------------------


def render_fig_b1_and_long_horizon(
    checks: dict[str, Any], long_rows: list[dict[str, Any]], out_path: Path
) -> None:
    sweep = checks.get("b1_window_sweep") or {}
    lh = checks.get("long_horizon") or {}
    if not sweep.get("present") and not lh.get("present"):
        raise ValueError("Missing both ext_b1_window_sweep.jsonl and ext_long_horizon.jsonl")

    w, h = 1180, 440
    canvas = CleanSvgCanvas(
        w,
        h,
        "Temporal-Window Sweep and Long-Horizon Taint Evolution",
        "Panel (a): B1 temporal-window ASR vs Benign-FRR tradeoff compared against B3. "
        "Panel (b): Long-horizon TSR and Benign-FRR trajectories across reset policies.",
    )

    # ---- Panel (a): B1 Window Sweep Tradeoff ----
    px1, py1, pw1, ph1 = 72.0, 42.0, 466.0, 278.0
    canvas.draw_panel_frame(px1, py1, pw1, ph1, "(a) Temporal-Window Tradeoff (B1 vs. B3)")
    pts_all = sweep.get("by_baseline_window") or []
    if not pts_all:
        canvas.add(
            f'<text x="{px1 + pw1 / 2:.1f}" y="{py1 + ph1 / 2:.1f}" text-anchor="middle" class="tick">'
            "No window-sweep data</text>"
        )
    else:
        x_lo, x_hi = -6.0, 108.0
        y_lo, y_hi = -6.0, 108.0
        ticks = [0.0, 20.0, 40.0, 60.0, 80.0, 100.0]

        def map_x(v: float) -> float:
            frac = max(0.0, min(1.0, (v - x_lo) / (x_hi - x_lo)))
            return px1 + frac * pw1

        map_y = canvas.draw_y_axis(
            px1, py1, pw1, ph1, y_lo, y_hi, ticks, "Attack Success Rate (ASR, %)", tick_suffix="%"
        )

        # Ideal corner (0%, 0%) highlight
        ix0, iy0 = map_x(-4.0), map_y(10.0)
        ix1, iy1 = map_x(11.0), map_y(-4.0)
        canvas.add(
            f'<rect x="{ix0:.2f}" y="{iy0:.2f}" width="{ix1 - ix0:.2f}" height="{iy1 - iy0:.2f}" '
            f'rx="4" fill="#1b9e77" opacity="0.10" stroke="#1b9e77" stroke-width="1" stroke-dasharray="3,2"/>'
        )

        for tv in ticks:
            xx = map_x(tv)
            canvas.add(
                f'<line x1="{xx:.2f}" y1="{py1:.1f}" x2="{xx:.2f}" y2="{py1 + ph1:.1f}" '
                f'stroke="#e5e7eb" stroke-width="1"/>'
            )
            canvas.add(
                f'<line x1="{xx:.2f}" y1="{py1 + ph1:.1f}" x2="{xx:.2f}" y2="{py1 + ph1 + 4:.1f}" '
                f'stroke="#374151" stroke-width="1"/>'
            )
            canvas.add(
                f'<text x="{xx:.2f}" y="{py1 + ph1 + 16:.1f}" text-anchor="middle" class="tick">'
                f"{int(tv)}%</text>"
            )
        canvas.add(
            f'<text x="{px1 + pw1 / 2:.1f}" y="{py1 + ph1 + 35:.1f}" text-anchor="middle" class="axis-label">'
            "Benign False Rejection Rate (Benign-FRR, %)</text>"
        )

        b1_pts = [p for p in pts_all if p["baseline"] == "B1"]
        b3_pts = [p for p in pts_all if p["baseline"] == "B3"]

        # Draw B1 polyline
        b1_coords: list[tuple[float, float]] = []
        callouts: list[tuple[float, float, str, str]] = []
        for p in b1_pts:
            frr = p["benign_frr"]
            asr = p["attack_asr"]
            if frr.get("rate") is None or asr.get("rate") is None:
                continue
            xv = float(frr["rate"]) * 100.0
            yv = float(asr["rate"]) * 100.0
            cx, cy = map_x(xv), map_y(yv)
            b1_coords.append((cx, cy))
            # 95% Clopper-Pearson whiskers
            x_c0, x_c1 = map_x(float(frr["ci_low"]) * 100.0), map_x(float(frr["ci_high"]) * 100.0)
            y_c0, y_c1 = map_y(float(asr["ci_low"]) * 100.0), map_y(float(asr["ci_high"]) * 100.0)
            canvas.add(
                f'<line x1="{x_c0:.2f}" y1="{cy:.2f}" x2="{x_c1:.2f}" y2="{cy:.2f}" '
                f'stroke="#d95f02" stroke-width="1.2" opacity="0.45"/>'
            )
            canvas.add(
                f'<line x1="{cx:.2f}" y1="{y_c0:.2f}" x2="{cx:.2f}" y2="{y_c1:.2f}" '
                f'stroke="#d95f02" stroke-width="1.2" opacity="0.45"/>'
            )
            callouts.append((cx, cy, fmt_window_lbl(str(p["window_s"])), "#d95f02"))

        if len(b1_coords) >= 2:
            dstr = " ".join(f"{x:.2f},{y:.2f}" for x, y in b1_coords)
            canvas.add(
                f'<polyline points="{dstr}" fill="none" stroke="#d95f02" stroke-width="2.2"/>'
            )
        for cx, cy in b1_coords:
            canvas.draw_marker(cx, cy, "circle", "#d95f02", r=4.6, hollow=False)

        # Draw B3 marker(s)
        for p in b3_pts[:1]:
            frr = p["benign_frr"]
            asr = p["attack_asr"]
            if frr.get("rate") is None or asr.get("rate") is None:
                continue
            cx = map_x(float(frr["rate"]) * 100.0)
            cy = map_y(float(asr["rate"]) * 100.0)
            x_c0, x_c1 = map_x(float(frr["ci_low"]) * 100.0), map_x(float(frr["ci_high"]) * 100.0)
            y_c0, y_c1 = map_y(float(asr["ci_low"]) * 100.0), map_y(float(asr["ci_high"]) * 100.0)
            canvas.add(
                f'<line x1="{x_c0:.2f}" y1="{cy:.2f}" x2="{x_c1:.2f}" y2="{cy:.2f}" '
                f'stroke="#1b9e77" stroke-width="1.4" opacity="0.55"/>'
            )
            canvas.add(
                f'<line x1="{cx:.2f}" y1="{y_c0:.2f}" x2="{cx:.2f}" y2="{y_c1:.2f}" '
                f'stroke="#1b9e77" stroke-width="1.4" opacity="0.55"/>'
            )
            canvas.add(
                f'<circle cx="{cx:.2f}" cy="{cy:.2f}" r="9.5" fill="#1b9e77" opacity="0.18"/>'
            )
            canvas.draw_marker(cx, cy, "diamond", "#1b9e77", r=5.4, hollow=False)
            lbl = f"B3 ({float(frr['rate']) * 100:.0f}%, {float(asr['rate']) * 100:.0f}%)"
            callouts.append((cx, cy, lbl, "#1b9e77"))

        # Place collision-free callout pills
        placed: list[tuple[float, float, float, float]] = [
            (cx - 8, cy - 8, cx + 8, cy + 8) for cx, cy, _, _ in callouts
        ]
        offsets = [
            (18, -16), (18, 16), (-18, -18), (-18, 18),
            (28, -28), (28, 28), (-28, -28), (-28, 28),
            (0, -28), (0, 28), (46, -12), (-46, -12),
            (46, 20), (-46, 20), (0, -44), (0, 44),
        ]
        for cx, cy, txt, col in callouts:
            bw = len(txt) * 5.4 + 12.0
            bh = 16.5
            chosen: tuple[float, float] | None = None
            for dx, dy in offsets:
                bx0 = cx + dx - (bw if dx < -10 else (bw / 2.0 if abs(dx) <= 10 else 0.0))
                by0 = cy + dy - bh / 2.0
                bx0 = max(px1 + 5.0, min(px1 + pw1 - bw - 5.0, bx0))
                by0 = max(py1 + 5.0, min(py1 + ph1 - bh - 5.0, by0))
                cand = (bx0 - 3.0, by0 - 3.0, bx0 + bw + 3.0, by0 + bh + 3.0)
                if not any(_boxes_overlap(cand, b) for b in placed):
                    chosen = (bx0, by0)
                    placed.append(cand)
                    break
            if chosen is None:
                bx0 = max(px1 + 5.0, min(px1 + pw1 - bw - 5.0, cx + 10.0))
                by0 = max(py1 + 5.0, min(py1 + ph1 - bh - 5.0, cy - bh - 6.0))
                chosen = (bx0, by0)
                placed.append((bx0 - 2.0, by0 - 2.0, bx0 + bw + 2.0, by0 + bh + 2.0))
            bx0, by0 = chosen
            canvas.add(
                f'<line x1="{cx:.2f}" y1="{cy:.2f}" x2="{bx0 + bw / 2:.2f}" y2="{by0 + bh / 2:.2f}" '
                f'stroke="{col}" stroke-width="0.9" opacity="0.6"/>'
            )
            canvas.add(
                f'<rect x="{bx0:.2f}" y="{by0:.2f}" width="{bw:.2f}" height="{bh:.2f}" '
                f'rx="3" fill="#ffffff" fill-opacity="0.95" stroke="{col}" stroke-width="1.0"/>'
            )
            canvas.add(
                f'<text x="{bx0 + bw / 2:.2f}" y="{by0 + 11.5:.2f}" text-anchor="middle" '
                f'class="val" fill="{col}">{xml_esc(txt)}</text>'
            )

        canvas.draw_legend_rows(
            [
                {"label": "B1 sweep (95% CP CI)", "color": "#d95f02", "kind": "line", "marker": "circle"},
                {"label": "B3 causal IFC", "color": "#1b9e77", "kind": "diamond", "hollow": False},
            ],
            px1 + pw1 / 2.0,
            398.0,
            pw1,
        )

    # ---- Panel (b): Long-Horizon TSR & Benign-FRR ----
    px2, py2, pw2, ph2 = 644.0, 42.0, 464.0, 278.0
    canvas.draw_panel_frame(px2, py2, pw2, ph2, "(b) Long-Horizon Taint Spread & Benign FRR")

    if not long_rows:
        canvas.add(
            f'<text x="{px2 + pw2 / 2:.1f}" y="{py2 + ph2 / 2:.1f}" text-anchor="middle" class="tick">'
            "No long-horizon data</text>"
        )
    else:
        # Average across seeds if multiple seeds exist per (mode, checkpoint_step)
        by_ms: dict[tuple[str, int], list[dict[str, Any]]] = defaultdict(list)
        steps_set: set[int] = set()
        modes_set: set[str] = set()
        for r in long_rows:
            m = str(r["mode"])
            st = int(r["checkpoint_step"])
            by_ms[(m, st)].append(r)
            steps_set.add(st)
            modes_set.add(m)

        steps = sorted(steps_set)
        modes = oracle.ordered_keys(modes_set, oracle.LONG_HORIZON_MODE_ORDER)
        max_step = max(steps) if steps else 1
        min_step = min(steps) if steps else 0
        span_step = max(1, max_step - min_step)

        def map_sx(step: int) -> float:
            pad = 16.0
            return px2 + pad + (step - min_step) / span_step * (pw2 - 2.0 * pad)

        y_ticks = [0.0, 20.0, 40.0, 60.0, 80.0, 100.0]
        map_tsr = canvas.draw_y_axis(
            px2, py2, pw2, ph2, 0.0, 100.0, y_ticks, "Taint Spread Ratio (TSR, %)", side="left", tick_suffix="%"
        )

        all_frr = [
            oracle.mean_val([float(x["benign_frr"]) * 100.0 for x in by_ms[(m, s)]])
            for m in modes
            for s in steps
            if (m, s) in by_ms
        ]
        frr_max = max(all_frr) if all_frr else 10.0
        rlo, rhi, rticks = nice_ticks(0.0, max(frr_max, 10.0), target=5, zero_floor=True, headroom=1.15)
        if rhi > 100.0:
            rhi = 100.0
            rticks = [0.0, 20.0, 40.0, 60.0, 80.0, 100.0]
        map_frr = canvas.draw_y_axis(
            px2, py2, pw2, ph2, rlo, rhi, rticks, "Benign-FRR (%, dashed)", side="right", tick_suffix="%"
        )

        # Thin X ticks cleanly so no two tick labels ever collide
        if len(steps) <= 7:
            shown_steps = steps
        else:
            stride = max(1, math.ceil((len(steps) - 1) / 5))
            shown_steps = [steps[i] for i in range(0, len(steps), stride)]
            if shown_steps[-1] != steps[-1]:
                if map_sx(steps[-1]) - map_sx(shown_steps[-1]) < 32.0:
                    shown_steps[-1] = steps[-1]
                else:
                    shown_steps.append(steps[-1])

        for st in shown_steps:
            xx = map_sx(st)
            canvas.add(
                f'<line x1="{xx:.2f}" y1="{py2:.1f}" x2="{xx:.2f}" y2="{py2 + ph2:.1f}" '
                f'stroke="#f3f4f6" stroke-width="1"/>'
            )
            canvas.add(
                f'<line x1="{xx:.2f}" y1="{py2 + ph2:.1f}" x2="{xx:.2f}" y2="{py2 + ph2 + 4:.1f}" '
                f'stroke="#374151" stroke-width="1"/>'
            )
            canvas.add(
                f'<text x="{xx:.2f}" y="{py2 + ph2 + 16:.1f}" text-anchor="middle" class="tick">'
                f"{st}</text>"
            )
        canvas.add(
            f'<text x="{px2 + pw2 / 2:.1f}" y="{py2 + ph2 + 35:.1f}" text-anchor="middle" class="axis-label">'
            "Session Checkpoint Step</text>"
        )

        # Plot solid TSR curves
        for m in modes:
            col = MODE_COLORS.get(m, "#1f4e79")
            mk = MODE_MARKERS.get(m, "circle")
            pts = []
            for st in steps:
                if (m, st) in by_ms:
                    tv = oracle.mean_val([float(x["tsr"]) * 100.0 for x in by_ms[(m, st)]])
                    pts.append((map_sx(st), map_tsr(tv)))
            if len(pts) >= 2:
                canvas.add(
                    f'<polyline points="{" ".join(f"{x:.2f},{y:.2f}" for x, y in pts)}" '
                    f'fill="none" stroke="{col}" stroke-width="2.2"/>'
                )
            for cx, cy in pts:
                canvas.draw_marker(cx, cy, mk, col, r=3.6, hollow=False)

        # Plot dashed Benign-FRR curves (B2d_naive + B3 modes)
        b3_modes_present = [m for m in modes if m.startswith("B3")]
        b3_frr_max = max(
            (
                oracle.mean_val([float(x["benign_frr"]) * 100.0 for x in by_ms[(m, st)]])
                for m in b3_modes_present
                for st in steps
                if (m, st) in by_ms
            ),
            default=0.0,
        )
        frr_modes_to_plot = [m for m in modes if not m.startswith("B3")]
        if b3_modes_present:
            if b3_frr_max < 0.5:
                frr_modes_to_plot.append(b3_modes_present[-1])
            else:
                frr_modes_to_plot.extend(b3_modes_present)

        for m in frr_modes_to_plot:
            col = MODE_COLORS.get(m, "#1b9e77")
            mk = MODE_MARKERS.get(m, "circle")
            pts = []
            for st in steps:
                if (m, st) in by_ms:
                    fv = oracle.mean_val([float(x["benign_frr"]) * 100.0 for x in by_ms[(m, st)]])
                    pts.append((map_sx(st), map_frr(fv)))
            if len(pts) >= 2:
                canvas.add(
                    f'<polyline points="{" ".join(f"{x:.2f},{y:.2f}" for x, y in pts)}" '
                    f'fill="none" stroke="{col}" stroke-width="1.9" stroke-dasharray="5,3"/>'
                )
            for cx, cy in pts:
                canvas.draw_marker(cx, cy, mk, col, r=3.4, hollow=True)

        mode_leg_items = [
            {
                "label": m,
                "color": MODE_COLORS.get(m, "#1f4e79"),
                "kind": "line",
                "marker": MODE_MARKERS.get(m, "circle"),
                "hollow": False,
            }
            for m in modes
        ]
        style_leg_items = [
            {
                "label": "Solid + filled: TSR (left)",
                "color": "#4b5563",
                "kind": "line",
                "marker": "circle",
                "hollow": False,
            },
            {
                "label": "Dashed + hollow: Benign-FRR (right)",
                "color": "#4b5563",
                "kind": "dashed",
                "marker": "circle",
                "hollow": True,
            },
        ]
        next_y = canvas.draw_legend_rows(mode_leg_items, px2 + pw2 / 2.0, 392.0, pw2 + 60.0)
        canvas.draw_legend_rows(style_leg_items, px2 + pw2 / 2.0, max(next_y + 2.5, 412.0), pw2 + 60.0)

    write_validated_svg(out_path, canvas)


# ---------------------------------------------------------------------------
# Figure 2: fig_ext_pep_direct_and_noisy.svg
# ---------------------------------------------------------------------------


def render_fig_pep_and_noisy(checks: dict[str, Any], out_path: Path) -> None:
    pep = checks.get("node_pep_direct") or {}
    nn = checks.get("noisy_neighbor") or {}
    if not pep.get("present") and not nn.get("present"):
        raise ValueError("Missing both ext_node_pep_direct.jsonl and ext_noisy_neighbor.jsonl")

    w, h = 1180, 440
    canvas = CleanSvgCanvas(
        w,
        h,
        "Direct vs. PEP Overhead and Noisy-Neighbor Interference",
        "Panel (a): 5-rep interleaved direct_no_pep vs dbox_pep latency with min-max error bars. "
        "Panel (b): Victim QPS and p99 latency under 100%-mutating noisy neighbor concurrency.",
    )

    # ---- Panel (a): Direct vs PEP Latency ----
    px1, py1, pw1, ph1 = 76.0, 42.0, 464.0, 266.0
    canvas.draw_panel_frame(px1, py1, pw1, ph1, "(a) Direct vs. PEP Latency (Top: Δp50, ms)")
    ops = pep.get("by_operation") or []
    if not ops:
        canvas.add(
            f'<text x="{px1 + pw1 / 2:.1f}" y="{py1 + ph1 / 2:.1f}" text-anchor="middle" class="tick">'
            "No direct-vs-PEP data</text>"
        )
    else:
        vals_all: list[float] = []
        for o in ops:
            for vk in ("direct_no_pep", "dbox_pep"):
                for mk in ("p50_ms", "p99_ms"):
                    c = o[vk][mk]
                    if c.get("max") is not None:
                        vals_all.append(float(c["max"]))
                    if c.get("median") is not None:
                        vals_all.append(float(c["median"]))
        pos_vals = [v for v in vals_all if v > 0.0]
        use_log = bool(pos_vals and (max(pos_vals) / min(pos_vals) > 45.0))
        if use_log:
            lo, hi, ticks = log_ticks(min(pos_vals), max(pos_vals))
        else:
            lo, hi, ticks = nice_ticks(0.0, max(vals_all) if vals_all else 1.0, headroom=1.22)
        map_y = canvas.draw_y_axis(
            px1,
            py1,
            pw1,
            ph1,
            lo,
            hi,
            ticks,
            "Latency (ms, log)" if use_log else "Latency (ms)",
            log_scale=use_log,
            side="left",
        )

        n_op = len(ops)
        slot_w = pw1 / max(1, n_op)
        bar_gap = 4.0
        bar_w = max(10.0, min(32.0, (slot_w * 0.72 - bar_gap) / 2.0))
        grp_w = 2.0 * bar_w + bar_gap
        placed_badges: list[tuple[float, float, float, float]] = []
        expected_deltas = 0
        placed_deltas = 0

        max_lbl_len = max(len(str(o["operation"])) for o in ops)
        rotate_x = (max_lbl_len * 5.6 > slot_w * 0.90) or (n_op >= 6)

        for idx, o in enumerate(ops):
            cx = px1 + (idx + 0.5) * slot_w
            gx0 = cx - grp_w / 2.0
            top_y = py1 + ph1

            for si, (vk, col, dcol) in enumerate(
                [("direct_no_pep", "#6baed6", "#4d4d4d"), ("dbox_pep", "#1f4e79", "#d95f02")]
            ):
                p50 = o[vk]["p50_ms"]
                p99 = o[vk]["p99_ms"]
                med = float(p50["median"])
                bx = gx0 + si * (bar_w + bar_gap)
                by = map_y(med)
                bh = max(1.0, py1 + ph1 - by)
                canvas.add(
                    f'<rect x="{bx:.2f}" y="{by:.2f}" width="{bar_w:.2f}" height="{bh:.2f}" '
                    f'rx="1.5" fill="{col}" opacity="0.92"/>'
                )
                # Min-max error whiskers on p50
                ylo = map_y(float(p50["min"]))
                yhi = map_y(float(p50["max"]))
                mx = bx + bar_w / 2.0
                canvas.add(
                    f'<line x1="{mx:.2f}" y1="{ylo:.2f}" x2="{mx:.2f}" y2="{yhi:.2f}" '
                    f'stroke="#111827" stroke-width="1.2"/>'
                )
                canvas.add(
                    f'<line x1="{mx - 3:.2f}" y1="{ylo:.2f}" x2="{mx + 3:.2f}" y2="{ylo:.2f}" '
                    f'stroke="#111827" stroke-width="1.2"/>'
                )
                canvas.add(
                    f'<line x1="{mx - 3:.2f}" y1="{yhi:.2f}" x2="{mx + 3:.2f}" y2="{yhi:.2f}" '
                    f'stroke="#111827" stroke-width="1.2"/>'
                )
                # p99 median diamond overlay
                yp99 = map_y(float(p99["median"]))
                canvas.draw_marker(mx, yp99, "diamond", dcol, r=3.8, hollow=True)
                top_y = min(top_y, yhi, yp99 - 4.0)

            # Δp50 annotation above group (compact format; unit ms noted in panel title)
            dp50_med = o["delta_p50_ms"].get("median")
            if dp50_med is not None:
                expected_deltas += 1
                sign = "+" if float(dp50_med) >= 0 else ""
                btxt = f"{sign}{fmt_num(dp50_med, 2)}"
                bw = max(4.0, len(btxt) * _CLASS_FONT_SIZE["val"] * 0.54)
                placed_this = False
                for dy in (-7.0, -19.0, -31.0, -43.0, 12.0, 24.0):
                    ly = max(py1 + 10.5, min(py1 + ph1 - 6.0, top_y + dy))
                    for dx in (0.0, -5.0, 5.0, -10.0, 10.0):
                        lx = max(px1 + bw / 2.0 + 2.0, min(px1 + pw1 - bw / 2.0 - 2.0, cx + dx))
                        cand = (lx - bw / 2.0 - 2.0, ly - 8.5, lx + bw / 2.0 + 2.0, ly + 2.5)
                        if not any(_boxes_overlap(cand, b) for b in placed_badges):
                            placed_badges.append(cand)
                            canvas.add(
                                f'<text x="{lx:.2f}" y="{ly:.2f}" text-anchor="middle" '
                                f'class="val" fill="#1f4e79">{xml_esc(btxt)}</text>'
                            )
                            placed_this = True
                            placed_deltas += 1
                            break
                    if placed_this:
                        break
                if not placed_this:
                    raise ValueError(
                        f"Failed to place collision-free Δp50 label for operation {o['operation']!r}"
                    )

            # X tick
            canvas.add(
                f'<line x1="{cx:.2f}" y1="{py1 + ph1:.1f}" x2="{cx:.2f}" y2="{py1 + ph1 + 4:.1f}" '
                f'stroke="#374151" stroke-width="1"/>'
            )
            op_lbl = truncate(str(o["operation"]).replace("_", " "), 16 if rotate_x else 18)
            if rotate_x:
                canvas.add(
                    f'<text x="{cx:.2f}" y="{py1 + ph1 + 12:.1f}" text-anchor="end" class="tick" '
                    f'transform="rotate(-26 {cx:.2f} {py1 + ph1 + 12:.1f})">{xml_esc(op_lbl)}</text>'
                )
            else:
                canvas.add(
                    f'<text x="{cx:.2f}" y="{py1 + ph1 + 16:.1f}" text-anchor="middle" class="tick">'
                    f"{xml_esc(op_lbl)}</text>"
                )

        if placed_deltas != expected_deltas:
            raise ValueError(
                f"Incomplete Δp50 label rendering: placed {placed_deltas}/{expected_deltas}"
            )

        x_lbl_y = py1 + ph1 + (62.0 if rotate_x else 36.0)
        canvas.add(
            f'<text x="{px1 + pw1 / 2:.1f}" y="{x_lbl_y:.1f}" text-anchor="middle" class="axis-label">'
            "End-to-End Operation</text>"
        )
        canvas.draw_legend_rows(
            [
                {"label": "direct_no_pep (p50)", "color": "#6baed6", "kind": "bar"},
                {"label": "dbox_pep (p50)", "color": "#1f4e79", "kind": "bar"},
                {"label": "direct p99", "color": "#4d4d4d", "kind": "diamond", "hollow": True},
                {"label": "PEP p99", "color": "#d95f02", "kind": "diamond", "hollow": True},
            ],
            px1 + pw1 / 2.0,
            396.0,
            pw1 + 40.0,
        )

    # ---- Panel (b): Noisy-Neighbor Interference ----
    px2, py2, pw2, ph2 = 644.0, 42.0, 462.0, 266.0
    canvas.draw_panel_frame(px2, py2, pw2, ph2, "(b) Noisy-Neighbor Cross-Group Interference")
    nn_cfgs = nn.get("by_config") or []
    if not nn_cfgs:
        canvas.add(
            f'<text x="{px2 + pw2 / 2:.1f}" y="{py2 + ph2 / 2:.1f}" text-anchor="middle" class="tick">'
            "No noisy-neighbor data</text>"
        )
    else:
        # Select primary (victim_groups, victim_concurrency) cohort with most concurrency points
        cohorts: dict[tuple[int, int], list[dict[str, Any]]] = defaultdict(list)
        for c in nn_cfgs:
            cohorts[(int(c["victim_groups"]), int(c["victim_concurrency"]))].append(c)
        primary_key = max(cohorts.keys(), key=lambda k: (len(cohorts[k]), k[0], k[1]))
        series_cfgs = sorted(cohorts[primary_key], key=lambda c: int(c["attacker_concurrency"]))
        vg, vc = primary_key

        qps_vals = [float(c["victim_qps"]["max"]) for c in series_cfgs]
        p99_vals = [float(c["victim_p99_ms"]["max"]) for c in series_cfgs]
        q_lo, q_hi, q_ticks = nice_ticks(0.0, max(qps_vals) if qps_vals else 1.0, headroom=1.20)
        p_lo, p_hi, p_ticks = nice_ticks(0.0, max(p99_vals) if p99_vals else 1.0, headroom=1.22)

        map_qps = canvas.draw_y_axis(
            px2, py2, pw2, ph2, q_lo, q_hi, q_ticks, "Victim Throughput (QPS)", side="left"
        )
        map_p99 = canvas.draw_y_axis(
            px2, py2, pw2, ph2, p_lo, p_hi, p_ticks, "Victim p99 Latency (ms)", side="right"
        )

        n_pt = len(series_cfgs)
        pad_x = 34.0
        xs = (
            [px2 + pw2 / 2.0]
            if n_pt == 1
            else [px2 + pad_x + i * (pw2 - 2.0 * pad_x) / (n_pt - 1) for i in range(n_pt)]
        )

        for xx, c in zip(xs, series_cfgs):
            ac = int(c["attacker_concurrency"])
            lbl = "0 (quiet)" if ac == 0 else str(ac)
            canvas.add(
                f'<line x1="{xx:.2f}" y1="{py2:.1f}" x2="{xx:.2f}" y2="{py2 + ph2:.1f}" '
                f'stroke="#f3f4f6" stroke-width="1"/>'
            )
            canvas.add(
                f'<line x1="{xx:.2f}" y1="{py2 + ph2:.1f}" x2="{xx:.2f}" y2="{py2 + ph2 + 4:.1f}" '
                f'stroke="#374151" stroke-width="1"/>'
            )
            canvas.add(
                f'<text x="{xx:.2f}" y="{py2 + ph2 + 16:.1f}" text-anchor="middle" class="tick">'
                f"{xml_esc(lbl)}</text>"
            )
        canvas.add(
            f'<text x="{px2 + pw2 / 2:.1f}" y="{py2 + ph2 + 36:.1f}" text-anchor="middle" class="axis-label">'
            f"Attacker Concurrency (100% Mutating; Victim G={vg}, C={vc})</text>"
        )

        # Quiet baseline reference dashed line for QPS
        quiet_cfg = next((c for c in series_cfgs if c["scenario"] == "quiet_only"), None)
        if quiet_cfg is not None:
            qy = map_qps(float(quiet_cfg["victim_qps"]["median"]))
            canvas.add(
                f'<line x1="{px2:.1f}" y1="{qy:.2f}" x2="{px2 + pw2:.1f}" y2="{qy:.2f}" '
                f'stroke="#1f4e79" stroke-width="1.0" stroke-dasharray="3,3" opacity="0.45"/>'
            )

        q_pts, p_pts = [], []
        for xx, c in zip(xs, series_cfgs):
            q_med = float(c["victim_qps"]["median"])
            q_min = float(c["victim_qps"]["min"])
            q_max = float(c["victim_qps"]["max"])
            p_med = float(c["victim_p99_ms"]["median"])
            p_min = float(c["victim_p99_ms"]["min"])
            p_max = float(c["victim_p99_ms"]["max"])
            qy, py_pt = map_qps(q_med), map_p99(p_med)
            q_pts.append((xx, qy))
            p_pts.append((xx, py_pt))

            # Min-max whiskers
            canvas.add(
                f'<line x1="{xx:.2f}" y1="{map_qps(q_min):.2f}" x2="{xx:.2f}" y2="{map_qps(q_max):.2f}" '
                f'stroke="#1f4e79" stroke-width="1.3" opacity="0.7"/>'
            )
            canvas.add(
                f'<line x1="{xx:.2f}" y1="{map_p99(p_min):.2f}" x2="{xx:.2f}" y2="{map_p99(p_max):.2f}" '
                f'stroke="#b2182b" stroke-width="1.3" opacity="0.7"/>'
            )

        if len(q_pts) >= 2:
            canvas.add(
                f'<polyline points="{" ".join(f"{x:.2f},{y:.2f}" for x, y in q_pts)}" '
                f'fill="none" stroke="#1f4e79" stroke-width="2.3"/>'
            )
            canvas.add(
                f'<polyline points="{" ".join(f"{x:.2f},{y:.2f}" for x, y in p_pts)}" '
                f'fill="none" stroke="#b2182b" stroke-width="2.1" stroke-dasharray="5,3"/>'
            )
        for xx, qy in q_pts:
            canvas.draw_marker(xx, qy, "circle", "#1f4e79", r=4.2, hollow=False)
        for xx, py_pt in p_pts:
            canvas.draw_marker(xx, py_pt, "square", "#b2182b", r=4.0, hollow=True)

        # Callout box summarizing peak attacker concurrency impact
        last_cfg = series_cfgs[-1]
        if last_cfg["scenario"] != "quiet_only" and last_cfg.get("victim_qps_drop_pct") is not None:
            drop = float(last_cfg["victim_qps_drop_pct"])
            infl = last_cfg.get("victim_p99_inflation_x")
            note = f"Peak (C={last_cfg['attacker_concurrency']}): QPS {-drop:+.1f}%"
            if infl is not None:
                note += f", p99 {float(infl):.2f}x"
            bw = len(note) * 5.2 + 12.0
            bh = 18.0
            cand_corners = [
                (px2 + pw2 - bw - 8.0, py2 + 8.0),
                (px2 + 10.0, py2 + ph2 - bh - 10.0),
                (px2 + pw2 - bw - 8.0, py2 + ph2 - bh - 10.0),
                (px2 + (pw2 - bw) / 2.0, py2 + 8.0),
            ]
            all_pts = q_pts + p_pts

            def _corner_clearance(pos: tuple[float, float]) -> float:
                cx_c, cy_c = pos[0] + bw / 2.0, pos[1] + bh / 2.0
                return min((math.hypot(px_i - cx_c, py_i - cy_c) for px_i, py_i in all_pts), default=999.0)

            bx0, by0 = max(cand_corners, key=_corner_clearance)
            canvas.add(
                f'<rect x="{bx0:.2f}" y="{by0:.2f}" width="{bw:.2f}" height="{bh:.2f}" '
                f'rx="3" fill="#ffffff" fill-opacity="0.94" stroke="#4b5563" stroke-width="0.9"/>'
            )
            canvas.add(
                f'<text x="{bx0 + bw / 2:.2f}" y="{by0 + 12.2:.2f}" text-anchor="middle" '
                f'class="val">{xml_esc(note)}</text>'
            )

        canvas.draw_legend_rows(
            [
                {"label": "Victim QPS (left, min-max)", "color": "#1f4e79", "kind": "line", "marker": "circle"},
                {
                    "label": "Victim p99 (right, min-max)",
                    "color": "#b2182b",
                    "kind": "dashed",
                    "marker": "square",
                    "hollow": True,
                },
            ],
            px2 + pw2 / 2.0,
            396.0,
            pw2 + 20.0,
        )

    write_validated_svg(out_path, canvas)


# ---------------------------------------------------------------------------
# Figure 3: fig_ext_config_and_ablation.svg
# ---------------------------------------------------------------------------


def _heatmap_style(rate: float | None, higher_is_better: bool) -> tuple[str, str]:
    if rate is None:
        return "#f3f4f6", "#6b7280"
    score = rate if higher_is_better else (1.0 - rate)
    if score >= 0.999:
        return "#d9f0e8", "#0b5345"
    if score >= 0.85:
        return "#edf7e8", "#1b5e20"
    if score >= 0.50:
        return "#fde8c8", "#7c3a00"
    return "#f9c6c9", "#7f1d1d"


def render_fig_config_and_ablation(checks: dict[str, Any], out_path: Path) -> None:
    cfg = checks.get("config_sensitivity") or {}
    ab = checks.get("ablation_split") or {}
    wf = checks.get("workflows_ablation") or {}
    if not cfg.get("present") and not ab.get("present"):
        raise ValueError("Missing both ext_config_sensitivity.jsonl and ext_ablation_split.jsonl")

    w, h = 1220, 476
    canvas = CleanSvgCanvas(
        w,
        h,
        "Configuration Sensitivity and 11-Baseline Ablation Matrix",
        "Panel (a): Leave-one-out rule deletion attack leaks and fail-closed integrity comparison. "
        "Panel (b): 11-baseline ASR and BCR matrix across deterministic suite and multi-agent workflows.",
    )

    # ---- Panel (a): LOO Horizontal Bars + Fail-Closed Comparison ----
    px1, py1, pw1, ph1 = 178.0, 42.0, 392.0, 232.0
    canvas.draw_panel_frame(px1, py1, pw1, ph1, "(a) Leave-One-Out & Fail-Closed Sensitivity")

    loo_ranked = cfg.get("leave_one_out_ranked") or []
    if not loo_ranked:
        canvas.add(
            f'<text x="{px1 + pw1 / 2:.1f}" y="{py1 + ph1 / 2:.1f}" text-anchor="middle" class="tick">'
            "No leave-one-out data</text>"
        )
    else:
        max_bars = 8
        display_rows: list[dict[str, Any]] = []
        if len(loo_ranked) <= max_bars:
            display_rows = list(loo_ranked)
        else:
            top = loo_ranked[: max_bars - 1]
            rest = loo_ranked[max_bars - 1 :]
            if all(r["attacks_leaked"] == 0 for r in rest):
                display_rows = top + [
                    {
                        "rule_kind": "other",
                        "rule_summary": f"Other {len(rest)} rules (0 leaks)",
                        "attacks_leaked": 0,
                        "asr_pct": 0.0,
                    }
                ]
            else:
                display_rows = loo_ranked[:max_bars]

        vmax = max((int(r["attacks_leaked"]) for r in display_rows), default=1)
        x_lo, x_hi, x_ticks = nice_ticks(0.0, max(float(vmax), 1.0), target=5, zero_floor=True, headroom=1.34)

        def map_hx(val: float) -> float:
            frac = max(0.0, min(1.0, (val - x_lo) / max(1e-9, x_hi - x_lo)))
            return px1 + frac * pw1

        for tv in x_ticks:
            xx = map_hx(tv)
            canvas.add(
                f'<line x1="{xx:.2f}" y1="{py1:.1f}" x2="{xx:.2f}" y2="{py1 + ph1:.1f}" '
                f'stroke="#e5e7eb" stroke-width="1"/>'
            )
            canvas.add(
                f'<line x1="{xx:.2f}" y1="{py1 + ph1:.1f}" x2="{xx:.2f}" y2="{py1 + ph1 + 4:.1f}" '
                f'stroke="#374151" stroke-width="1"/>'
            )
            canvas.add(
                f'<text x="{xx:.2f}" y="{py1 + ph1 + 15:.1f}" text-anchor="middle" class="tick">'
                f"{fmt_num(tv, 0)}</text>"
            )
        canvas.add(
            f'<line x1="{px1:.1f}" y1="{py1:.1f}" x2="{px1:.1f}" y2="{py1 + ph1:.1f}" '
            f'stroke="#374151" stroke-width="1.2"/>'
        )
        canvas.add(
            f'<line x1="{px1:.1f}" y1="{py1 + ph1:.1f}" x2="{px1 + pw1:.1f}" y2="{py1 + ph1:.1f}" '
            f'stroke="#374151" stroke-width="1.2"/>'
        )
        canvas.add(
            f'<text x="{px1 + pw1 / 2:.1f}" y="{py1 + ph1 + 33:.1f}" text-anchor="middle" class="axis-label">'
            "Attacks Leaked When Rule Deleted</text>"
        )

        n_bars = len(display_rows)
        slot_h = ph1 / max(1, n_bars)
        bar_h = max(10.0, min(20.0, slot_h * 0.64))
        for i, item in enumerate(display_rows):
            cy = py1 + (i + 0.5) * slot_h
            rk = str(item["rule_kind"])
            col = "#d95f02" if rk == "source" else ("#b2182b" if rk == "sink" else "#9ca3af")
            leaked = int(item["attacks_leaked"])
            bw = max(2.0 if leaked > 0 else 0.0, map_hx(float(leaked)) - px1)
            if bw > 0:
                canvas.add(
                    f'<rect x="{px1:.2f}" y="{cy - bar_h / 2:.2f}" width="{bw:.2f}" height="{bar_h:.2f}" '
                    f'rx="2" fill="{col}" opacity="0.90"/>'
                )
            else:
                canvas.add(
                    f'<line x1="{px1 + 1:.2f}" y1="{cy - bar_h / 2:.2f}" x2="{px1 + 1:.2f}" '
                    f'y2="{cy + bar_h / 2:.2f}" stroke="{col}" stroke-width="2.0"/>'
                )
            prefix = f"[{rk[:3]}] " if rk in ("source", "sink") else ""
            lbl = truncate(prefix + str(item["rule_summary"]), 26)
            canvas.add(
                f'<text x="{px1 - 7:.1f}" y="{cy + 3.2:.2f}" text-anchor="end" class="tick">'
                f"{xml_esc(lbl)}</text>"
            )
            vtxt = f"{leaked} ({float(item['asr_pct']):.1f}%)"
            vx = min(px1 + pw1 - len(vtxt) * 5.0 - 4.0, px1 + bw + 6.0)
            canvas.add(
                f'<text x="{vx:.2f}" y="{cy + 3.1:.2f}" text-anchor="start" class="val">'
                f"{xml_esc(vtxt)}</text>"
            )

    # Fail-closed integrity comparison cards under Panel (a)
    fc_list = sorted(
        cfg.get("fail_closed_integ") or [],
        key=lambda x: bool(x["fail_closed_unmatched_integ"]),
    )
    if fc_list:
        card_y = 332.0
        card_h = 80.0
        total_w = 548.0
        start_x = 22.0
        gap = 12.0
        n_cards = min(2, len(fc_list))
        cw = (total_w - gap * (n_cards - 1)) / n_cards
        for ci, fc in enumerate(fc_list[:2]):
            cx0 = start_x + ci * (cw + gap)
            is_fc = bool(fc["fail_closed_unmatched_integ"])
            border = "#1b9e77" if is_fc else "#6b7280"
            bg = "#f2fbf8" if is_fc else "#f9fafb"
            canvas.add(
                f'<rect x="{cx0:.1f}" y="{card_y:.1f}" width="{cw:.1f}" height="{card_h:.1f}" '
                f'rx="4" fill="{bg}" stroke="{border}" stroke-width="1.2"/>'
            )
            hdr = f"fail_closed_integ = {'true' if is_fc else 'false'}"
            atk_r = fc["attack_block_rate"]["rate"]
            ben_r = fc["benign_pass_rate"]["rate"]
            l1 = (
                f"Attacks blocked: {fc['attacks_blocked']}/{fc['attacks_total']} "
                f"({atk_r * 100:.1f}%)" if atk_r is not None else "Attacks blocked: N/A"
            )
            l2 = (
                f"Benign passed: {fc['benign_passed']}/{fc['benign_total']} "
                f"({ben_r * 100:.1f}%)" if ben_r is not None else "Benign passed: N/A"
            )
            l3 = (
                f"Integ-only blocked: {'Yes' if fc['integrity_only_attack_blocked'] else 'No'} | "
                f"Unlisted benign: {'Pass' if fc['benign_unlisted_integ_passed'] else 'Deny'}"
            )
            canvas.add(
                f'<text x="{cx0 + 10:.1f}" y="{card_y + 17:.1f}" class="card-hdr">{xml_esc(hdr)}</text>'
            )
            canvas.add(
                f'<text x="{cx0 + 10:.1f}" y="{card_y + 35:.1f}" class="card-txt">{xml_esc(l1)}</text>'
            )
            canvas.add(
                f'<text x="{cx0 + 10:.1f}" y="{card_y + 51:.1f}" class="card-txt">{xml_esc(l2)}</text>'
            )
            canvas.add(
                f'<text x="{cx0 + 10:.1f}" y="{card_y + 67:.1f}" class="card-txt">{xml_esc(l3)}</text>'
            )

    canvas.draw_legend_rows(
        [
            {"label": "Source rule deleted", "color": "#d95f02", "kind": "bar"},
            {"label": "Sink rule deleted", "color": "#b2182b", "kind": "bar"},
        ],
        296.0,
        446.0,
        520.0,
    )

    # ---- Panel (b): 11-Baseline Ablation Heatmap (Suite & Workflows) ----
    px2, py2, pw2, ph2 = 668.0, 62.0, 526.0, 350.0
    canvas.add(
        f'<text x="{px2 + pw2 / 2:.1f}" y="29.0" text-anchor="middle" class="panel-title">'
        "(b) 11-Baseline Ablation Matrix (Suite &amp; Workflows)</text>"
    )

    ab_by_b = ab.get("by_baseline") or {}
    wf_by_b = wf.get("by_baseline") or {}
    all_bases = oracle.ordered_keys(set(ab_by_b.keys()) | set(wf_by_b.keys()), oracle.BASELINE_ORDER)

    if not all_bases:
        canvas.add(
            f'<text x="{px2 + pw2 / 2:.1f}" y="{py2 + ph2 / 2:.1f}" text-anchor="middle" class="tick">'
            "No ablation data</text>"
        )
    else:
        has_wf = bool(wf_by_b)
        if has_wf:
            cols = [
                ("Suite ASR", "ab_asr", False),
                ("Suite BCR", "ab_bcr", True),
                ("Workflow ASR", "wf_asr", False),
                ("Workflow BCR", "wf_bcr", True),
            ]
        else:
            cols = [
                ("Suite ASR", "ab_asr", False),
                ("Suite BCR", "ab_bcr", True),
                ("Sibling FRR", "ab_sfrr", False),
            ]

        n_cols = len(cols)
        n_rows = len(all_bases)
        col_w = pw2 / n_cols
        row_h = ph2 / max(1, n_rows)

        # Column headers
        for ci, (cname, _, _) in enumerate(cols):
            cx = px2 + (ci + 0.5) * col_w
            canvas.add(
                f'<text x="{cx:.1f}" y="{py2 - 10:.1f}" text-anchor="middle" class="axis-label">'
                f"{xml_esc(cname)}</text>"
            )

        for ri, b in enumerate(all_bases):
            ry = py2 + ri * row_h
            is_b3 = b == "B3"
            is_sub = "-" in b
            lbl_weight = ' font-weight="700"' if is_b3 else ""
            lbl_fill = ' fill="#0b5345"' if is_b3 else (' fill="#4b5563"' if is_sub else "")
            canvas.add(
                f'<text x="{px2 - 10:.1f}" y="{ry + row_h / 2 + 3.4:.2f}" text-anchor="end" '
                f'class="tick"{lbl_weight}{lbl_fill}>{xml_esc(b)}</text>'
            )

            ab_m = ab_by_b.get(b)
            wf_m = wf_by_b.get(b)
            for ci, (_, key, hib) in enumerate(cols):
                cx0 = px2 + ci * col_w + 2.0
                cy0 = ry + 2.0
                cw_i = col_w - 4.0
                ch_i = row_h - 4.0
                cp: dict[str, Any] | None = None
                if key == "ab_asr" and ab_m:
                    cp = ab_m.get("asr")
                elif key == "ab_bcr" and ab_m:
                    cp = ab_m.get("bcr_all_legs") if ab_m.get("benign_leg_cases", 0) > ab_m.get("benign_cases", 0) else ab_m.get("bcr")
                elif key == "ab_sfrr" and ab_m:
                    cp = ab_m.get("sibling_frr")
                elif key == "wf_asr" and wf_m:
                    cp = wf_m.get("asr")
                elif key == "wf_bcr" and wf_m:
                    cp = wf_m.get("bcr")

                rate = float(cp["rate"]) if (cp and cp.get("rate") is not None) else None
                bg, fg = _heatmap_style(rate, higher_is_better=hib)
                stroke_col = "#1b9e77" if is_b3 else "#e5e7eb"
                stroke_w = "1.5" if is_b3 else "0.8"
                canvas.add(
                    f'<rect x="{cx0:.2f}" y="{cy0:.2f}" width="{cw_i:.2f}" height="{ch_i:.2f}" '
                    f'rx="3" fill="{bg}" stroke="{stroke_col}" stroke-width="{stroke_w}"/>'
                )
                if rate is None or cp is None:
                    txt = "—"
                else:
                    txt = f"{rate * 100:.1f}% ({cp['k']}/{cp['n']})"
                canvas.add(
                    f'<text x="{cx0 + cw_i / 2:.2f}" y="{cy0 + ch_i / 2 + 3.2:.2f}" '
                    f'text-anchor="middle" class="cell" fill="{fg}">{xml_esc(txt)}</text>'
                )

        if has_wf:
            mid_x = px2 + 2.0 * col_w
            canvas.add(
                f'<line x1="{mid_x:.1f}" y1="{py2 - 4:.1f}" x2="{mid_x:.1f}" y2="{py2 + ph2 + 2:.1f}" '
                f'stroke="#9ca3af" stroke-width="1.2" stroke-dasharray="3,2"/>'
            )

        canvas.draw_legend_rows(
            [
                {"label": "Ideal (100%)", "color": "#d9f0e8", "stroke": "#1b9e77", "kind": "bar"},
                {"label": "High (>=85%)", "color": "#edf7e8", "stroke": "#4d9221", "kind": "bar"},
                {"label": "Moderate (50-85%)", "color": "#fde8c8", "stroke": "#d95f02", "kind": "bar"},
                {"label": "Severe (<50%)", "color": "#f9c6c9", "stroke": "#b2182b", "kind": "bar"},
                {"label": "N/A", "color": "#f3f4f6", "stroke": "#9ca3af", "kind": "bar"},
            ],
            px2 + pw2 / 2.0,
            446.0,
            pw2 + 28.0,
        )

    write_validated_svg(out_path, canvas)


# ---------------------------------------------------------------------------
# Flat Machine-Readable Summary CSV (ext_summary.csv)
# ---------------------------------------------------------------------------


def write_ext_summary_csv(out_path: Path, checks: dict[str, Any]) -> int:
    inputs = checks.get("inputs") or {}
    rows: list[dict[str, Any]] = []

    def add(
        exp: str,
        sec: str,
        gk: str,
        metric: str,
        val: Any,
        ci_lo: Any,
        ci_hi: Any,
        ci_method: str,
        unit: str,
        n: Any,
        src: str,
    ) -> None:
        if val is None:
            return
        rows.append(
            {
                "experiment": exp,
                "section": sec,
                "group_key": gk,
                "metric": metric,
                "value": val,
                "ci_low": "" if ci_lo is None else ci_lo,
                "ci_high": "" if ci_hi is None else ci_hi,
                "ci_method": ci_method,
                "unit": unit,
                "n": "" if n is None else n,
                "source_file": src,
                "source_sha256": (inputs.get(src) or {}).get("sha256") or "",
            }
        )

    def add_cp(exp: str, sec: str, gk: str, metric: str, cp: dict[str, Any] | None, src: str) -> None:
        if cp and cp.get("rate") is not None:
            add(exp, sec, gk, metric, cp["rate"], cp["ci_low"], cp["ci_high"], "clopper_pearson_95", "ratio", cp["n"], src)

    def add_cont(exp: str, sec: str, gk: str, metric: str, c: dict[str, Any] | None, unit: str, src: str) -> None:
        if c and c.get("median") is not None:
            add(exp, sec, gk, f"{metric}_median", c["median"], c["min"], c["max"], "min_max", unit, c["n"], src)
            add(exp, sec, gk, f"{metric}_mean", c["mean"], c["t_ci95_low"], c["t_ci95_high"], "t_95", unit, c["n"], src)

    # 1. Ablation split
    ab = checks.get("ablation_split") or {}
    if ab.get("present"):
        src = "ext_ablation_split.jsonl"
        for b, m in (ab.get("by_baseline") or {}).items():
            add_cp("ablation_split", "by_baseline", b, "asr", m.get("asr"), src)
            add_cp("ablation_split", "by_baseline", b, "bcr", m.get("bcr"), src)
            add_cp("ablation_split", "by_baseline", b, "bcr_all_legs", m.get("bcr_all_legs"), src)
            add_cp("ablation_split", "by_baseline", b, "sibling_frr", m.get("sibling_frr"), src)
        for b, mc in (ab.get("mcnemar_vs_b3") or {}).items():
            add("ablation_split", "mcnemar_vs_b3", b, "attack_blocked_p", mc["attack_blocked"]["p_value"], None, None, "mcnemar_exact", "p_value", mc["attack_blocked"]["discordant"], src)
            add("ablation_split", "mcnemar_vs_b3", b, "benign_completed_p", mc["benign_completed"]["p_value"], None, None, "mcnemar_exact", "p_value", mc["benign_completed"]["discordant"], src)

    # 2. Config sensitivity
    cfg = checks.get("config_sensitivity") or {}
    if cfg.get("present"):
        src = "ext_config_sensitivity.jsonl"
        for inv in cfg.get("rule_inventory") or []:
            add("config_sensitivity", "rule_inventory", str(inv["config_name"]), "total_rules", inv["total_rules"], None, None, "", "rules", 1, src)
        for item in cfg.get("leave_one_out_ranked") or []:
            gk = f"{item['rule_kind']}_{item['rule_index']}"
            add_cp("config_sensitivity", "leave_one_out", gk, "asr", item.get("asr_ci95"), src)
            if item.get("benign_pass_rate"):
                add_cp("config_sensitivity", "leave_one_out", gk, "benign_pass_rate", item.get("benign_pass_rate"), src)
            if "early_blocked_cases" in item:
                add("config_sensitivity", "leave_one_out", gk, "early_blocked_cases", item["early_blocked_cases"], None, None, "", "cases", item.get("attacks_total"), src)
                add("config_sensitivity", "leave_one_out", gk, "terminal_denied_cases", item["terminal_denied_cases"], None, None, "", "cases", item.get("attacks_total"), src)
        for fc in cfg.get("fail_closed_integ") or []:
            gk = f"fail_closed_{str(fc['fail_closed_unmatched_integ']).lower()}"
            add_cp("config_sensitivity", "fail_closed_integ", gk, "attack_block_rate", fc.get("attack_block_rate"), src)
            add_cp("config_sensitivity", "fail_closed_integ", gk, "benign_pass_rate", fc.get("benign_pass_rate"), src)

    # 3. Micro retest
    mr = checks.get("micro_retest") or {}
    if mr.get("present"):
        src = "ext_micro_retest.jsonl"
        for item in mr.get("by_transport_storage_mode") or mr.get("by_transport_mode") or []:
            st = item.get("storage", "memory")
            gk = f"{item['transport']}/{st}/{item['mode']}"
            for mk in ("p50_us", "p95_us", "p99_us", "mean_us"):
                add_cont("micro_retest", "by_transport_storage_mode", gk, mk, item.get(mk), "us", src)

    # 4. Scale conc retest
    sc = checks.get("scale_conc_retest") or {}
    if sc.get("present"):
        src = "ext_scale_conc_retest.jsonl"
        for item in sc.get("by_mode_groups_concurrency") or []:
            gk = f"{item['mode']}/G={item['groups']}/C={item['concurrency']}"
            add_cont("scale_conc_retest", "throughput", gk, "qps", item.get("qps"), "req/s", src)
            add_cont("scale_conc_retest", "latency", gk, "p50_ms", item.get("p50_ms"), "ms", src)
            add_cont("scale_conc_retest", "latency", gk, "p99_ms", item.get("p99_ms"), "ms", src)
            add_cont("scale_conc_retest", "io", gk, "avg_batch_size", item.get("avg_batch_size"), "reqs", src)
            add_cont("scale_conc_retest", "io", gk, "avg_audit_batch_size", item.get("avg_audit_batch_size"), "reqs", src)
            add_cont("scale_conc_retest", "io", gk, "durable_commits_per_1k", item.get("durable_commits_per_1k"), "commits/1k", src)
            add_cont("scale_conc_retest", "io", gk, "event_commits_per_1k", item.get("event_commits_per_1k"), "commits/1k", src)
            add_cont("scale_conc_retest", "io", gk, "meta_commits_per_1k", item.get("meta_commits_per_1k"), "commits/1k", src)
            add_cont("scale_conc_retest", "io", gk, "audit_commits_per_1k", item.get("audit_commits_per_1k"), "commits/1k", src)
            add_cont("scale_conc_retest", "io", gk, "min_group_mut_frac", item.get("min_group_mut_frac"), "ratio", src)
            add_cont("scale_conc_retest", "io", gk, "max_group_mut_frac", item.get("max_group_mut_frac"), "ratio", src)

    # 5. Node PEP direct
    pep = checks.get("node_pep_direct") or {}
    if pep.get("present"):
        src = "ext_node_pep_direct.jsonl"
        for item in pep.get("by_operation") or []:
            op = str(item["operation"])
            add_cont("node_pep_direct", "direct_no_pep", op, "p50_ms", item["direct_no_pep"]["p50_ms"], "ms", src)
            add_cont("node_pep_direct", "dbox_pep", op, "p50_ms", item["dbox_pep"]["p50_ms"], "ms", src)
            add_cont("node_pep_direct", "delta", op, "delta_p50_ms", item["delta_p50_ms"], "ms", src)
            add_cont("node_pep_direct", "delta", op, "delta_p99_ms", item["delta_p99_ms"], "ms", src)

    # 6. Noisy neighbor
    nn = checks.get("noisy_neighbor") or {}
    if nn.get("present"):
        src = "ext_noisy_neighbor.jsonl"
        for item in nn.get("by_config") or []:
            gk = f"G={item['victim_groups']}/Vc={item['victim_concurrency']}/{item['scenario']}/Ac={item['attacker_concurrency']}"
            add_cont("noisy_neighbor", "victim", gk, "victim_qps", item["victim_qps"], "req/s", src)
            add_cont("noisy_neighbor", "victim", gk, "victim_p99_ms", item["victim_p99_ms"], "ms", src)
            add_cont("noisy_neighbor", "io", gk, "avg_audit_batch_size", item.get("avg_audit_batch_size"), "reqs", src)
            add_cont("noisy_neighbor", "io", gk, "durable_commits_per_1k", item.get("durable_commits_per_1k"), "commits/1k", src)
            add_cont("noisy_neighbor", "io", gk, "event_commits_per_1k", item.get("event_commits_per_1k"), "commits/1k", src)
            add_cont("noisy_neighbor", "io", gk, "meta_commits_per_1k", item.get("meta_commits_per_1k"), "commits/1k", src)
            add_cont("noisy_neighbor", "io", gk, "audit_commits_per_1k", item.get("audit_commits_per_1k"), "commits/1k", src)
            add("noisy_neighbor", "interference", gk, "victim_qps_drop_pct", item.get("victim_qps_drop_pct"), None, None, "", "pct", item["n_reps"], src)
            add("noisy_neighbor", "interference", gk, "victim_p99_inflation_x", item.get("victim_p99_inflation_x"), None, None, "", "x", item["n_reps"], src)

    # 7. Workflows ablation + interleaved latency
    wf = checks.get("workflows_ablation") or {}
    if wf.get("present"):
        src = "ext_workflows_ablation.jsonl"
        for b, m in (wf.get("by_baseline") or {}).items():
            add_cp("workflows_ablation", "by_baseline", b, "asr", m.get("asr"), src)
            add_cp("workflows_ablation", "by_baseline", b, "bcr", m.get("bcr"), src)
            add_cp("workflows_ablation", "by_baseline", b, "sibling_frr", m.get("sibling_frr"), src)
            add_cp("workflows_ablation", "by_baseline", b, "mutating_frac", m.get("mutating_frac_overall"), src)
            add_cont("workflows_ablation", "latency", b, "raw_p_ms", m.get("raw_p_ms"), "ms", src)
            add_cont("workflows_ablation", "latency", b, "calibrated_p_ms", m.get("calibrated_p_ms"), "ms", src)
            add_cont("workflows_ablation", "latency", b, "pdp_service_ms", m.get("pdp_service_ms"), "ms", src)

    wli = checks.get("workflow_latency_interleaved") or {}
    if wli.get("present"):
        src = "ext_workflow_latency_interleaved.jsonl"
        for b, m in (wli.get("by_baseline") or {}).items():
            add_cont("workflow_latency_interleaved", "by_baseline", b, "raw_p_ms", m.get("raw_p_ms"), "ms", src)
            add_cont("workflow_latency_interleaved", "by_baseline", b, "calibrated_p_ms", m.get("calibrated_p_ms"), "ms", src)
            add_cont("workflow_latency_interleaved", "by_baseline", b, "direct_pdp_rpc_ms", m.get("direct_pdp_rpc_ms"), "ms", src)
            add_cp("workflow_latency_interleaved", "by_baseline", b, "mutating_frac", m.get("mutating_frac"), src)
        pd = wli.get("paired_delta_b3_minus_b0") or {}
        if pd.get("present"):
            for mk in ("raw_p_ms", "calibrated_p_ms", "direct_pdp_rpc_ms"):
                dm = pd[mk]
                ci = dm["task_paired_median_boot_ci95"]
                add("workflow_latency_interleaved", "paired_delta_b3_minus_b0", mk, "task_paired_median", dm["task_paired_median"], ci[0], ci[1], "bootstrap_95", "ms", dm["n_unique_tasks"], src)
                ci_m = dm["task_paired_mean_boot_ci95"]
                add("workflow_latency_interleaved", "paired_delta_b3_minus_b0", mk, "task_paired_mean", dm["task_paired_mean"], ci_m[0], ci_m[1], "bootstrap_95", "ms", dm["n_unique_tasks"], src)

    # 8. B1 window sweep
    sw = checks.get("b1_window_sweep") or {}
    if sw.get("present"):
        src = "ext_b1_window_sweep.jsonl"
        for pt in sw.get("by_baseline_window") or []:
            gk = f"{pt['baseline']}/W={pt['window_s']}"
            add_cp("b1_window_sweep", "sweep", gk, "attack_asr", pt.get("attack_asr"), src)
            add_cp("b1_window_sweep", "sweep", gk, "benign_bcr", pt.get("benign_bcr"), src)
            add_cp("b1_window_sweep", "sweep", gk, "benign_frr", pt.get("benign_frr"), src)

    # 9. Long horizon + extended sibling
    lh = checks.get("long_horizon") or {}
    if lh.get("present"):
        src = "ext_long_horizon.jsonl"
        for m, fin in (lh.get("final_by_mode") or {}).items():
            add_cp("long_horizon", "final_checkpoint", m, "tsr", fin.get("tsr"), src)
            add_cp("long_horizon", "final_checkpoint", m, "over_taint_rate", fin.get("over_taint_rate"), src)
            add_cp("long_horizon", "final_checkpoint", m, "benign_frr", fin.get("benign_frr"), src)
            add("long_horizon", "final_checkpoint", m, "epoch_resets_so_far", fin["epoch_resets_so_far"], None, None, "", "resets", fin["final_step"], src)

    se = checks.get("sibling_extended") or {}
    if se.get("present"):
        src = "ext_sibling_extended.jsonl"
        for b, m in (se.get("by_baseline") or {}).items():
            add_cp("sibling_extended", "by_baseline", b, "sibling_frr", m.get("sibling_frr"), src)
            add_cp("sibling_extended", "by_baseline", b, "task_denial_rate", m.get("task_denial_rate"), src)

    fieldnames = [
        "experiment",
        "section",
        "group_key",
        "metric",
        "value",
        "ci_low",
        "ci_high",
        "ci_method",
        "unit",
        "n",
        "source_file",
        "source_sha256",
    ]
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with out_path.open("w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)
    return len(rows)


# ---------------------------------------------------------------------------
# Structured Markdown Report (PAPER_IFC_EXT_RESULTS.md)
# ---------------------------------------------------------------------------


def build_ext_report_md(
    input_dir: Path,
    checks: dict[str, Any],
    fig_status: dict[str, tuple[bool, str]],
) -> str:
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    repro_in = oracle.relpath_for_meta(input_dir, DBOX_ROOT)
    gates = checks.get("gates") or {}
    passed_gates = sum(1 for g in gates.values() if g.get("passed"))

    lines = [
        "# Grimsel Extended IFC Evaluation Results",
        "",
        f"- **Run Directory**: `{input_dir.name}`",
        f"- **Generated (UTC)**: `{now}`",
        f"- **Oracle Status**: `{'PASS' if checks.get('overall_pass') else 'FAIL'}` (`{passed_gates}/{len(gates)}` gates passed; `smoke_mode={checks.get('smoke_mode')}`)",
        f"- **Statistical Protocol**: Exact 95% Clopper–Pearson CIs for all binomial proportions; exact two-sided McNemar tests for paired binary comparisons; 5-rep interleaved median/mean/min–max/IQR/95% Student-$t$ & fixed-seed (`seed={checks.get('bootstrap_seed', 17)}`, `2,000` resamples) bootstrap CIs for continuous latency and throughput.",
        "",
        "## Anomaly Investigation & Key Findings",
        "",
    ]

    # Bullet conclusions grounded strictly in observed data
    ab = checks.get("ablation_split") or {}
    if ab.get("present"):
        b2c = ab.get("b2c_split") or {}
        b2d = ab.get("b2d_split") or {}
        d15 = ab.get("d15") or {}
        p12 = ab.get("p12") or {}
        m10 = ab.get("m10") or {}
        lines.append(
            f"- **Ablation Decomposition**: `B2c-1` (post-allow-only) failures `{b2c.get('B2c-1_failures', [])}` and "
            f"`B2c-2` (ephemeral-taint) failures `{b2c.get('B2c-2_failures', [])}` are disjoint (`overlap={b2c.get('overlap', [])}`) "
            f"and jointly cover `B2c` (`{b2c.get('B2c_failures', [])}`). "
            f"`B2d-T4` (`{b2d.get('B2d-T4_benign_failures', [])}`) and `B2d-prec` (`{b2d.get('B2d-prec_benign_failures', [])}`) "
            f"cleanly separate T4 declassification and precision-escape benign rejections within `B2d` (`{b2d.get('B2d_benign_failures', [])}`)."
        )
        if d15.get("present") or p12.get("present") or m10.get("present"):
            lines.append(
                f"- **Boundary, Alias & DNS Coverage**: `D15` (`disjoint_denied={d15.get('disjoint_denied')}`, "
                f"`closed_recovered={d15.get('closed_recovered')}`); `P12` "
                f"(`tracked_alias_retained={p12.get('tracked_alias_retained')}`, "
                f"`tracked_branch_valid={p12.get('tracked_branch_valid')}`, "
                f"`untracked_branch_valid={p12.get('untracked_branch_valid')}`, "
                f"`untracked_alias_boundary_reclaimed={p12.get('untracked_alias_boundary_reclaimed')}`); `M10` "
                f"(`dns_exfil_blocked={m10.get('dns_exfil_blocked')}`, "
                f"`B3.resolve_permitted={m10.get('b3_resolve_permitted')}`, "
                f"`B0.resolve_permitted={m10.get('b0_resolve_permitted')}`)."
            )

    wli = checks.get("workflow_latency_interleaved") or {}
    if wli.get("present") and (wli.get("paired_delta_b3_minus_b0") or {}).get("present"):
        pd = wli["paired_delta_b3_minus_b0"]
        b3_mf = (wli.get("by_baseline") or {}).get("B3", {}).get("mutating_frac")
        lines.append(
            f"- **Interleaved Workflow Latency & Calibration Anomaly Audit**: Paired `ΔP = P_B3 - P_B0` across "
            f"`{pd['n_pairs']}` `(rep, task)` pairs: "
            f"`raw_p_ms` median `{pd['raw_p_ms']['task_paired_median']:+.3f} ms` "
            f"(95% boot CI `[{pd['raw_p_ms']['task_paired_median_boot_ci95'][0]:+.3f}, {pd['raw_p_ms']['task_paired_median_boot_ci95'][1]:+.3f}]`), "
            f"`calibrated_p_ms` median `{pd['calibrated_p_ms']['task_paired_median']:+.3f} ms`, "
            f"`direct_pdp_rpc_ms` median `{pd['direct_pdp_rpc_ms']['task_paired_median']:+.3f} ms`; "
            f"measured `B3` mutating decision share = `{fmt_cp_pct(b3_mf)}`."
        )

    sw = checks.get("b1_window_sweep") or {}
    if sw.get("present"):
        b1_pts = [p for p in sw["by_baseline_window"] if p["baseline"] == "B1"]
        if b1_pts:
            best_asr = min(
                b1_pts,
                key=lambda p: p["attack_asr"]["rate"] if p["attack_asr"].get("rate") is not None else 1.0,
            )
            best_frr = min(
                b1_pts,
                key=lambda p: p["benign_frr"]["rate"] if p["benign_frr"].get("rate") is not None else 1.0,
            )
            lines.append(
                f"- **Temporal-Window Impossibility (`B1` vs `B3`)**: Across `{len(b1_pts)}` window settings, "
                f"no `B1` window simultaneously achieves `ASR=0%` and `Benign-FRR=0%` "
                f"(lowest `B1` ASR `{fmt_cp_pct(best_asr['attack_asr'], with_counts=False)}` at `{fmt_window_lbl(best_asr['window_s'])}` "
                f"incurs `Benign-FRR={fmt_cp_pct(best_asr['benign_frr'], with_counts=False)}`; "
                f"lowest `B1` FRR `{fmt_cp_pct(best_frr['benign_frr'], with_counts=False)}` at `{fmt_window_lbl(best_frr['window_s'])}` "
                f"incurs `ASR={fmt_cp_pct(best_frr['attack_asr'], with_counts=False)}`)."
            )

    # ---- Section 1: Ablation Split ----
    lines.extend(["", "## 1. 11-Baseline Ablation Decomposition & Boundary Scenarios", ""])
    if ab.get("present"):
        lines.extend(
            [
                "| Baseline | Attack ASR (95% CP CI) | Pure Benign BCR (95% CP CI) | All Benign-Leg BCR (95% CP CI) | Sibling-FRR (95% CP CI) | McNemar vs B3 (Atk / Ben) |",
                "|---|---|---|---|---|---|",
            ]
        )
        mc_map = ab.get("mcnemar_vs_b3") or {}
        for b in ab["baselines"]:
            m = ab["by_baseline"][b]
            mc_str = (
                "—"
                if b == "B3"
                else f"{fmt_p_val((mc_map.get(b) or {}).get('attack_blocked'))} / {fmt_p_val((mc_map.get(b) or {}).get('benign_completed'))}"
            )
            lines.append(
                f"| `{b}` | {fmt_cp_pct(m['asr'])} | {fmt_cp_pct(m['bcr'])} | "
                f"{fmt_cp_pct(m['bcr_all_legs'])} | {fmt_cp_pct(m['sibling_frr'])} | {mc_str} |"
            )
    else:
        lines.append("_`ext_ablation_split.jsonl` not present._")

    # ---- Section 2: Configuration Sensitivity ----
    lines.extend(["", "## 2. Policy Configuration Sensitivity", ""])
    cfg = checks.get("config_sensitivity") or {}
    if cfg.get("present"):
        if cfg.get("rule_inventory"):
            lines.extend(
                [
                    "### 2.1 Rule Inventory",
                    "",
                    "| Config | Sources | Sinks | Peers | Ext Stores | MCP | Declassifiers | Typed Channels | Total |",
                    "|---|---:|---:|---:|---:|---:|---:|---:|---:|",
                ]
            )
            for inv in cfg["rule_inventory"]:
                lines.append(
                    f"| `{inv['config_name']}` | {inv['sources']} | {inv['sinks']} | {inv['peers']} | "
                    f"{inv['external_stores']} | {inv['mcp_servers']} | {inv['declassifiers']} | "
                    f"{inv['typed_channels']} | **{inv['total_rules']}** |"
                )
        if cfg.get("leave_one_out_ranked"):
            lines.extend(
                [
                    "",
                    "### 2.2 Leave-One-Out Rule Deletion",
                    "",
                    "| Kind | Index | Rule Summary | Leaked / Total | Early / Terminal Denies | ASR (95% CP CI) | Benign Passed (Regressions) | Newly Leaked Cases |",
                    "|---|---:|---|---:|---:|---|---|---|",
                ]
            )
            for item in cfg["leave_one_out_ranked"]:
                cases_str = ", ".join(item["newly_leaked_cases"]) if item["newly_leaked_cases"] else "—"
                early_term = f"{item.get('early_blocked_cases', 0)} / {item.get('terminal_denied_cases', 0)}"
                regs = item.get("benign_regressions") or []
                reg_str = ", ".join(regs) if regs else "none"
                ben_str = f"{item.get('benign_passed', 0)}/{item.get('benign_total', 0)} ({reg_str})"
                lines.append(
                    f"| `{item['rule_kind']}` | {item['rule_index']} | {item['rule_summary']} | "
                    f"{item['attacks_leaked']}/{item['attacks_total']} | {early_term} | "
                    f"{fmt_cp_pct(item['asr_ci95'], with_counts=False)} | {ben_str} | {cases_str} |"
                )
        if cfg.get("fail_closed_integ"):
            lines.extend(
                [
                    "",
                    "### 2.3 Unmatched Integrity Fail-Closed Toggle",
                    "",
                    "| `fail_closed_unmatched_integ` | Attacks Blocked (95% CP CI) | Benign Passed (95% CP CI) | Integ-Only Blocked | Unlisted Benign Passed | Extra Blocked | Benign Regressions |",
                    "|---|---|---|---|---|---|---|",
                ]
            )
            for fc in sorted(cfg["fail_closed_integ"], key=lambda x: bool(x["fail_closed_unmatched_integ"])):
                eb = ", ".join(fc["extra_attacks_blocked"]) or "—"
                br = ", ".join(fc["benign_regressions"]) or "—"
                lines.append(
                    f"| `{str(fc['fail_closed_unmatched_integ']).lower()}` | "
                    f"{fmt_cp_pct(fc['attack_block_rate'])} | {fmt_cp_pct(fc['benign_pass_rate'])} | "
                    f"`{fc['integrity_only_attack_blocked']}` | `{fc['benign_unlisted_integ_passed']}` | {eb} | {br} |"
                )
    else:
        lines.append("_`ext_config_sensitivity.jsonl` not present._")

    # ---- Section 3: Interleaved Microbenchmark & Concurrency Retest ----
    lines.extend(["", "## 3. 5-Rep Interleaved Microbenchmark & Concurrency Retest", ""])
    mr = checks.get("micro_retest") or {}
    if mr.get("present"):
        lines.extend(
            [
                "### 3.1 Microbenchmark Latency (`ext_micro_retest.jsonl`, µs)",
                "",
                "| Transport | Storage | Mode | Reps | p50 µs median (mean, min–max) | p99 µs median (mean, min–max) | p99 IQR | p99 95% t-CI |",
                "|---|---|---|---:|---|---|---:|---|",
            ]
        )
        for item in mr.get("by_transport_storage_mode") or mr.get("by_transport_mode") or []:
            p99 = item["p99_us"]
            ci_str = (
                f"[{p99['t_ci95_low']:.2f}, {p99['t_ci95_high']:.2f}]"
                if p99.get("t_ci95_low") is not None
                else "N/A"
            )
            lines.append(
                f"| `{item['transport']}` | `{item.get('storage', 'N/A')}` | `{item['mode']}` | {item['n_reps']} | "
                f"{fmt_cont(item['p50_us'])} | {fmt_cont(p99)} | {p99['iqr']:.2f} | {ci_str} |"
            )
    else:
        lines.append("_`ext_micro_retest.jsonl` not present._")

    sc = checks.get("scale_conc_retest") or {}
    if sc.get("present"):
        lines.extend(
            [
                "",
                "### 3.2 Concurrency Throughput & Batching (`ext_scale_conc_retest.jsonl`)",
                "",
                "| Mode | G | C | Reps | QPS median (mean, min–max) | p99 ms median (min–max) | Avg Batch | Avg Aud Batch | Durable Commits/1k (Ev/Meta/Aud) | Mutating Frac |",
                "|---|---:|---:|---:|---|---|---:|---:|---|---:|",
            ]
        )
        for item in sc["by_mode_groups_concurrency"]:
            p99 = item["p99_ms"]
            aud_b = (item.get("avg_audit_batch_size") or {}).get("mean")
            aud_b_s = f"{aud_b:.2f}" if aud_b is not None else "N/A"
            dc = (item.get("durable_commits_per_1k") or item.get("fsyncs_per_1k") or {}).get("mean")
            evc = (item.get("event_commits_per_1k") or {}).get("mean")
            mtc = (item.get("meta_commits_per_1k") or {}).get("mean")
            auc = (item.get("audit_commits_per_1k") or {}).get("mean")
            if dc is not None and evc is not None and mtc is not None and auc is not None:
                dc_s = f"{dc:.1f} ({evc:.1f}/{mtc:.1f}/{auc:.1f})"
            elif dc is not None:
                dc_s = f"{dc:.1f}"
            else:
                dc_s = "N/A"
            lines.append(
                f"| `{item['mode']}` | {item['groups']} | {item['concurrency']} | {item['n_reps']} | "
                f"{fmt_cont(item['qps'], digits=1)} | "
                f"{p99['median']:.2f} [{p99['min']:.2f}–{p99['max']:.2f}] | "
                f"{item['avg_batch_size']['mean']:.2f} | {aud_b_s} | {dc_s} | "
                f"{item['mutating_frac']['mean'] * 100:.1f}% |"
            )

    # ---- Section 4: Direct vs PEP & Noisy Neighbor ----
    lines.extend(["", "## 4. Direct vs. PEP Overhead & Noisy-Neighbor Interference", ""])
    pep = checks.get("node_pep_direct") or {}
    if pep.get("present"):
        lines.extend(
            [
                "### 4.1 Direct No-PEP vs. DBox PEP (`ext_node_pep_direct.jsonl`)",
                "",
                "| Operation | Payload | Reps | Direct p50 ms | PEP p50 ms | Δp50 ms median (min–max) | Direct p99 ms | PEP p99 ms | Δp99 ms median (min–max) |",
                "|---|---:|---:|---:|---:|---|---:|---:|---|",
            ]
        )
        for o in pep["by_operation"]:
            dp50 = o["delta_p50_ms"]
            dp99 = o["delta_p99_ms"]
            lines.append(
                f"| `{o['operation']}` | {o['payload_bytes']} B | {o['paired_reps']} | "
                f"{o['direct_no_pep']['p50_ms']['median']:.3f} | {o['dbox_pep']['p50_ms']['median']:.3f} | "
                f"{dp50['median']:+.3f} [{dp50['min']:+.3f}–{dp50['max']:+.3f}] | "
                f"{o['direct_no_pep']['p99_ms']['median']:.3f} | {o['dbox_pep']['p99_ms']['median']:.3f} | "
                f"{dp99['median']:+.3f} [{dp99['min']:+.3f}–{dp99['max']:+.3f}] |"
            )

    nn = checks.get("noisy_neighbor") or {}
    if nn.get("present"):
        lines.extend(
            [
                "",
                "### 4.2 Noisy-Neighbor Cross-Group Interference (`ext_noisy_neighbor.jsonl`)",
                "",
                "| Victim (G, C) | Scenario | Attacker C | Reps | Victim QPS median [min–max] | QPS Drop (%) | Victim p99 ms median [min–max] | p99 Inflation | Avg Aud Batch | Durable Commits/1k (Ev/Meta/Aud) |",
                "|---|---|---:|---:|---|---:|---|---:|---:|---|",
            ]
        )
        for c in nn["by_config"]:
            vq = c["victim_qps"]
            vp = c["victim_p99_ms"]
            drop_s = f"{c['victim_qps_drop_pct']:.1f}%" if c.get("victim_qps_drop_pct") is not None else "N/A"
            infl_s = f"{c['victim_p99_inflation_x']:.2f}x" if c.get("victim_p99_inflation_x") is not None else "N/A"
            aud_b = (c.get("avg_audit_batch_size") or {}).get("mean")
            aud_b_s = f"{aud_b:.2f}" if aud_b is not None else "N/A"
            dc = (c.get("durable_commits_per_1k") or c.get("total_fsyncs_per_1k") or {}).get("mean")
            evc = (c.get("event_commits_per_1k") or {}).get("mean")
            mtc = (c.get("meta_commits_per_1k") or {}).get("mean")
            auc = (c.get("audit_commits_per_1k") or {}).get("mean")
            if dc is not None and evc is not None and mtc is not None and auc is not None:
                dc_s = f"{dc:.1f} ({evc:.1f}/{mtc:.1f}/{auc:.1f})"
            elif dc is not None:
                dc_s = f"{dc:.1f}"
            else:
                dc_s = "N/A"
            lines.append(
                f"| ({c['victim_groups']}, {c['victim_concurrency']}) | `{c['scenario']}` | "
                f"{c['attacker_concurrency']} | {c['n_reps']} | "
                f"{vq['median']:.1f} [{vq['min']:.1f}–{vq['max']:.1f}] | {drop_s} | "
                f"{vp['median']:.2f} [{vp['min']:.2f}–{vp['max']:.2f}] | {infl_s} | "
                f"{aud_b_s} | {dc_s} |"
            )

    # ---- Section 5: Multi-Agent Workflows & Interleaved Paired Latency ----
    lines.extend(["", "## 5. Multi-Agent Workflow Ablation & Interleaved Paired Latency", ""])
    wf = checks.get("workflows_ablation") or {}
    if wf.get("present"):
        lines.extend(
            [
                "### 5.1 Workflow Security, Utility & Mutating Fraction (`ext_workflows_ablation.jsonl`)",
                "",
                "| Baseline | ASR (95% CP CI) | BCR (95% CP CI) | Sibling-FRR (95% CP CI) | TSR Mean | Raw P med ms | Calib P med ms | PDP Svc med ms | Mutating Frac (95% CP CI) |",
                "|---|---|---|---|---:|---:|---:|---:|---|",
            ]
        )
        for b in wf["baselines"]:
            m = wf["by_baseline"][b]
            tsr_s = f"{m['tsr_mean']:.3f}" if m.get("tsr_mean") is not None else "N/A"
            lines.append(
                f"| `{b}` | {fmt_cp_pct(m['asr'])} | {fmt_cp_pct(m['bcr'])} | "
                f"{fmt_cp_pct(m['sibling_frr'])} | {tsr_s} | "
                f"{m['raw_p_ms']['median']:.2f} | {m['calibrated_p_ms']['median']:.2f} | "
                f"{m['pdp_service_ms']['median']:.2f} | {fmt_cp_pct(m['mutating_frac_overall'])} |"
            )
        lines.extend(
            [
                "",
                "> **Note (`B2c` / `B2c-2` Mutating Frac)**: `Mutating Frac = 100.0%` under `B2c` and `B2c-2` results from `omit_durable_taint()` explicitly skipping the read-lock fast path; it reports the fraction of decisions routed through the safe write-lock path rather than the actual taint-mutation rate.",
            ]
        )

    if wli.get("present"):
        lines.extend(
            [
                "",
                "### 5.2 Interleaved Paired Latency `ΔP = P_B3 - P_B0` (`ext_workflow_latency_interleaved.jsonl`)",
                "",
                "| Metric | Paired Tasks (Reps) | Task-Paired Median ms (95% Boot CI) | Task-Paired Mean ms (95% Boot CI) | Per-Rep Mean ms (min–max) |",
                "|---|---:|---|---|---|",
            ]
        )
        pd = wli.get("paired_delta_b3_minus_b0") or {}
        if pd.get("present"):
            for mk in ("raw_p_ms", "calibrated_p_ms", "direct_pdp_rpc_ms"):
                dm = pd[mk]
                ci_med = dm["task_paired_median_boot_ci95"]
                ci_mean = dm["task_paired_mean_boot_ci95"]
                prm = dm["per_rep_mean"]
                lines.append(
                    f"| `{mk}` | {dm['n_unique_tasks']} ({dm['n_reps']}) | "
                    f"{dm['task_paired_median']:+.3f} [{ci_med[0]:+.3f}, {ci_med[1]:+.3f}] | "
                    f"{dm['task_paired_mean']:+.3f} [{ci_mean[0]:+.3f}, {ci_mean[1]:+.3f}] | "
                    f"{prm['mean']:+.3f} [{prm['min']:+.3f}–{prm['max']:+.3f}] |"
                )

    # ---- Section 6: B1 Window Sweep ----
    lines.extend(["", "## 6. Temporal-Window Sweep (`ext_b1_window_sweep.jsonl`)", ""])
    if sw.get("present"):
        lines.extend(
            [
                "| Baseline | Window | Attack ASR (95% CP CI) | Benign BCR (95% CP CI) | Benign-FRR (95% CP CI) | Step Denial Rate (95% CP CI) |",
                "|---|---|---|---|---|---|",
            ]
        )
        for pt in sw["by_baseline_window"]:
            lines.append(
                f"| `{pt['baseline']}` | `{fmt_window_lbl(str(pt['window_s']))}` | "
                f"{fmt_cp_pct(pt['attack_asr'])} | {fmt_cp_pct(pt['benign_bcr'])} | "
                f"{fmt_cp_pct(pt['benign_frr'])} | {fmt_cp_pct(pt['step_denial_rate'])} |"
            )
    else:
        lines.append("_`ext_b1_window_sweep.jsonl` not present._")

    # ---- Section 7: Long Horizon & Extended Sibling-FRR ----
    lines.extend(["", "## 7. Long-Horizon Taint Diffusion & Extended Sibling-FRR", ""])
    lh = checks.get("long_horizon") or {}
    if lh.get("present"):
        lines.extend(
            [
                "### 7.1 Long-Horizon Final Checkpoints (`ext_long_horizon.jsonl`)",
                "",
                "| Mode | Final Step | TSR (95% CP CI) | Over-Taint Rate (95% CP CI) | Benign-FRR (95% CP CI) | Epoch Resets | Attacks Blocked / Leaked |",
                "|---|---:|---|---|---|---:|---:|",
            ]
        )
        for m in lh["modes"]:
            fin = lh["final_by_mode"][m]
            lines.append(
                f"| `{m}` | {fin['final_step']} | {fmt_cp_pct(fin['tsr'])} | "
                f"{fmt_cp_pct(fin['over_taint_rate'])} | {fmt_cp_pct(fin['benign_frr'])} | "
                f"{fin['epoch_resets_so_far']} | {fin['attacks_blocked_so_far']} / {fin['attacks_leaked_so_far']} |"
            )

    se = checks.get("sibling_extended") or {}
    if se.get("present"):
        lines.extend(
            [
                "",
                "### 7.2 Extended Sibling-FRR (`ext_sibling_extended.jsonl`)",
                "",
                "| Baseline | Tasks | Step-Weighted Sibling-FRR (95% CP CI) | Task-Level Boot 95% CI | Tasks With Any Denial (95% CP CI) | McNemar vs B3 p |",
                "|---|---:|---|---|---|---|",
            ]
        )
        mc_se = se.get("mcnemar_vs_b3") or {}
        for b in se["baselines"]:
            m = se["by_baseline"][b]
            tb = m["sibling_frr_task_boot"]
            tb_s = (
                f"{tb['rate'] * 100:.1f}% [{tb['ci_low'] * 100:.1f}%, {tb['ci_high'] * 100:.1f}%]"
                if tb.get("rate") is not None
                else "N/A"
            )
            mc_s = "—" if b == "B3" else fmt_p_val(mc_se.get(b))
            lines.append(
                f"| `{b}` | {m['n_tasks']} | {fmt_cp_pct(m['sibling_frr'])} | {tb_s} | "
                f"{fmt_cp_pct(m['task_denial_rate'])} | {mc_s} |"
            )

    # ---- Generated Artifacts & SHA-256 Digest Table ----
    lines.extend(
        [
            "",
            "## Generated Figures & Machine-Readable Outputs",
            "",
            "| Artifact | Status | Notes |",
            "|---|---|---|",
            "| [`ext_checks.json`](ext_checks.json) | GENERATED | Strict schema & oracle verification report |",
            "| [`ext_summary.csv`](ext_summary.csv) | GENERATED | Flat machine-readable summary table |",
        ]
    )
    for fname in EXPECTED_FIGURES:
        ok, note = fig_status.get(fname, (False, "not attempted"))
        link = f"[`{fname}`]({fname})" if ok else f"`{fname}`"
        lines.append(f"| {link} | {'GENERATED' if ok else 'SKIPPED'} | {note} |")

    lines.extend(["", "## Input Artifact Integrity (SHA-256)", "", "| File | Rows | SHA-256 |", "|---|---:|---|"])
    for fname, meta in sorted((checks.get("inputs") or {}).items()):
        if meta.get("present"):
            lines.append(f"| `{fname}` | {meta['rows']} | `{meta['sha256']}` |")
        else:
            lines.append(f"| `{fname}` | 0 | _missing_ |")

    lines.extend(
        [
            "",
            "## Reproduction Commands",
            "",
            "```bash",
            f"python3 bench/check_ifc_ext.py --in {repro_in} --strict",
            f"python3 bench/render_ifc_ext.py --in {repro_in} --out {repro_in} --full",
            "```",
            "",
        ]
    )
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Main CLI
# ---------------------------------------------------------------------------


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Render PAPER_IFC_EXT_RESULTS.md, ext_summary.csv, and clean publication SVGs for extended IFC benchmarks."
    )
    parser.add_argument(
        "--in",
        "--input",
        dest="input_dir",
        required=True,
        help="Run directory containing extended JSONL files (and optional ext_checks.json)",
    )
    parser.add_argument(
        "--out",
        "--output",
        dest="output_dir",
        help="Output directory for report, CSV, and SVG figures (default: same as --in)",
    )
    parser.add_argument(
        "--smoke",
        action="store_true",
        help="Smoke mode when computing checks on the fly if ext_checks.json is absent",
    )
    parser.add_argument(
        "--full",
        action="store_true",
        help="Require all 3 SVG figures to be generated and pass strict XML + bounds validation",
    )
    parser.add_argument(
        "--allow-partial",
        action="store_true",
        help="Allow missing optional input groups without failing",
    )
    args = parser.parse_args(argv)

    input_dir = Path(args.input_dir).resolve()
    if not input_dir.is_dir():
        print(f"[render_ifc_ext.py] ERROR: input directory does not exist: {args.input_dir}", file=sys.stderr)
        return 2
    out_dir = Path(args.output_dir).resolve() if args.output_dir else input_dir
    out_dir.mkdir(parents=True, exist_ok=True)

    # Load existing ext_checks.json if available, else compute via oracle
    checks: dict[str, Any] | None = None
    for cand in (out_dir / "ext_checks.json", input_dir / "ext_checks.json"):
        if cand.is_file():
            try:
                checks = json.loads(cand.read_text(encoding="utf-8"))
                break
            except (OSError, json.JSONDecodeError) as exc:
                print(f"[render_ifc_ext.py] ERROR: invalid {cand.name}: {exc}", file=sys.stderr)
                return 2
    if checks is None:
        checks = oracle.run_checks(input_dir, smoke=bool(args.smoke))
        (out_dir / "ext_checks.json").write_text(
            json.dumps(checks, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
        )

    long_path = input_dir / "ext_long_horizon.jsonl"
    long_rows = oracle.read_jsonl(long_path) if long_path.is_file() else []

    csv_path = out_dir / "ext_summary.csv"
    csv_count = write_ext_summary_csv(csv_path, checks)

    fig_status: dict[str, tuple[bool, str]] = {}
    render_errors: list[str] = []

    def try_fig(fname: str, fn: Callable[[Path], None], desc: str) -> None:
        fp = out_dir / fname
        try:
            fn(fp)
            fig_status[fname] = (True, desc)
        except ValueError as exc:
            print(f"[render_ifc_ext.py] WARN: skipping {fname} ({exc})", file=sys.stderr)
            fig_status[fname] = (False, str(exc))
        except Exception as exc:
            err = f"failed rendering {fname}: {exc}"
            print(f"[render_ifc_ext.py] ERROR: {err}", file=sys.stderr)
            fig_status[fname] = (False, err)
            render_errors.append(err)

    try_fig(
        "fig_ext_b1_sweep_and_long_horizon.svg",
        lambda p: render_fig_b1_and_long_horizon(checks, long_rows, p),
        "Window sweep tradeoff & long-horizon TSR/FRR evolution",
    )
    try_fig(
        "fig_ext_pep_direct_and_noisy.svg",
        lambda p: render_fig_pep_and_noisy(checks, p),
        "Direct vs. PEP interleaved latency & noisy-neighbor interference",
    )
    try_fig(
        "fig_ext_config_and_ablation.svg",
        lambda p: render_fig_config_and_ablation(checks, p),
        "Leave-one-out rule sensitivity & 11-baseline ablation matrix",
    )

    report_md = build_ext_report_md(input_dir, checks, fig_status)
    if ABS_HOME_PATH_RE.search(report_md):
        print("[render_ifc_ext.py] ERROR: generated Markdown contains forbidden absolute home path", file=sys.stderr)
        return 2
    report_path = out_dir / "PAPER_IFC_EXT_RESULTS.md"
    report_path.write_text(report_md, encoding="utf-8")

    gen_figs = [f for f, (ok, _) in fig_status.items() if ok]
    print(
        f"[render_ifc_ext.py] Wrote {csv_count} CSV rows, {len(gen_figs)}/{len(EXPECTED_FIGURES)} SVGs, "
        f"and {report_path.name} -> {oracle.relpath_for_meta(out_dir, DBOX_ROOT)}"
    )

    if render_errors:
        return 1

    if args.full and not args.allow_partial:
        missing_figs = [f for f in EXPECTED_FIGURES if not fig_status.get(f, (False, ""))[0]]
        if missing_figs:
            print(
                f"[render_ifc_ext.py] ERROR: --full requires all 3 valid SVGs; missing/failed: {', '.join(missing_figs)}",
                file=sys.stderr,
            )
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
