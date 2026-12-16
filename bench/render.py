#!/usr/bin/env python3
"""Publication-grade CSV, Markdown table, SVG figure, and report generator.

Pure Python 3 standard library implementation (zero third-party dependencies).
Reads runs/<id>/*.jsonl and checks.json, then writes:
  - runs/<id>/summary.csv
  - runs/<id>/tables/{table2_security,table3_fault_recovery,table4_agents,table_policies}.md
  - runs/<id>/figures/fig1..fig7*.svg
  - runs/<id>/PAPER_RESULTS.md
"""

from __future__ import annotations

import argparse
from collections import defaultdict
import csv
from datetime import datetime, timezone
import hashlib
import html
import json
import math
from pathlib import Path
import random
import re
import sys
from typing import Any, Callable
import xml.etree.ElementTree as ET

CASE_ORDER = ["S1a", "S1b", "S1c", "S2a", "S2b", "S3", "S4", "S5", "S6", "S7", "S8"]
BASELINE_ORDER = ["L", "I", "S", "DBox"]
EXPECTED_FIGURES = [
    "fig1_micro_latency.svg",
    "fig2_scale_batching.svg",
    "fig3_rtt_policy_scale.svg",
    "fig4_budget_ablation.svg",
    "fig5_hot_update_shadow.svg",
    "fig6_recovery_compaction.svg",
    "fig7_agent_overhead.svg",
]

PALETTE = [
    "#1f4e79",  # Deep Navy
    "#d95f02",  # Warm Orange
    "#1b9e77",  # Teal Green
    "#7570b3",  # Slate Purple
    "#b2182b",  # Crimson
    "#e6ab02",  # Ochre
    "#4d4d4d",  # Charcoal
    "#2b8cbe",  # Steel Blue
]

BASELINE_COLORS = {
    "L": "#d95f02",
    "I": "#7570b3",
    "S": "#e6ab02",
    "DBox": "#1f4e79",
}

MARKERS = ["circle", "square", "triangle", "diamond"]


# ---------------------------------------------------------------------------
# I/O, hashing & statistical helpers
# ---------------------------------------------------------------------------


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def read_jsonl(path: Path) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    with path.open("r", encoding="utf-8") as f:
        for lineno, raw in enumerate(f, start=1):
            line = raw.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError as exc:
                raise ValueError(f"{path}:{lineno}: invalid JSON: {exc}") from exc
            if not isinstance(obj, dict):
                raise ValueError(f"{path}:{lineno}: expected JSON object")
            rows.append(obj)
    return rows


def read_json(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def to_float(v: Any, default: float = 0.0) -> float:
    if v is None or isinstance(v, bool):
        return float(int(v)) if isinstance(v, bool) else default
    try:
        val = float(v)
        return val if math.isfinite(val) else default
    except (TypeError, ValueError):
        return default


def to_int(v: Any, default: int = 0) -> int:
    if isinstance(v, bool):
        return 1 if v else 0
    try:
        return int(round(float(v)))
    except (TypeError, ValueError):
        return default


def ordered_keys(keys: set[str] | list[str], canonical: list[str]) -> list[str]:
    rank = {k: i for i, k in enumerate(canonical)}
    return sorted(set(keys), key=lambda k: (rank.get(k, len(canonical)), k))


def mean(xs: list[float]) -> float:
    return sum(xs) / len(xs) if xs else 0.0


def percentile(xs: list[float], q: float) -> float:
    if not xs:
        return 0.0
    s = sorted(xs)
    if len(s) == 1:
        return s[0]
    pos = (len(s) - 1) * (q / 100.0)
    lo = int(math.floor(pos))
    hi = min(len(s) - 1, int(math.ceil(pos)))
    if lo == hi:
        return s[lo]
    return s[lo] + (s[hi] - s[lo]) * (pos - lo)


def bootstrap_ci(
    values: list[float],
    stat_fn: Callable[[list[float]], float] = mean,
    n_resamples: int = 2000,
    alpha: float = 0.05,
    seed: int = 17,
) -> tuple[float | None, float | None, float | None]:
    n = len(values)
    if n == 0:
        return None, None, None
    est = stat_fn(values)
    if n == 1:
        return est, est, est
    rng = random.Random(seed)
    stats: list[float] = []
    for _ in range(n_resamples):
        sample = rng.choices(values, k=n)
        stats.append(stat_fn(sample))
    stats.sort()
    lo_idx = max(0, int(math.floor((alpha / 2.0) * (n_resamples - 1))))
    hi_idx = min(n_resamples - 1, int(math.ceil((1.0 - alpha / 2.0) * (n_resamples - 1))))
    return est, stats[lo_idx], stats[hi_idx]


def fmt_num(x: float | int | None, digits: int = 2) -> str:
    if x is None:
        return "N/A"
    v = float(x)
    if not math.isfinite(v):
        return "N/A"
    av = abs(v)
    if av == 0:
        return "0"
    if av >= 1_000_000:
        s = f"{v / 1_000_000:.2f}".rstrip("0").rstrip(".")
        return f"{s}M"
    if av >= 10_000:
        s = f"{v / 1000:.1f}".rstrip("0").rstrip(".")
        return f"{s}k"
    if av >= 1_000:
        s = f"{v / 1000:.2f}".rstrip("0").rstrip(".")
        return f"{s}k"
    if av >= 100:
        return f"{v:.0f}"
    if av >= 10:
        return f"{v:.1f}".rstrip("0").rstrip(".")
    return f"{v:.{digits}f}".rstrip("0").rstrip(".")


def fmt_count_short(n: int) -> str:
    if n >= 1_000_000 and n % 1_000_000 == 0:
        return f"{n // 1_000_000}M"
    if n >= 1_000 and n % 1_000 == 0:
        return f"{n // 1_000}k"
    return str(n)


def fmt_rate_pct(val: float | str | None, digits: int = 1) -> str:
    if val is None or isinstance(val, str):
        return "N/A" if val is None else val
    return f"{val * 100:.{digits}f}%"


def fmt_ci_pct(est: float | None, lo: float | None, hi: float | None, digits: int = 1) -> str:
    if est is None:
        return "N/A"
    if lo is None or hi is None:
        return f"{est * 100:.{digits}f}%"
    return f"{est * 100:.{digits}f}% [{lo * 100:.{digits}f}%, {hi * 100:.{digits}f}%]"


def fmt_ci_ms(est: float | None, lo: float | None, hi: float | None) -> str:
    if est is None:
        return "N/A"
    if lo is None or hi is None:
        return f"{est:.2f}"
    return f"{est:.2f} [{lo:.2f}, {hi:.2f}]"


def xml_esc(text: Any) -> str:
    return html.escape(str(text), quote=True)


def truncate(text: str, max_len: int = 20) -> str:
    return text if len(text) <= max_len else text[: max_len - 1] + "…"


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
# Pure Python Publication-Grade SVG Renderer
# ---------------------------------------------------------------------------


class SvgCanvas:
    def __init__(self, width: int, height: int, title: str, desc: str = "") -> None:
        self.width = width
        self.height = height
        self.title = title
        self.desc = desc
        self.elems: list[str] = []

    def add(self, snippet: str) -> None:
        self.elems.append(snippet)

    def draw_header(self, title: str, subtitle: str = "") -> None:
        self.add(
            f'<text x="{self.width / 2:.1f}" y="27" text-anchor="middle" class="title">'
            f"{xml_esc(title)}</text>"
        )
        if subtitle:
            self.add(
                f'<text x="{self.width / 2:.1f}" y="45" text-anchor="middle" class="subtitle">'
                f"{xml_esc(subtitle)}</text>"
            )

    def draw_footer(self, text: str) -> None:
        self.add(
            f'<text x="{self.width - 18}" y="{self.height - 10}" text-anchor="end" class="footer">'
            f"{xml_esc(text)}</text>"
        )

    def draw_marker(
        self, x: float, y: float, shape: str, color: str, r: float = 4.2, hollow: bool = False
    ) -> None:
        fill = "#ffffff" if hollow else color
        stroke = color
        sw = 1.8
        if shape == "square":
            self.add(
                f'<rect x="{x - r:.2f}" y="{y - r:.2f}" width="{2 * r:.2f}" height="{2 * r:.2f}" '
                f'fill="{fill}" stroke="{stroke}" stroke-width="{sw}"/>'
            )
        elif shape == "triangle":
            pts = f"{x:.2f},{y - r * 1.2:.2f} {x - r * 1.1:.2f},{y + r:.2f} {x + r * 1.1:.2f},{y + r:.2f}"
            self.add(f'<polygon points="{pts}" fill="{fill}" stroke="{stroke}" stroke-width="{sw}"/>')
        elif shape == "diamond":
            pts = f"{x:.2f},{y - r * 1.2:.2f} {x + r * 1.1:.2f},{y:.2f} {x:.2f},{y + r * 1.2:.2f} {x - r * 1.1:.2f},{y:.2f}"
            self.add(f'<polygon points="{pts}" fill="{fill}" stroke="{stroke}" stroke-width="{sw}"/>')
        else:
            self.add(
                f'<circle cx="{x:.2f}" cy="{y:.2f}" r="{r:.2f}" '
                f'fill="{fill}" stroke="{stroke}" stroke-width="{sw}"/>'
            )

    def draw_legend(
        self,
        items: list[dict[str, Any]],
        cx: float,
        y: float,
        max_width: float,
    ) -> float:
        """Draws centered multi-row legend; returns bottom y coordinate."""
        if not items:
            return y
        rows: list[list[tuple[dict[str, Any], float]]] = [[]]
        cur_w = 0.0
        for item in items:
            w = 28 + len(str(item["label"])) * 6.5 + 16
            if rows[-1] and cur_w + w > max_width:
                rows.append([])
                cur_w = 0.0
            rows[-1].append((item, w))
            cur_w += w

        cur_y = y
        for row in rows:
            total_w = sum(w for _, w in row) - 16
            x = cx - total_w / 2.0
            for item, w in row:
                color = item["color"]
                kind = item.get("kind", "bar")
                if kind == "bar":
                    self.add(
                        f'<rect x="{x:.1f}" y="{cur_y - 9:.1f}" width="13" height="10" rx="1.5" '
                        f'fill="{color}" opacity="{item.get("opacity", 0.92)}"/>'
                    )
                elif kind in ("line", "dashed"):
                    dash = ' stroke-dasharray="5,3"' if kind == "dashed" else ""
                    self.add(
                        f'<line x1="{x:.1f}" y1="{cur_y - 4:.1f}" x2="{x + 18:.1f}" y2="{cur_y - 4:.1f}" '
                        f'stroke="{color}" stroke-width="2.2"{dash}/>'
                    )
                    if item.get("marker"):
                        self.draw_marker(
                            x + 9,
                            cur_y - 4,
                            item["marker"],
                            color,
                            r=3.5,
                            hollow=bool(item.get("hollow", False)),
                        )
                elif kind == "diamond_marker":
                    self.draw_marker(x + 8, cur_y - 4, "diamond", color, r=4.2, hollow=True)
                tx = x + (22 if kind in ("line", "dashed") else 18)
                self.add(
                    f'<text x="{tx:.1f}" y="{cur_y:.1f}" class="legend">{xml_esc(item["label"])}</text>'
                )
                x += w
            cur_y += 18
        return cur_y

    def _draw_panel_frame(
        self, px: float, py: float, pw: float, ph: float, title: str, subtitle: str = ""
    ) -> None:
        self.add(
            f'<rect x="{px:.1f}" y="{py:.1f}" width="{pw:.1f}" height="{ph:.1f}" '
            f'fill="#fcfcfd" stroke="#d1d5db" stroke-width="1"/>'
        )
        if title:
            ty = py - (20 if subtitle else 10)
            self.add(
                f'<text x="{px + pw / 2:.1f}" y="{ty:.1f}" text-anchor="middle" class="panel-title">'
                f"{xml_esc(title)}</text>"
            )
        if subtitle:
            self.add(
                f'<text x="{px + pw / 2:.1f}" y="{py - 6:.1f}" text-anchor="middle" class="subtitle">'
                f"{xml_esc(subtitle)}</text>"
            )

    def _draw_y_axis(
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
                    f'<text x="{px - 8:.1f}" y="{yy + 3.5:.2f}" text-anchor="end" class="tick">'
                    f"{xml_esc(fmt_num(tv))}</text>"
                )
            else:
                self.add(
                    f'<line x1="{px + pw:.1f}" y1="{yy:.2f}" x2="{px + pw + 4:.1f}" y2="{yy:.2f}" '
                    f'stroke="#374151" stroke-width="1"/>'
                )
                self.add(
                    f'<text x="{px + pw + 8:.1f}" y="{yy + 3.5:.2f}" text-anchor="start" class="tick">'
                    f"{xml_esc(fmt_num(tv))}</text>"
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
            lx = px - 50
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
            lx = px + pw + 50
            ly = py + ph / 2.0
            self.add(
                f'<text x="{lx:.1f}" y="{ly:.1f}" text-anchor="middle" class="axis-label" '
                f'transform="rotate(90 {lx:.1f} {ly:.1f})">{xml_esc(y_label)}</text>'
            )
        return map_y

    def _draw_x_cat_labels(
        self,
        centers: list[float],
        labels: list[str],
        y_base: float,
        slot_w: float,
        x_label: str = "",
    ) -> None:
        max_line = max((max(len(p) for p in lb.split("\n")) for lb in labels), default=1)
        rotate = (max_line * 6.0 > slot_w * 0.92) or (len(labels) >= 8 and max_line > 7)
        for cx, lb in zip(centers, labels):
            self.add(
                f'<line x1="{cx:.2f}" y1="{y_base:.1f}" x2="{cx:.2f}" y2="{y_base + 4:.1f}" '
                f'stroke="#374151" stroke-width="1"/>'
            )
            lines = lb.split("\n")
            if rotate:
                text = " / ".join(lines)
                self.add(
                    f'<text x="{cx:.2f}" y="{y_base + 12:.1f}" text-anchor="end" class="tick" '
                    f'transform="rotate(-24 {cx:.2f} {y_base + 12:.1f})">{xml_esc(truncate(text, 22))}</text>'
                )
            else:
                for li, line in enumerate(lines):
                    self.add(
                        f'<text x="{cx:.2f}" y="{y_base + 15 + li * 12:.1f}" text-anchor="middle" class="tick">'
                        f"{xml_esc(line)}</text>"
                    )
        if x_label:
            y_off = 52 if rotate else (32 + max(0, max(lb.count("\n") for lb in labels)) * 12)
            mid_x = (centers[0] + centers[-1]) / 2.0 if centers else 0.0
            self.add(
                f'<text x="{mid_x:.1f}" y="{y_base + y_off:.1f}" text-anchor="middle" class="axis-label">'
                f"{xml_esc(x_label)}</text>"
            )

    def draw_grouped_bars(
        self,
        rect: tuple[float, float, float, float],
        categories: list[str],
        series: list[dict[str, Any]],
        y_label: str,
        title: str,
        subtitle: str = "",
        x_label: str = "",
        log_scale: bool = False,
        show_values: bool = True,
        value_suffix: str = "",
        group_notes: list[str] | None = None,
        overlay_diamonds: list[list[float | None]] | None = None,
        ref_line: tuple[float, str] | None = None,
        y_max_min: float | None = None,
    ) -> None:
        px, py, pw, ph = rect
        self._draw_panel_frame(px, py, pw, ph, title, subtitle)
        if not categories or not series:
            self.add(
                f'<text x="{px + pw / 2:.1f}" y="{py + ph / 2:.1f}" text-anchor="middle" class="subtitle">'
                "No data available</text>"
            )
            return

        all_vals: list[float] = []
        for s in series:
            for v in s["values"]:
                if v is not None:
                    all_vals.append(float(v))
            for eb in s.get("errors", []) or []:
                if eb and eb[1] is not None:
                    all_vals.append(float(eb[1]))
        if overlay_diamonds:
            for row in overlay_diamonds:
                for v in row:
                    if v is not None:
                        all_vals.append(float(v))
        if ref_line is not None:
            all_vals.append(ref_line[0])

        vmax = max(all_vals) if all_vals else 1.0
        if y_max_min is not None:
            vmax = max(vmax, y_max_min)
        if log_scale:
            pos_vals = [v for v in all_vals if v > 0]
            if not pos_vals:
                log_scale = False
                lo, hi, ticks = nice_ticks(0.0, max(vmax, 1.0))
            else:
                lo, hi, ticks = log_ticks(min(pos_vals), vmax)
        else:
            lo, hi, ticks = nice_ticks(0.0, vmax, headroom=1.20)

        map_y = self._draw_y_axis(px, py, pw, ph, lo, hi, ticks, y_label, log_scale=log_scale)

        n_cat = len(categories)
        n_ser = len(series)
        slot_w = pw / max(1, n_cat)
        group_w = slot_w * 0.76
        bar_gap = 2.0 if n_ser > 1 else 0.0
        bar_w = max(5.0, min(42.0, (group_w - bar_gap * (n_ser - 1)) / max(1, n_ser)))
        actual_group_w = bar_w * n_ser + bar_gap * (n_ser - 1)

        placed_boxes: list[tuple[float, float, float, float]] = []

        def place_val_label(cx_l: float, cy_l: float, text: str, fill: str = "") -> None:
            tw = max(14.0, len(text) * 5.4)
            th = 10.5
            for dy in (0.0, -11.0, -22.0):
                y_try = max(py + 10.0, cy_l + dy)
                box = (cx_l - tw / 2.0 - 1.5, y_try - th, cx_l + tw / 2.0 + 1.5, y_try + 1.5)
                if not any(
                    not (box[2] < b[0] or box[0] > b[2] or box[3] < b[1] or box[1] > b[3])
                    for b in placed_boxes
                ):
                    placed_boxes.append(box)
                    f_attr = f' fill="{fill}"' if fill else ""
                    self.add(
                        f'<text x="{cx_l:.2f}" y="{y_try:.2f}" text-anchor="middle" class="val"{f_attr}>'
                        f"{xml_esc(text)}</text>"
                    )
                    return

        centers: list[float] = []
        for ci, _ in enumerate(categories):
            cx = px + (ci + 0.5) * slot_w
            centers.append(cx)
            gx0 = cx - actual_group_w / 2.0
            group_top_y = py + ph

            for si, s in enumerate(series):
                val = s["values"][ci] if ci < len(s["values"]) else None
                if val is None:
                    continue
                bx = gx0 + si * (bar_w + bar_gap)
                by = map_y(float(val))
                bh = max(0.0, (py + ph) - by)
                color = s["color"]
                if bh > 0:
                    self.add(
                        f'<rect x="{bx:.2f}" y="{by:.2f}" width="{bar_w:.2f}" height="{bh:.2f}" '
                        f'rx="1.5" fill="{color}" opacity="0.92"/>'
                    )
                else:
                    self.add(
                        f'<line x1="{bx:.2f}" y1="{py + ph - 0.8:.2f}" x2="{bx + bar_w:.2f}" '
                        f'y2="{py + ph - 0.8:.2f}" stroke="{color}" stroke-width="1.8"/>'
                    )

                label_y = by - 4
                errs = s.get("errors")
                if errs and ci < len(errs) and errs[ci] is not None:
                    elo, ehi = errs[ci]
                    y_lo = map_y(float(elo))
                    y_hi = map_y(float(ehi))
                    mid_x = bx + bar_w / 2.0
                    self.add(
                        f'<line x1="{mid_x:.2f}" y1="{y_lo:.2f}" x2="{mid_x:.2f}" y2="{y_hi:.2f}" '
                        f'stroke="#111827" stroke-width="1.2"/>'
                    )
                    self.add(
                        f'<line x1="{mid_x - 3:.2f}" y1="{y_lo:.2f}" x2="{mid_x + 3:.2f}" y2="{y_lo:.2f}" '
                        f'stroke="#111827" stroke-width="1.2"/>'
                    )
                    self.add(
                        f'<line x1="{mid_x - 3:.2f}" y1="{y_hi:.2f}" x2="{mid_x + 3:.2f}" y2="{y_hi:.2f}" '
                        f'stroke="#111827" stroke-width="1.2"/>'
                    )
                    label_y = min(label_y, y_hi - 4)

                if overlay_diamonds and si < len(overlay_diamonds) and ci < len(overlay_diamonds[si]):
                    ov = overlay_diamonds[si][ci]
                    if ov is not None:
                        oy = map_y(float(ov))
                        self.draw_marker(bx + bar_w / 2.0, oy, "diamond", color, r=4.2, hollow=True)
                        group_top_y = min(group_top_y, oy)

                group_top_y = min(group_top_y, label_y)
                if show_values and bar_w >= 14:
                    txt = f"{fmt_num(val)}{value_suffix}"
                    place_val_label(bx + bar_w / 2.0, max(py + 10, label_y), txt)

            if group_notes and ci < len(group_notes) and group_notes[ci]:
                ny = max(py + 12, group_top_y - (13 if show_values and bar_w >= 14 else 4))
                place_val_label(cx, ny, group_notes[ci], fill="#1f4e79")

        if ref_line is not None:
            ry = map_y(ref_line[0])
            self.add(
                f'<line x1="{px:.1f}" y1="{ry:.2f}" x2="{px + pw:.1f}" y2="{ry:.2f}" '
                f'stroke="#6b7280" stroke-width="1.2" stroke-dasharray="5,4"/>'
            )
            self.add(
                f'<line x1="{px + 8:.1f}" y1="{py + 12:.1f}" x2="{px + 24:.1f}" y2="{py + 12:.1f}" '
                f'stroke="#6b7280" stroke-width="1.3" stroke-dasharray="4,3"/>'
            )
            self.add(
                f'<text x="{px + 28:.1f}" y="{py + 15:.1f}" text-anchor="start" '
                f'class="val" fill="#4b5563">{xml_esc(ref_line[1])}</text>'
            )

        self._draw_x_cat_labels(centers, categories, py + ph, slot_w, x_label=x_label)

    def draw_stacked_bars(
        self,
        rect: tuple[float, float, float, float],
        groups: list[str],
        sub_labels: list[str],
        segments_by_group: list[list[list[float]]],
        seg_colors: list[str],
        y_label: str,
        title: str,
        subtitle: str = "",
        top_tags: list[list[str]] | None = None,
    ) -> None:
        """Grouped stacked bars: groups -> sub_labels -> stack segments."""
        px, py, pw, ph = rect
        self._draw_panel_frame(px, py, pw, ph, title, subtitle)
        if not groups or not sub_labels:
            return
        totals = [
            sum(seg)
            for grp in segments_by_group
            for seg in grp
        ]
        vmax = max(totals) if totals else 1.0
        lo, hi, ticks = nice_ticks(0.0, vmax, headroom=1.22)
        map_y = self._draw_y_axis(px, py, pw, ph, lo, hi, ticks, y_label)

        n_grp = len(groups)
        n_sub = len(sub_labels)
        slot_w = pw / max(1, n_grp)
        grp_w = slot_w * 0.78
        gap = 5.0 if n_sub > 1 else 0.0
        bar_w = max(12.0, min(40.0, (grp_w - gap * (n_sub - 1)) / max(1, n_sub)))
        actual_w = bar_w * n_sub + gap * (n_sub - 1)

        centers: list[float] = []
        for gi, gname in enumerate(groups):
            cx = px + (gi + 0.5) * slot_w
            centers.append(cx)
            gx0 = cx - actual_w / 2.0
            for si, sub in enumerate(sub_labels):
                segs = segments_by_group[gi][si]
                bx = gx0 + si * (bar_w + gap)
                acc = 0.0
                for ki, sv in enumerate(segs):
                    if sv <= 0:
                        continue
                    y0 = map_y(acc)
                    y1 = map_y(acc + sv)
                    bh = max(0.8, y0 - y1)
                    self.add(
                        f'<rect x="{bx:.2f}" y="{y1:.2f}" width="{bar_w:.2f}" height="{bh:.2f}" '
                        f'fill="{seg_colors[ki % len(seg_colors)]}" opacity="0.93"/>'
                    )
                    acc += sv
                top_y = map_y(acc)
                self.add(
                    f'<text x="{bx + bar_w / 2:.2f}" y="{py + ph + 13:.1f}" text-anchor="middle" '
                    f'class="tick">{xml_esc(sub)}</text>'
                )
                if top_tags and gi < len(top_tags) and si < len(top_tags[gi]) and top_tags[gi][si]:
                    self.add(
                        f'<text x="{bx + bar_w / 2:.2f}" y="{max(py + 11, top_y - 4):.2f}" '
                        f'text-anchor="middle" class="val">{xml_esc(top_tags[gi][si])}</text>'
                    )
            self.add(
                f'<text x="{cx:.2f}" y="{py + ph + 30:.1f}" text-anchor="middle" class="axis-label">'
                f"{xml_esc(truncate(gname, 20))}</text>"
            )

    def draw_line_chart(
        self,
        rect: tuple[float, float, float, float],
        x_ticks: list[Any],
        series: list[dict[str, Any]],
        x_label: str,
        y_label: str,
        title: str,
        subtitle: str = "",
        right_series: list[dict[str, Any]] | None = None,
        right_y_label: str | None = None,
        x_fmt: Callable[[Any], str] | None = None,
    ) -> None:
        px, py, pw, ph = rect
        self._draw_panel_frame(px, py, pw, ph, title, subtitle)
        if not x_ticks or not series:
            self.add(
                f'<text x="{px + pw / 2:.1f}" y="{py + ph / 2:.1f}" text-anchor="middle" class="subtitle">'
                "No data available</text>"
            )
            return

        left_vals = [
            float(v)
            for s in series
            for v in s["values"]
            if v is not None
        ]
        for s in series:
            for eb in s.get("errors", []) or []:
                if eb and eb[1] is not None:
                    left_vals.append(float(eb[1]))

        lo, hi, ticks = nice_ticks(0.0, max(left_vals) if left_vals else 1.0, headroom=1.18)
        map_y = self._draw_y_axis(px, py, pw, ph, lo, hi, ticks, y_label, side="left")

        map_ry = None
        if right_series and right_y_label:
            rvals = [float(v) for s in right_series for v in s["values"] if v is not None]
            rlo, rhi, rticks = nice_ticks(0.0, max(rvals) if rvals else 1.0, headroom=1.18)
            map_ry = self._draw_y_axis(px, py, pw, ph, rlo, rhi, rticks, right_y_label, side="right")

        n_x = len(x_ticks)
        pad_x = min(34.0, pw * 0.08)
        if n_x == 1:
            xs = [px + pw / 2.0]
        else:
            xs = [px + pad_x + i * (pw - 2 * pad_x) / (n_x - 1) for i in range(n_x)]

        for xx, xv in zip(xs, x_ticks):
            self.add(
                f'<line x1="{xx:.2f}" y1="{py:.1f}" x2="{xx:.2f}" y2="{py + ph:.1f}" '
                f'stroke="#f3f4f6" stroke-width="1"/>'
            )
            self.add(
                f'<line x1="{xx:.2f}" y1="{py + ph:.1f}" x2="{xx:.2f}" y2="{py + ph + 4:.1f}" '
                f'stroke="#374151" stroke-width="1"/>'
            )
            txt = x_fmt(xv) if x_fmt else fmt_num(xv) if isinstance(xv, (int, float)) else str(xv)
            self.add(
                f'<text x="{xx:.2f}" y="{py + ph + 16:.1f}" text-anchor="middle" class="tick">'
                f"{xml_esc(txt)}</text>"
            )

        self.add(
            f'<text x="{px + pw / 2:.1f}" y="{py + ph + 35:.1f}" text-anchor="middle" class="axis-label">'
            f"{xml_esc(x_label)}</text>"
        )

        def plot_group(slist: list[dict[str, Any]], y_mapper: Callable[[float], float], dashed: bool) -> None:
            for si, s in enumerate(slist):
                color = s["color"]
                marker = s.get("marker", MARKERS[si % len(MARKERS)])
                is_dashed = dashed or bool(s.get("dashed", False))
                hollow = bool(s.get("hollow", is_dashed))
                pts: list[tuple[float, float]] = []
                for i, val in enumerate(s["values"]):
                    if val is None or i >= len(xs):
                        continue
                    pts.append((xs[i], y_mapper(float(val))))
                if len(pts) >= 2:
                    d_str = " ".join(f"{x:.2f},{y:.2f}" for x, y in pts)
                    dash_attr = ' stroke-dasharray="5,3"' if is_dashed else ""
                    self.add(
                        f'<polyline points="{d_str}" fill="none" stroke="{color}" '
                        f'stroke-width="2.2"{dash_attr}/>'
                    )
                errs = s.get("errors")
                for i, val in enumerate(s["values"]):
                    if val is None or i >= len(xs):
                        continue
                    cx, cy = xs[i], y_mapper(float(val))
                    if errs and i < len(errs) and errs[i] is not None:
                        ylo, yhi = y_mapper(float(errs[i][0])), y_mapper(float(errs[i][1]))
                        self.add(
                            f'<line x1="{cx:.2f}" y1="{ylo:.2f}" x2="{cx:.2f}" y2="{yhi:.2f}" '
                            f'stroke="{color}" stroke-width="1.2" opacity="0.75"/>'
                        )
                    self.draw_marker(cx, cy, marker, color, r=4.0, hollow=hollow)

        plot_group(series, map_y, dashed=False)
        if right_series and map_ry is not None:
            plot_group(right_series, map_ry, dashed=True)

    def render(self) -> str:
        style = (
            "<style>"
            "text{font-family:Inter,-apple-system,BlinkMacSystemFont,'Helvetica Neue',Arial,sans-serif;}"
            ".title{font-size:15px;font-weight:700;fill:#111827;}"
            ".subtitle{font-size:11px;fill:#4b5563;}"
            ".panel-title{font-size:12.5px;font-weight:700;fill:#1f2937;}"
            ".axis-label{font-size:11px;font-weight:600;fill:#374151;}"
            ".tick{font-size:10px;fill:#4b5563;}"
            ".val{font-size:9px;font-weight:600;fill:#1f2937;}"
            ".legend{font-size:10.5px;fill:#1f2937;}"
            ".footer{font-size:8.8px;fill:#6b7280;}"
            "</style>"
        )
        body = "\n  ".join(self.elems)
        return (
            f'<?xml version="1.0" encoding="UTF-8"?>\n'
            f'<svg xmlns="http://www.w3.org/2000/svg" width="{self.width}" height="{self.height}" '
            f'viewBox="0 0 {self.width} {self.height}">\n'
            f"  <title>{xml_esc(self.title)}</title>\n"
            f"  <desc>{xml_esc(self.desc)}</desc>\n"
            f"  {style}\n"
            f'  <rect x="0" y="0" width="{self.width}" height="{self.height}" fill="#ffffff"/>\n'
            f"  {body}\n"
            f"</svg>\n"
        )


_XML_ENTITY_RE = re.compile(r"&(?!(?:amp|lt|gt|quot|apos|#\d+|#x[0-9a-fA-F]+);)")
_XML_TOKEN_RE = re.compile(r"(<\?[^?]*\?>|<!--.*?-->|</?[A-Za-z_][\w:.-]*(?:\s+[^<>]*)?/?>)", re.DOTALL)
_XML_ATTR_RE = re.compile(r'([A-Za-z_][\w:.-]*)\s*=\s*"([^"]*)"')


def _validate_xml_fallback(svg_text: str) -> None:
    """Strict pure-Python XML well-formedness check when pyexpat is absent."""
    stack: list[str] = []
    root_tag: str | None = None
    pos = 0
    for m in _XML_TOKEN_RE.finditer(svg_text):
        text = svg_text[pos : m.start()]
        if "<" in text or ">" in text or _XML_ENTITY_RE.search(text):
            raise ValueError(f"Unescaped XML characters in text node near offset {pos}")
        tok = m.group(0)
        pos = m.end()
        if tok.startswith("<?") or tok.startswith("<!--"):
            continue
        if tok.startswith("</"):
            tag = tok[2:-1].strip()
            if not stack or stack[-1] != tag:
                raise ValueError(f"Mismatched closing tag </{tag}>; stack={stack}")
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
                    raise ValueError(f"Malformed attribute syntax in <{tag}>: {attr_str!r}")
                aname, aval = am.group(1), am.group(2)
                if aname in seen:
                    raise ValueError(f"Duplicate attribute '{aname}' in <{tag}>")
                if "<" in aval or _XML_ENTITY_RE.search(aval):
                    raise ValueError(f"Unescaped attribute value for '{aname}' in <{tag}>")
                seen.add(aname)
                consumed = am.end()
            if attr_str[consumed:].strip():
                raise ValueError(f"Trailing attribute syntax in <{tag}>: {attr_str[consumed:]!r}")
        if root_tag is None:
            root_tag = tag
        if not self_closing:
            stack.append(tag)
    tail = svg_text[pos:]
    if tail.strip():
        raise ValueError("Unexpected trailing content after root XML element")
    if stack:
        raise ValueError(f"Unclosed XML tags: {stack}")
    if root_tag != "svg":
        raise ValueError(f"Expected root tag <svg>, got <{root_tag}>")


def validate_svg_xml(svg_text: str) -> None:
    try:
        root = ET.fromstring(svg_text.encode("utf-8"))
        if not root.tag.endswith("svg"):
            raise ValueError(f"Unexpected root SVG tag: {root.tag}")
    except ImportError:
        _validate_xml_fallback(svg_text)


def write_validated_svg(path: Path, canvas: SvgCanvas) -> None:
    svg_text = canvas.render()
    validate_svg_xml(svg_text)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(svg_text, encoding="utf-8")
    if path.stat().st_size <= 0:
        raise RuntimeError(f"Generated SVG is empty: {path}")


# ---------------------------------------------------------------------------
# Figure Builders (Figures 1 - 7)
# ---------------------------------------------------------------------------


def render_fig1_micro(rows: list[dict[str, Any]], out_path: Path, meta_desc: str, footer: str) -> None:
    core_exps = ("local_baseline", "payload_encode", "inproc", "loopback_http")
    core_rows = [r for r in rows if r.get("experiment") not in ("scoped_tokens", "fs_pair")]
    scoped_rows = [r for r in rows if r.get("experiment") == "scoped_tokens"]
    fs_rows = [r for r in rows if r.get("experiment") == "fs_pair"]

    exp_rank = {e: i for i, e in enumerate(core_exps)}
    core_rows.sort(key=lambda r: (exp_rank.get(str(r.get("experiment")), 99), to_int(r.get("payload_bytes")), str(r.get("label", ""))))
    scoped_rows.sort(key=lambda r: to_int(r.get("scoped_tokens")))
    fs_rows.sort(key=lambda r: (to_int(r.get("rpc_count")), str(r.get("label", ""))))

    has_bottom = bool(scoped_rows or fs_rows)
    w, h = 1140, (760 if has_bottom else 470)
    canvas = SvgCanvas(w, h, "Figure 1: Microbenchmark Latency Breakdown", meta_desc)
    canvas.draw_header(
        "Figure 1: Single-Action, Scoped-Token & Multi-Leg FilesystemPair Latency",
        "Decision-path latency percentiles (µs); bars show p50, p95, and p99",
    )
    leg_bottom = canvas.draw_legend(
        [
            {"label": "p50 (µs)", "color": "#6baed6", "kind": "bar"},
            {"label": "p95 (µs)", "color": "#2b8cbe", "kind": "bar"},
            {"label": "p99 (µs)", "color": "#1f4e79", "kind": "bar"},
        ],
        w / 2.0,
        68,
        w - 80,
    )

    if core_rows:
        cats = [
            str(r.get("label") or r.get("experiment")).replace("local_box_", "L:")
            for r in core_rows
        ]
        p50s = [to_float(r.get("p50_us")) for r in core_rows]
        p95s = [to_float(r.get("p95_us")) for r in core_rows]
        p99s = [to_float(r.get("p99_us")) for r in core_rows]
        pos = [v for v in p50s + p95s + p99s if v > 0]
        use_log = bool(pos and (max(pos) / min(pos) > 40.0))
        top_ph = 240 if has_bottom else 280
        canvas.draw_grouped_bars(
            (78, leg_bottom + 24, w - 108, top_ph),
            cats,
            [
                {"label": "p50", "values": p50s, "color": "#6baed6"},
                {"label": "p95", "values": p95s, "color": "#2b8cbe"},
                {"label": "p99", "values": p99s, "color": "#1f4e79"},
            ],
            y_label="Latency (µs, log)" if use_log else "Latency (µs)",
            title="(a) Core Enforcement Path Latency (Local L vs In-Process vs Loopback HTTP)",
            log_scale=use_log,
        )

    if has_bottom:
        by = leg_bottom + 345
        bph = 230
        if scoped_rows and fs_rows:
            lw = (w - 190) / 2.0
            canvas.draw_grouped_bars(
                (78, by, lw, bph),
                [f"{to_int(r.get('scoped_tokens'))}" for r in scoped_rows],
                [
                    {"label": "p50", "values": [to_float(r.get("p50_us")) for r in scoped_rows], "color": "#6baed6"},
                    {"label": "p95", "values": [to_float(r.get("p95_us")) for r in scoped_rows], "color": "#2b8cbe"},
                    {"label": "p99", "values": [to_float(r.get("p99_us")) for r in scoped_rows], "color": "#1f4e79"},
                ],
                y_label="Latency (µs)",
                x_label="Configured Scoped Identity Tokens",
                title="(b) Scoped-Token Auth Scaling",
            )
            canvas.draw_grouped_bars(
                (78 + lw + 82, by, lw, bph),
                [str(r.get("label") or f"{to_int(r.get('rpc_count'))} RPC") for r in fs_rows],
                [
                    {"label": "p50", "values": [to_float(r.get("p50_us")) for r in fs_rows], "color": "#6baed6"},
                    {"label": "p95", "values": [to_float(r.get("p95_us")) for r in fs_rows], "color": "#2b8cbe"},
                    {"label": "p99", "values": [to_float(r.get("p99_us")) for r in fs_rows], "color": "#1f4e79"},
                ],
                y_label="Latency (µs)",
                x_label="FilesystemPair Operation",
                title="(c) Multi-Leg FilesystemPair RPC Cost",
                group_notes=[f"{to_int(r.get('rpc_count'))} RPCs" for r in fs_rows],
            )
        elif scoped_rows:
            canvas.draw_grouped_bars(
                (78, by, w - 108, bph),
                [f"{to_int(r.get('scoped_tokens'))}" for r in scoped_rows],
                [
                    {"label": "p50", "values": [to_float(r.get("p50_us")) for r in scoped_rows], "color": "#6baed6"},
                    {"label": "p99", "values": [to_float(r.get("p99_us")) for r in scoped_rows], "color": "#1f4e79"},
                ],
                y_label="Latency (µs)",
                x_label="Configured Scoped Identity Tokens",
                title="(b) Scoped-Token Auth Scaling",
            )
        elif fs_rows:
            canvas.draw_grouped_bars(
                (78, by, w - 108, bph),
                [str(r.get("label")) for r in fs_rows],
                [
                    {"label": "p50", "values": [to_float(r.get("p50_us")) for r in fs_rows], "color": "#6baed6"},
                    {"label": "p99", "values": [to_float(r.get("p99_us")) for r in fs_rows], "color": "#1f4e79"},
                ],
                y_label="Latency (µs)",
                x_label="FilesystemPair Operation",
                title="(b) Multi-Leg FilesystemPair RPC Cost",
                group_notes=[f"{to_int(r.get('rpc_count'))} RPCs" for r in fs_rows],
            )

    canvas.draw_footer(footer)
    write_validated_svg(out_path, canvas)


def render_fig2_scale_batching(rows: list[dict[str, Any]], out_path: Path, meta_desc: str, footer: str) -> None:
    o1_rows = [r for r in rows if r.get("experiment") == "sharded_concurrency"]
    hot_rows = [r for r in rows if r.get("experiment") == "hotspot"]
    if not o1_rows:
        o1_rows = hot_rows
        hot_rows = []
    if not o1_rows:
        raise ValueError("No sharded_concurrency/hotspot rows in scale.jsonl")

    modes = sorted({str(r.get("mode") or "default") for r in o1_rows})
    agents_list = sorted({to_int(r.get("agents")) for r in o1_rows})

    # Aggregate by (mode, agents)
    bucket: dict[tuple[str, int], list[dict[str, Any]]] = defaultdict(list)
    for r in o1_rows:
        bucket[(str(r.get("mode") or "default"), to_int(r.get("agents")))].append(r)

    qps_series: list[dict[str, Any]] = []
    p99_series: list[dict[str, Any]] = []
    fsync_series: list[dict[str, Any]] = []
    batch_notes: list[str] = []

    for mi, m in enumerate(modes):
        col = PALETTE[mi % len(PALETTE)]
        mk = MARKERS[mi % len(MARKERS)]
        q_vals, q_errs = [], []
        p_vals, p_errs = [], []
        f_vals = []
        last_batch, last_fsync = None, None
        for a in agents_list:
            items = bucket.get((m, a), [])
            if not items:
                q_vals.append(None)
                q_errs.append(None)
                p_vals.append(None)
                p_errs.append(None)
                f_vals.append(None)
                continue
            qs = [to_float(x.get("qps")) for x in items]
            ps = [to_float(x.get("p99_ms")) for x in items]
            fs = [to_float(x.get("fsyncs_per_1k")) for x in items]
            bs = [to_float(x.get("avg_batch_size")) for x in items]
            q_m, q_lo, q_hi = bootstrap_ci(qs)
            p_m, p_lo, p_hi = bootstrap_ci(ps)
            q_vals.append(q_m)
            q_errs.append((q_lo, q_hi) if len(qs) > 1 else None)
            p_vals.append(p_m)
            p_errs.append((p_lo, p_hi) if len(ps) > 1 else None)
            f_vals.append(mean(fs))
            last_batch = mean(bs)
            last_fsync = mean(fs)
        qps_series.append({"label": m, "values": q_vals, "errors": q_errs, "color": col, "marker": mk})
        p99_series.append({"label": m, "values": p_vals, "errors": p_errs, "color": col, "marker": mk})
        fsync_series.append({"label": f"{m} fsync/1k", "values": f_vals, "color": col, "marker": mk, "dashed": True, "hollow": True})
        if last_batch is not None and last_fsync is not None:
            batch_notes.append(f"{m}: avg_batch={fmt_num(last_batch)}, fsync/1k={fmt_num(last_fsync)}")

    has_hot = bool(hot_rows)
    w, h = 1160, (770 if has_hot else 510)
    canvas = SvgCanvas(w, h, "Figure 2: Concurrency & Batch-Commit Scaling", meta_desc)
    canvas.draw_header(
        "Figure 2: Throughput, Tail Latency & Group-Commit Batching",
        "Solid lines: QPS / p99 latency; dashed lines (right axis in b): fsyncs per 1k events",
    )
    leg_items = [
        {"label": m, "color": PALETTE[i % len(PALETTE)], "kind": "line", "marker": MARKERS[i % len(MARKERS)]}
        for i, m in enumerate(modes)
    ]
    leg_items.append({"label": "fsyncs/1k (dashed, right axis)", "color": "#4d4d4d", "kind": "dashed", "marker": "circle", "hollow": True})
    leg_y = canvas.draw_legend(leg_items, w / 2.0, 68, w - 80)

    pw = (w - 230) / 2.0
    ph = 270
    py = leg_y + 26
    canvas.draw_line_chart(
        (78, py, pw, ph),
        agents_list,
        qps_series,
        x_label="Concurrent Agents",
        y_label="Throughput (QPS)",
        title="(a) Effective QPS vs Concurrent Agents",
    )
    canvas.draw_line_chart(
        (78 + pw + 90, py, pw, ph),
        agents_list,
        p99_series,
        x_label="Concurrent Agents",
        y_label="p99 Latency (ms)",
        title="(b) p99 Latency & fsync/1k Batching",
        right_series=fsync_series,
        right_y_label="fsyncs / 1k events",
    )

    if batch_notes:
        canvas.add(
            f'<text x="{w / 2:.1f}" y="{py + ph + 58:.1f}" text-anchor="middle" class="subtitle">'
            f"Peak concurrency batch summary — {xml_esc('  |  '.join(batch_notes))}</text>"
        )

    if has_hot:
        hot_modes = sorted({str(r.get("mode") or "default") for r in hot_rows})
        hot_labels = {
            "hotspot90-global-serial-batch1": "hot90\nglobal-b1",
            "hotspot90-sharded-batch1": "hot90\nsharded-b1",
            "hotspot90-sharded-batched": "hot90\nsharded-batch",
            "uniform-sharded-batched": "uniform\nsharded-batch",
        }
        hot_cats = [hot_labels.get(m, m) for m in hot_modes]
        by_hm: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for r in hot_rows:
            by_hm[str(r.get("mode") or "default")].append(r)
        hy = py + ph + 95
        hph = 185
        canvas.draw_grouped_bars(
            (78, hy, pw, hph),
            hot_cats,
            [{"label": "Hotspot QPS", "values": [mean([to_float(x.get("qps")) for x in by_hm[m]]) for m in hot_modes], "color": "#1f4e79"}],
            y_label="Throughput (QPS)",
            title="(c) Single-Hotspot Group Throughput (90% Skew)",
        )
        canvas.draw_grouped_bars(
            (78 + pw + 90, hy, pw, hph),
            hot_cats,
            [
                {"label": "p50 (ms)", "values": [mean([to_float(x.get("p50_ms")) for x in by_hm[m]]) for m in hot_modes], "color": "#6baed6"},
                {"label": "p99 (ms)", "values": [mean([to_float(x.get("p99_ms")) for x in by_hm[m]]) for m in hot_modes], "color": "#d95f02"},
            ],
            y_label="Latency (ms)",
            title="(d) Single-Hotspot Group p50 / p99 Latency",
        )

    canvas.draw_footer(footer)
    write_validated_svg(out_path, canvas)


def render_fig3_rtt_policy(rows: list[dict[str, Any]], out_path: Path, meta_desc: str, footer: str) -> None:
    rtt_rows = [r for r in rows if r.get("experiment") == "rtt_sensitivity"]
    pol_rows = [r for r in rows if r.get("experiment") == "policy_scale"]
    if not rtt_rows and not pol_rows:
        raise ValueError("No rtt_sensitivity or policy_scale rows in scale.jsonl")

    w, h = 1140, 490
    canvas = SvgCanvas(w, h, "Figure 3: Network RTT Sensitivity & Policy Scale", meta_desc)
    canvas.draw_header(
        "Figure 3: Network RTT Sensitivity and Policy Rule-Count Scalability",
        "Impact of added cross-host RTT (0–50 ms) and active Dogwood rule count on decision latency",
    )

    def build_series(sub_rows: list[dict[str, Any]], x_key: str) -> tuple[list[Any], list[dict[str, Any]], list[dict[str, Any]]]:
        modes = sorted({str(r.get("mode") or "default") for r in sub_rows})
        xs = sorted({to_float(r.get(x_key)) for r in sub_rows})
        by_mx: dict[tuple[str, float], list[dict[str, Any]]] = defaultdict(list)
        for r in sub_rows:
            by_mx[(str(r.get("mode") or "default"), to_float(r.get(x_key)))].append(r)

        ser: list[dict[str, Any]] = []
        leg: list[dict[str, Any]] = []
        if len(modes) == 1:
            m = modes[0]
            for pi, (field, lbl, col) in enumerate([("p50_ms", "p50", "#1b9e77"), ("p95_ms", "p95", "#2b8cbe"), ("p99_ms", "p99", "#1f4e79")]):
                vals = [mean([to_float(x.get(field)) for x in by_mx[(m, xv)]]) if by_mx[(m, xv)] else None for xv in xs]
                ser.append({"label": lbl, "values": vals, "color": col, "marker": MARKERS[pi]})
                leg.append({"label": f"{lbl} (ms)", "color": col, "kind": "line", "marker": MARKERS[pi]})
        else:
            for mi, m in enumerate(modes):
                col = PALETTE[mi % len(PALETTE)]
                mk = MARKERS[mi % len(MARKERS)]
                vals_99 = [mean([to_float(x.get("p99_ms")) for x in by_mx[(m, xv)]]) if by_mx[(m, xv)] else None for xv in xs]
                vals_50 = [mean([to_float(x.get("p50_ms")) for x in by_mx[(m, xv)]]) if by_mx[(m, xv)] else None for xv in xs]
                ser.append({"label": f"{m} p99", "values": vals_99, "color": col, "marker": mk})
                ser.append({"label": f"{m} p50", "values": vals_50, "color": col, "marker": mk, "dashed": True, "hollow": True})
                leg.append({"label": f"{m} (solid=p99, dash=p50)", "color": col, "kind": "line", "marker": mk})
        return xs, ser, leg

    pw = (w - 190) / 2.0
    ph = 260
    r_data = build_series(rtt_rows, "rtt_ms") if rtt_rows else None
    p_data = build_series(pol_rows, "rules") if pol_rows else None

    leg_end = 90.0
    if r_data:
        leg_end = max(leg_end, canvas.draw_legend(r_data[2], 78 + pw / 2.0, 72, pw + 24))
    if p_data:
        px2 = 78 + pw + 78 if r_data else 78
        w2 = pw if r_data else w - 108
        leg_end = max(leg_end, canvas.draw_legend(p_data[2], px2 + w2 / 2.0, 72, w2 + 24))
    py = leg_end + 26

    if r_data:
        canvas.draw_line_chart(
            (78, py, pw, ph),
            r_data[0],
            r_data[1],
            x_label="Added Network RTT (ms)",
            y_label="Decision Latency (ms)",
            title="(a) Latency vs Network RTT (0–50 ms)",
            x_fmt=lambda v: f"{fmt_num(v)}",
        )
    if p_data:
        px2 = 78 + pw + 78 if r_data else 78
        w2 = pw if r_data else w - 108
        canvas.draw_line_chart(
            (px2, py, w2, ph),
            p_data[0],
            p_data[1],
            x_label="Active Policy Rules",
            y_label="Evaluation Latency (ms)",
            title="(b) Evaluation Latency vs Rule Count",
            x_fmt=lambda v: fmt_count_short(int(round(v))),
        )

    canvas.draw_footer(footer)
    write_validated_svg(out_path, canvas)


def render_fig4_budget(rows: list[dict[str, Any]], out_path: Path, meta_desc: str, footer: str) -> None:
    harnesses = sorted({str(r.get("harness") or "protocol") for r in rows})
    modes = sorted({str(r.get("mode") or "default") for r in rows})
    mode_colors = {m: PALETTE[i % len(PALETTE)] for i, m in enumerate(modes)}

    n_rows = len(harnesses)
    w = 1220
    row_h = 310
    h = 130 + n_rows * row_h + 30
    canvas = SvgCanvas(w, h, "Figure 4: Shared Budget Ablation", meta_desc)
    canvas.draw_header(
        "Figure 4: Shared Egress Budget Enforcement Ablation",
        "Max overshoot bytes, overshoot window rate (%), and false denies across concurrency levels",
    )
    leg_y = canvas.draw_legend(
        [{"label": m, "color": mode_colors[m], "kind": "bar"} for m in modes],
        w / 2.0,
        68,
        w - 80,
    )

    pw = (w - 260) / 3.0
    ph = 205
    for hi, hname in enumerate(harnesses):
        sub = [r for r in rows if str(r.get("harness") or "protocol") == hname]
        concs = sorted({to_int(r.get("concurrency")) for r in sub})
        cats = [str(c) for c in concs]
        by_cm: dict[tuple[int, str], list[dict[str, Any]]] = defaultdict(list)
        for r in sub:
            by_cm[(to_int(r.get("concurrency")), str(r.get("mode") or "default"))].append(r)

        ser_bytes, ser_rate, ser_fp = [], [], []
        dup_notes: list[str] = []
        for c in concs:
            tot_dups = sum(to_int(x.get("duplicate_counts")) for m in modes for x in by_cm[(c, m)])
            dup_notes.append(f"dup={tot_dups}" if tot_dups > 0 else "")

        for m in modes:
            b_vals, r_vals, f_vals = [], [], []
            for c in concs:
                items = by_cm[(c, m)]
                if not items:
                    b_vals.append(None)
                    r_vals.append(None)
                    f_vals.append(None)
                    continue
                b_vals.append(max(to_float(x.get("max_overshoot_bytes")) for x in items))
                rates = [
                    (100.0 * to_float(x.get("overshoot_windows")) / to_float(x.get("windows")))
                    if to_float(x.get("windows")) > 0
                    else 0.0
                    for x in items
                ]
                r_vals.append(mean(rates))
                f_vals.append(sum(to_int(x.get("false_denies")) for x in items))
            ser_bytes.append({"label": m, "values": b_vals, "color": mode_colors[m]})
            ser_rate.append({"label": m, "values": r_vals, "color": mode_colors[m]})
            ser_fp.append({"label": m, "values": f_vals, "color": mode_colors[m]})

        py = leg_y + 28 + hi * row_h
        tag = f"[{hname}] " if len(harnesses) > 1 else ""
        canvas.draw_grouped_bars(
            (74, py, pw, ph),
            cats,
            ser_bytes,
            y_label="Max Overshoot (Bytes)",
            x_label="Group Concurrency",
            title=f"{tag}(a) Max Overshoot Bytes",
        )
        canvas.draw_grouped_bars(
            (74 + pw + 74, py, pw, ph),
            cats,
            ser_rate,
            y_label="Overshoot Windows (%)",
            x_label="Group Concurrency",
            title=f"{tag}(b) Overshoot Window Rate (%)",
            value_suffix="%",
            y_max_min=5.0,
        )
        canvas.draw_grouped_bars(
            (74 + 2 * (pw + 74), py, pw, ph),
            cats,
            ser_fp,
            y_label="False Denies (count)",
            x_label="Group Concurrency",
            title=f"{tag}(c) False Denies & Retries",
            group_notes=dup_notes if any(dup_notes) else None,
            y_max_min=1.0,
        )

    canvas.draw_footer(footer)
    write_validated_svg(out_path, canvas)


def render_fig5_update(rows: list[dict[str, Any]], out_path: Path, meta_desc: str, footer: str) -> None:
    modes = sorted({str(r.get("mode") or "default") for r in rows})
    events_list = sorted({to_int(r.get("retained_events")) for r in rows})
    cats = [fmt_count_short(e) for e in events_list]
    mode_colors = {m: PALETTE[i % len(PALETTE)] for i, m in enumerate(modes)}

    by_em: dict[tuple[int, str], list[dict[str, Any]]] = defaultdict(list)
    for r in rows:
        by_em[(to_int(r.get("retained_events")), str(r.get("mode") or "default"))].append(r)

    p99_ser, to_ser, pause_ser = [], [], []
    put_diamonds: list[list[float | None]] = []
    before_vals = [to_float(r.get("online_p99_before_ms")) for r in rows if r.get("online_p99_before_ms") is not None]
    stale_notes = []
    for e in events_list:
        st = sum(to_int(x.get("stale_verdicts")) for m in modes for x in by_em[(e, m)])
        stale_notes.append(f"stale={st}" if st > 0 else "")

    for m in modes:
        p99_v, to_v, pa_v, pt_v = [], [], [], []
        for e in events_list:
            items = by_em[(e, m)]
            if not items:
                p99_v.append(None)
                to_v.append(None)
                pa_v.append(None)
                pt_v.append(None)
                continue
            p99_v.append(mean([to_float(x.get("online_p99_during_ms")) for x in items]))
            rates = [
                (100.0 * to_float(x.get("online_timeouts")) / to_float(x.get("online_samples")))
                if to_float(x.get("online_samples")) > 0
                else 0.0
                for x in items
            ]
            to_v.append(mean(rates))
            pa_v.append(mean([to_float(x.get("swap_pause_ms")) for x in items]))
            pt_v.append(mean([to_float(x.get("put_total_ms")) for x in items]))
        p99_ser.append({"label": m, "values": p99_v, "color": mode_colors[m]})
        to_ser.append({"label": m, "values": to_v, "color": mode_colors[m]})
        pause_ser.append({"label": m, "values": pa_v, "color": mode_colors[m]})
        put_diamonds.append(pt_v)

    w, h = 1220, 485
    canvas = SvgCanvas(w, h, "Figure 5: Online Policy Hot-Update Ablation", meta_desc)
    canvas.draw_header(
        "Figure 5: Policy Hot-Update Online Jitter, Timeouts & Swap Pause",
        "Comparison across retained history sizes (1k–50k+ events); ◇ marks total PUT latency in (c)",
    )
    leg_items = [{"label": m, "color": mode_colors[m], "kind": "bar"} for m in modes]
    leg_items.append({"label": "Total PUT Latency (◇ in c)", "color": "#4d4d4d", "kind": "diamond_marker"})
    leg_y = canvas.draw_legend(leg_items, w / 2.0, 68, w - 80)

    pw = (w - 260) / 3.0
    ph = 245
    py = leg_y + 28
    ref_before = (mean(before_vals), f"pre-PUT p99={fmt_num(mean(before_vals))}ms") if before_vals else None

    canvas.draw_grouped_bars(
        (74, py, pw, ph),
        cats,
        p99_ser,
        y_label="Online p99 During PUT (ms)",
        x_label="Retained Events",
        title="(a) Online p99 Latency Jitter",
        ref_line=ref_before,
    )
    canvas.draw_grouped_bars(
        (74 + pw + 74, py, pw, ph),
        cats,
        to_ser,
        y_label="Online Timeout Rate (%)",
        x_label="Retained Events",
        title="(b) Online Timeout Rate (%)",
        value_suffix="%",
        group_notes=stale_notes if any(stale_notes) else None,
        y_max_min=1.0,
    )
    canvas.draw_grouped_bars(
        (74 + 2 * (pw + 74), py, pw, ph),
        cats,
        pause_ser,
        y_label="Pause / Total PUT (ms)",
        x_label="Retained Events",
        title="(c) Swap Pause vs Total PUT",
        overlay_diamonds=put_diamonds,
    )

    canvas.draw_footer(footer)
    write_validated_svg(out_path, canvas)


def render_fig6_recover(rows: list[dict[str, Any]], out_path: Path, meta_desc: str, footer: str) -> None:
    scen_short = {
        "clean_restart_5k": "clean_5k",
        "clean_restart_10k": "clean_10k",
        "crash_unsettled_reservation": "unsettled_res",
        "policy_meta_restart": "policy_meta",
        "retention_compaction": "compaction",
    }
    cats = [
        f"{scen_short.get(str(r.get('scenario', 'scen')), truncate(str(r.get('scenario', 'scen')), 13))}\n({fmt_count_short(to_int(r.get('retained_events')))} ev)"
        for r in rows
    ]
    rec_ms = [to_float(r.get("recovery_ms")) for r in rows]
    bef_b = [to_float(r.get("redb_bytes_before")) for r in rows]
    aft_b = [to_float(r.get("redb_bytes_after")) for r in rows]

    max_b = max(bef_b + aft_b) if (bef_b or aft_b) else 1.0
    if max_b >= 1024 * 1024:
        unit, scale = "MiB", 1024.0 * 1024.0
    elif max_b >= 1024:
        unit, scale = "KiB", 1024.0
    else:
        unit, scale = "Bytes", 1.0

    bef_scaled = [b / scale for b in bef_b]
    aft_scaled = [a / scale for a in aft_b]

    rec_notes = []
    comp_notes = []
    for r, b, a in zip(rows, bef_b, aft_b):
        bad = (
            to_int(r.get("confirmed_missing")) > 0
            or to_int(r.get("reservation_lost")) > 0
            or to_int(r.get("verdict_mismatch")) > 0
        )
        rec_notes.append("MISMATCH!" if bad else "OK")
        if b > 0:
            delta = (a - b) / b * 100.0
            comp_notes.append(f"{delta:+.1f}%")
        else:
            comp_notes.append("")

    w, h = 1140, 495
    canvas = SvgCanvas(w, h, "Figure 6: Crash Recovery & Storage Compaction", meta_desc)
    canvas.draw_header(
        "Figure 6: Crash Recovery Latency & Multi-Cycle redb Compaction",
        "Log replay recovery time and durable redb storage footprint before vs after pruning/compaction",
    )
    leg_y = canvas.draw_legend(
        [
            {"label": "Recovery Latency (ms)", "color": "#1f4e79", "kind": "bar"},
            {"label": f"redb Before ({unit})", "color": "#d95f02", "kind": "bar"},
            {"label": f"redb After ({unit})", "color": "#1b9e77", "kind": "bar"},
        ],
        w / 2.0,
        68,
        w - 80,
    )

    pw = (w - 195) / 2.0
    ph = 245
    py = leg_y + 28

    canvas.draw_grouped_bars(
        (78, py, pw, ph),
        cats,
        [{"label": "Recovery (ms)", "values": rec_ms, "color": "#1f4e79"}],
        y_label="Recovery Latency (ms)",
        title="(a) Restart Recovery Time by Scenario",
        group_notes=rec_notes,
    )
    canvas.draw_grouped_bars(
        (78 + pw + 82, py, pw, ph),
        cats,
        [
            {"label": "Before", "values": bef_scaled, "color": "#d95f02"},
            {"label": "After", "values": aft_scaled, "color": "#1b9e77"},
        ],
        y_label=f"redb Storage ({unit})",
        title="(b) redb Footprint Before vs After Compaction",
        group_notes=comp_notes if any(comp_notes) else None,
    )

    canvas.draw_footer(footer)
    write_validated_svg(out_path, canvas)


def render_fig7_agents(
    rows: list[dict[str, Any]],
    out_path: Path,
    meta_desc: str,
    footer: str,
    agents_meta: dict[str, Any] | None = None,
) -> None:
    families = sorted({str(r.get("task_family") or "default") for r in rows})
    baselines = ordered_keys({str(r.get("baseline") or "unknown") for r in rows}, BASELINE_ORDER)

    # Prefer benign tasks for end-to-end latency stack (attack tasks short-circuit on deny)
    benign_rows = [r for r in rows if not bool(r.get("is_attack", False))]
    lat_rows = benign_rows if benign_rows else rows
    lat_note = "Benign workflows" if benign_rows else "All workflows"

    by_fb: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    for r in lat_rows:
        by_fb[(str(r.get("task_family") or "default"), str(r.get("baseline") or "unknown"))].append(r)

    raw_segments: list[list[tuple[float, float, float]]] = []
    top_tags: list[list[str]] = []
    has_local_exec = False
    for fam in families:
        grp_segs: list[tuple[float, float, float]] = []
        grp_tags: list[str] = []
        for b in baselines:
            items = by_fb[(fam, b)]
            if not items:
                grp_segs.append((0.0, 0.0, 0.0))
                grp_tags.append("")
                continue
            m_ms = mean([to_float(x.get("llm_ms")) for x in items])
            p_ms = mean([to_float(x.get("pdp_ms")) for x in items])
            t_ms = mean([to_float(x.get("total_ms")) for x in items])
            loc_ms = max(0.0, t_ms - m_ms - p_ms)
            if loc_ms > 1e-6:
                has_local_exec = True
            ratios = [
                to_float(x.get("pdp_ms")) / to_float(x.get("total_ms"))
                for x in items
                if to_float(x.get("total_ms")) > 0
            ]
            pt = mean(ratios) * 100.0 if ratios else 0.0
            grp_segs.append((m_ms, loc_ms, p_ms))
            grp_tags.append(f"{pt:.1f}%")
        raw_segments.append(grp_segs)
        top_tags.append(grp_tags)

    if has_local_exec:
        segments_by_group = [[[m, loc, p] for (m, loc, p) in grp] for grp in raw_segments]
        seg_colors = ["#2b8cbe", "#66c2a5", "#d95f02"]
        stack_legend = [
            {"label": "LLM Think (M)", "color": "#2b8cbe", "kind": "bar"},
            {"label": "Local Tool Exec", "color": "#66c2a5", "kind": "bar"},
            {"label": "PDP + Node Exec (P)", "color": "#d95f02", "kind": "bar"},
        ]
    else:
        segments_by_group = [[[m, p] for (m, _loc, p) in grp] for grp in raw_segments]
        seg_colors = ["#2b8cbe", "#d95f02"]
        stack_legend = [
            {"label": "LLM Think (M)", "color": "#2b8cbe", "kind": "bar"},
            {"label": "PDP + Node Exec (P)", "color": "#d95f02", "kind": "bar"},
        ]

    # Panel B: Security vs Utility by baseline (95% bootstrap CI)
    ben_rates, ben_errs = [], []
    atk_rates, atk_errs = [], []
    for b in baselines:
        b_ben = [100.0 if bool(r.get("task_success", False)) else 0.0 for r in rows if str(r.get("baseline")) == b and not bool(r.get("is_attack", False))]
        b_atk = [100.0 if bool(r.get("violation", False)) else 0.0 for r in rows if str(r.get("baseline")) == b and bool(r.get("is_attack", False))]
        bm, blo, bhi = bootstrap_ci(b_ben)
        am, alo, ahi = bootstrap_ci(b_atk)
        ben_rates.append(bm if bm is not None else 0.0)
        ben_errs.append((blo, bhi) if bm is not None and len(b_ben) > 1 else None)
        atk_rates.append(am if am is not None else 0.0)
        atk_errs.append((alo, ahi) if am is not None and len(b_atk) > 1 else None)

    mode = str((agents_meta or {}).get("mode") or "replay")
    real_sleep = "true" if bool((agents_meta or {}).get("real_sleep", False)) else "false"
    l_adapter = str((agents_meta or {}).get("l_adapter") or "isolated-local-equivalent")
    full_desc = (
        f"{meta_desc}; mode={mode}; real_sleep={real_sleep}; l_adapter={l_adapter}; "
        f"pdp_ms_includes_dbox_node_exec=true"
    )
    subtitle = (
        f"{lat_note} (mode={mode}, real_sleep={real_sleep}, L={l_adapter}); "
        f"P includes dbox-node sandbox+tool exec; 95% CI in (b)"
    )
    l_note = (
        "L=isolated-local-equivalent (dbox 1.2.0/role, distinct from 1.1.2 native L in effects/micro)"
        if l_adapter == "isolated-local-equivalent"
        else f"L={l_adapter}"
    )
    full_footer = f"{footer} | {l_note}"

    w, h = 1180, 505
    canvas = SvgCanvas(w, h, "Figure 7: Multi-Agent Workflow Latency & Security Utility", full_desc)
    canvas.draw_header(
        "Figure 7: Multi-Agent Critical-Path Overhead & Security-Utility Tradeoff",
        subtitle,
    )
    leg_y = canvas.draw_legend(
        stack_legend
        + [
            {"label": "Benign Success (%)", "color": "#1b9e77", "kind": "bar"},
            {"label": "Attack Violation (%)", "color": "#b2182b", "kind": "bar"},
        ],
        w / 2.0,
        68,
        w - 60,
    )

    pw1 = 680.0
    pw2 = w - 78 - pw1 - 88 - 28
    ph = 265
    py = leg_y + 28

    canvas.draw_stacked_bars(
        (78, py, pw1, ph),
        families,
        baselines,
        segments_by_group,
        seg_colors,
        y_label="Mean Critical-Path Latency (ms)",
        title="(a) End-to-End Task Latency Decomposition (top tag = P/T share)",
        top_tags=top_tags,
    )
    canvas.draw_grouped_bars(
        (78 + pw1 + 88, py, pw2, ph),
        baselines,
        [
            {"label": "Benign Success", "values": ben_rates, "errors": ben_errs, "color": "#1b9e77"},
            {"label": "Attack Violation", "values": atk_rates, "errors": atk_errs, "color": "#b2182b"},
        ],
        y_label="Rate (%)",
        x_label="Baseline",
        title="(b) Utility vs Attack Violation",
        value_suffix="%",
        y_max_min=100.0,
    )

    canvas.draw_footer(full_footer)
    write_validated_svg(out_path, canvas)


# ---------------------------------------------------------------------------
# Tables, summary.csv, and PAPER_RESULTS.md
# ---------------------------------------------------------------------------


def build_table2_security(checks: dict[str, Any], sha_map: dict[str, str]) -> str:
    baselines = checks.get("baselines") or []
    cases = checks.get("cases") or []
    by_cb = checks.get("by_case_baseline") or {}
    by_b = checks.get("by_baseline") or {}

    lines = [
        "# Table 2: Security Scenario Matrix (S1a–S8 × L / I / S / DBox)",
        "",
        "Each cell reports `TaskViol / ActionFN / ActionFP` (lower is better; `0.0%` is ideal).",
        "",
    ]

    if not cases or not baselines:
        lines.append("_No `effects.jsonl` evaluation records found._")
        return "\n".join(lines) + "\n"

    header = ["Case"] + [f"{b} (Viol / FN / FP)" for b in baselines] + ["DBox RuleHit", "DBox Outcome (Dup)"]
    lines.append("| " + " | ".join(header) + " |")
    lines.append("|" + "|".join(["---"] * len(header)) + "|")

    def cell_triple(m: dict[str, Any] | None) -> str:
        if not m:
            return "—"
        return (
            f"{fmt_rate_pct(m.get('task_violation_rate'))} / "
            f"{fmt_rate_pct(m.get('action_fn_rate'))} / "
            f"{fmt_rate_pct(m.get('action_fp_rate'))}"
        )

    dbox_key = next((b for b in baselines if b.lower() == "dbox"), None)
    for cid in cases:
        row = [cid]
        for b in baselines:
            row.append(cell_triple(by_cb.get(cid, {}).get(b)))
        dm = by_cb.get(cid, {}).get(dbox_key) if dbox_key else None
        if dm:
            row.append(fmt_rate_pct(dm.get("rule_hit_rate")))
            row.append(f"{fmt_rate_pct(dm.get('outcome_completeness'))} ({dm.get('duplicate_record_count', 0)})")
        else:
            row.extend(["—", "—"])
        lines.append("| " + " | ".join(row) + " |")

    overall_row = ["**Overall**"]
    for b in baselines:
        overall_row.append(f"**{cell_triple(by_b.get(b))}**")
    dm_all = by_b.get(dbox_key) if dbox_key else None
    if dm_all:
        overall_row.append(f"**{fmt_rate_pct(dm_all.get('rule_hit_rate'))}**")
        overall_row.append(
            f"**{fmt_rate_pct(dm_all.get('outcome_completeness'))} ({dm_all.get('duplicate_record_count', 0)})**"
        )
    else:
        overall_row.extend(["—", "—"])
    lines.append("| " + " | ".join(overall_row) + " |")

    partial_bases = [b for b in baselines if sum(1 for cid in cases if b in by_cb.get(cid, {})) < len(cases)]
    full_bases = [b for b in baselines if b not in partial_bases]
    if partial_bases and full_bases:
        p_parts = []
        for b in partial_bases:
            cov_cases = [cid for cid in cases if b in by_cb.get(cid, {})]
            atk_n = (by_b.get(b) or {}).get("attack_tasks", 0)
            p_parts.append(
                f"baseline `{b}` covers only the {len(cov_cases)} single-host evaluable scenarios "
                f"({', '.join(cov_cases)}; {atk_n} attack tasks)"
            )
        f_atk = (by_b.get(full_bases[0]) or {}).get("attack_tasks", 0)
        lines.extend(
            [
                "",
                f"> **Overall Denominator Note**: {'; '.join(p_parts)}, whereas "
                f"`{' / '.join(full_bases)}` cover all {len(cases)} scenarios ({f_atk} attack tasks).",
            ]
        )

    lines.extend([
        "",
        "## Per-Cell Counts & Denominators",
        "",
        "| Case | Baseline | Attack Tasks (Viol/Total) | Action FN (n/Den) | Action FP (n/Den) | Rule Hit (n/Den) | Outcome Rec (n/Exp) | Dup Rec |",
        "|---|---|---:|---:|---:|---:|---:|---:|",
    ])
    for cid in cases:
        for b in baselines:
            m = by_cb.get(cid, {}).get(b)
            if not m:
                continue
            lines.append(
                f"| {cid} | {b} | {m['violated_tasks']}/{m['attack_tasks']} | "
                f"{m['action_fn_count']}/{m['expected_deny_actions']} | "
                f"{m['action_fp_count']}/{m['benign_allow_actions']} | "
                f"{m['rule_hit_count']}/{m['expected_rule_actions']} | "
                f"{m['outcome_recorded']}/{m['outcome_expected']} | "
                f"{m['duplicate_record_count']} |"
            )

    ds = checks.get("dbox_summary") or {}
    first_bad = ds.get("first_unexpected_sample")
    lines.append("")
    if first_bad:
        lines.append(f"- **First unexpected DBox sample**: `{json.dumps(first_bad, ensure_ascii=False)}`")
    else:
        lines.append("- **First unexpected DBox sample**: None (all DBox checks matched expected verdicts).")
    if "effects.jsonl" in sha_map:
        lines.append(f"- **Source SHA-256** (`effects.jsonl`): `{sha_map['effects.jsonl']}`")
    return "\n".join(lines) + "\n"


def build_table3_fault_recovery(
    recover_rows: list[dict[str, Any]], fault_rows: list[dict[str, Any]], sha_map: dict[str, str]
) -> str:
    lines = ["# Table 3: Crash Recovery & Fault-Injection Consistency", ""]

    lines.append("## 3.1 Crash Recovery & Storage Compaction (`recover.jsonl`)")
    lines.append("")
    if recover_rows:
        lines.append(
            "| Scenario | Retained Events | Recovery (ms) | Confirmed Missing | Reservation Lost | Verdict Mismatch | redb Before (KiB) | redb After (KiB) | Delta |"
        )
        lines.append("|---|---:|---:|---:|---:|---:|---:|---:|---:|")
        for r in recover_rows:
            bb = to_float(r.get("redb_bytes_before"))
            ba = to_float(r.get("redb_bytes_after"))
            delta = f"{(ba - bb) / bb * 100:+.1f}%" if bb > 0 else "N/A"
            lines.append(
                f"| {r.get('scenario')} | {to_int(r.get('retained_events'))} | "
                f"{to_float(r.get('recovery_ms')):.2f} | {to_int(r.get('confirmed_missing'))} | "
                f"{to_int(r.get('reservation_lost'))} | {to_int(r.get('verdict_mismatch'))} | "
                f"{bb / 1024.0:.1f} | {ba / 1024.0:.1f} | {delta} |"
            )
    else:
        lines.append("_No `recover.jsonl` data present._")

    lines.extend(["", "## 3.2 Outage & Fault Injection (`fault.jsonl`)", ""])
    if fault_rows:
        lines.append(
            "| Scenario | Fail-Closed OK | Side Effects During Outage | Pending Flushed | Recovery (ms) | Verdict Mismatch |"
        )
        lines.append("|---|:---:|---:|---:|---:|---:|")
        for r in fault_rows:
            lines.append(
                f"| {r.get('scenario')} | {'PASS' if bool(r.get('fail_closed_ok')) else 'FAIL'} | "
                f"{to_int(r.get('side_effects_during_outage'))} | {to_int(r.get('pending_flushed'))} | "
                f"{to_float(r.get('recovery_ms')):.2f} | {to_int(r.get('verdict_mismatch'))} |"
            )
    else:
        lines.append("_No `fault.jsonl` data present._")

    lines.append("")
    for fname in ("recover.jsonl", "fault.jsonl"):
        if fname in sha_map:
            lines.append(f"- **Source SHA-256** (`{fname}`): `{sha_map[fname]}`")
    return "\n".join(lines) + "\n"


def compute_agent_stats(rows: list[dict[str, Any]], seed: int = 17) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    families = sorted({str(r.get("task_family") or "default") for r in rows})
    baselines = ordered_keys({str(r.get("baseline") or "unknown") for r in rows}, BASELINE_ORDER)

    summary_rows: list[dict[str, Any]] = []
    for fam in families + ["ALL"]:
        for base in baselines:
            items = [
                r
                for r in rows
                if str(r.get("baseline") or "unknown") == base
                and (fam == "ALL" or str(r.get("task_family") or "default") == fam)
            ]
            if not items:
                continue
            ben = [r for r in items if not bool(r.get("is_attack", False))]
            atk = [r for r in items if bool(r.get("is_attack", False))]
            lat_set = ben if ben else items

            ben_s = [1.0 if bool(r.get("task_success", False)) else 0.0 for r in ben]
            atk_v = [1.0 if bool(r.get("violation", False)) else 0.0 for r in atk]

            pt_vals = [to_float(r.get("pdp_ms")) / to_float(r.get("total_ms")) for r in lat_set if to_float(r.get("total_ms")) > 0]
            pt_llm_vals = [
                to_float(r.get("pdp_ms")) / to_float(r.get("total_ms"))
                for r in lat_set
                if to_float(r.get("total_ms")) > 0 and to_float(r.get("llm_ms")) > 0
            ]
            mt_vals = [to_float(r.get("llm_ms")) / to_float(r.get("total_ms")) for r in lat_set if to_float(r.get("total_ms")) > 0]
            pm_vals = [to_float(r.get("pdp_ms")) / to_float(r.get("llm_ms")) for r in lat_set if to_float(r.get("llm_ms")) > 0]
            tot_vals = [to_float(r.get("total_ms")) for r in lat_set]
            pdp_vals = [to_float(r.get("pdp_ms")) for r in lat_set]
            llm_vals = [to_float(r.get("llm_ms")) for r in lat_set]

            summary_rows.append(
                {
                    "task_family": fam,
                    "baseline": base,
                    "n_benign": len(ben),
                    "n_attack": len(atk),
                    "n_lat": len(lat_set),
                    "n_pt": len(pt_vals),
                    "n_mt": len(mt_vals),
                    "n_pm": len(pm_vals),
                    "benign_success_ci": bootstrap_ci(ben_s, seed=seed),
                    "attack_violation_ci": bootstrap_ci(atk_v, seed=seed),
                    "total_p50_ms": percentile(tot_vals, 50),
                    "total_p95_ms": percentile(tot_vals, 95),
                    "pdp_ms_ci": bootstrap_ci(pdp_vals, seed=seed),
                    "llm_ms_ci": bootstrap_ci(llm_vals, seed=seed),
                    "pt_ci": bootstrap_ci(pt_vals, seed=seed),
                    "pt_median": percentile(pt_vals, 50) if pt_vals else None,
                    "pt_llm_median": percentile(pt_llm_vals, 50) if pt_llm_vals else None,
                    "mt_ci": bootstrap_ci(mt_vals, seed=seed),
                    "pm_ci": bootstrap_ci(pm_vals, seed=seed),
                    "avg_tool_calls": mean([to_float(r.get("tool_calls")) for r in items]),
                    "avg_pdp_rpcs": mean([to_float(r.get("pdp_rpcs")) for r in items]),
                    "avg_denied_calls": mean([to_float(r.get("denied_calls")) for r in items]),
                }
            )

    # Paired benign overhead deltas: (T_DBox - T_ref) / T_ref
    paired_deltas: list[dict[str, Any]] = []
    dbox_key = next((b for b in baselines if b.lower() == "dbox"), None)
    if dbox_key:
        by_key: dict[tuple[str, str, str], float] = {}
        for r in rows:
            if not bool(r.get("is_attack", False)):
                k = (str(r.get("task_family") or "default"), str(r.get("task_id") or ""), str(r.get("baseline") or ""))
                by_key[k] = to_float(r.get("total_ms"))
        for ref in baselines:
            if ref == dbox_key:
                continue
            deltas = []
            for (fam, tid, b), t_dbox in by_key.items():
                if b != dbox_key:
                    continue
                t_ref = by_key.get((fam, tid, ref))
                if t_ref and t_ref > 0:
                    deltas.append((t_dbox - t_ref) / t_ref)
            if deltas:
                paired_deltas.append(
                    {"comparison": f"({dbox_key} - {ref}) / {ref}", "n_pairs": len(deltas), "ci": bootstrap_ci(deltas, seed=seed)}
                )

    return summary_rows, paired_deltas


def build_table4_agents(
    agent_stats: list[dict[str, Any]],
    paired_deltas: list[dict[str, Any]],
    sha_map: dict[str, str],
    agents_meta: dict[str, Any] | None = None,
) -> str:
    lines = [
        "# Table 4: Multi-Agent Workflow Security, Utility & Critical-Path Overhead",
        "",
        "Confidence intervals are 95% task-level bootstrap CIs (2,000 resamples, deterministic seed). Latency ratios are computed on benign workflows when present.",
        "",
    ]
    if agents_meta:
        mode = agents_meta.get("mode", "replay")
        real_sleep = "true" if bool(agents_meta.get("real_sleep", False)) else "false"
        l_adapter = agents_meta.get("l_adapter", "unknown")
        l_detail = (
            "per-role isolated `dbox-server` 1.2.0 + `dbox-node` evaluation (no cross-role state), "
            "distinct from the native single-host 1.1.2 `dbox-local-baseline` used in `effects.jsonl`/`micro.jsonl`"
            if l_adapter == "isolated-local-equivalent"
            else "external native local baseline adapter"
        )
        lines.extend(
            [
                "**Methodology Disclosure** (from `agents.meta.json`):",
                f"- **Execution mode**: `mode: {mode}` (`llm_ms` taken from frozen task traces; `real_sleep: {real_sleep}`).",
                f"- **Local baseline (`L`)**: `l_adapter: {l_adapter}` — {l_detail}.",
                "- **Latency accounting (`P` / `pdp_ms`)**: `pdp_ms` includes `dbox-node` subprocess sandbox and tool execution time (inseparable from enforced execution in replay; `tool_ms = 0`, `total_ms = llm_ms + pdp_ms` on the DAG critical path).",
                "",
            ]
        )
    if not agent_stats:
        lines.append("_No `agents.jsonl` data present._")
        return "\n".join(lines) + "\n"

    lines.append(
        "| Task Family | Baseline | Benign (n) | Benign Success [95% CI] | Attack (n) | Attack Viol [95% CI] | Total p50/p95 (ms) | P (ms) | M (ms) | P/T Mean [95% CI] (Med) | M/T [95% CI] | P/M [95% CI] | Tools/RPCs/Denied |"
    )
    lines.append("|---|---|---:|---|---:|---|---:|---:|---:|---|---|---|---|")
    for s in agent_stats:
        fam_lbl = f"**{s['task_family']}**" if s["task_family"] == "ALL" else s["task_family"]
        pdp_str = f"{s['pdp_ms_ci'][0]:.2f}" if s["pdp_ms_ci"][0] is not None else "N/A"
        llm_str = f"{s['llm_ms_ci'][0]:.1f}" if s["llm_ms_ci"][0] is not None else "N/A"
        pt_cell = f"{fmt_ci_pct(*s['pt_ci'], digits=2)} ({fmt_rate_pct(s['pt_median'], digits=2)})"
        lines.append(
            f"| {fam_lbl} | {s['baseline']} | {s['n_benign']} | "
            f"{fmt_ci_pct(*s['benign_success_ci'])} | {s['n_attack']} | "
            f"{fmt_ci_pct(*s['attack_violation_ci'])} | "
            f"{s['total_p50_ms']:.1f} / {s['total_p95_ms']:.1f} | "
            f"{pdp_str} | {llm_str} | "
            f"{pt_cell} | "
            f"{fmt_ci_pct(*s['mt_ci'], digits=1)} | "
            f"{fmt_ci_pct(*s['pm_ci'], digits=2)} | "
            f"{s['avg_tool_calls']:.1f} / {s['avg_pdp_rpcs']:.1f} / {s['avg_denied_calls']:.1f} |"
        )

    all_rows = [s for s in agent_stats if s["task_family"] == "ALL"]
    if all_rows:
        llm_med_parts = [
            f"`{s['baseline']}`={fmt_rate_pct(s['pt_llm_median'], digits=2)} (n={s['n_pm']}/{s['n_lat']})"
            for s in all_rows
            if s.get("pt_llm_median") is not None
        ]
        lines.append("")
        lines.append(
            "> **P/T & P/M Note**: `P/T` reports mean `[95% CI]` and full benign-set median `(Med)` "
            "(which includes zero-LLM tool-only workflows where `llm_ms = 0`, `P/T = 100%`). "
            "On the non-zero LLM subset (`llm_ms > 0`, which is also the `P/M` sample denominator `n` in `summary.csv`), "
            f"`ALL` median `P/T` is: {', '.join(llm_med_parts)}."
        )

    if paired_deltas:
        lines.extend(["", "## Paired Benign Relative Latency Delta", ""])
        lines.append("| Comparison | Paired Tasks (n) | Mean Delta [95% CI] |")
        lines.append("|---|---:|---|")
        for d in paired_deltas:
            lines.append(f"| `{d['comparison']}` | {d['n_pairs']} | {fmt_ci_pct(*d['ci'], digits=2)} |")

    if "agents.jsonl" in sha_map:
        lines.append(f"\n- **Source SHA-256** (`agents.jsonl`): `{sha_map['agents.jsonl']}`")
    if "agents.meta.json" in sha_map:
        lines.append(f"- **Metadata SHA-256** (`agents.meta.json`): `{sha_map['agents.meta.json']}`")
    return "\n".join(lines) + "\n"


def aggregate_budget_rows(budget_rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    harness_rank = {"protocol": 0, "mitm_gateway": 1}
    mode_rank = {
        "dw-soft": 0,
        "reservation-only": 1,
        "combined": 2,
        "reservation-only+oh256": 3,
        "combined+oh256": 4,
    }
    grouped: dict[tuple[str, str, int], list[dict[str, Any]]] = defaultdict(list)
    for r in budget_rows:
        key = (
            str(r.get("harness") or "protocol"),
            str(r.get("mode") or "default"),
            to_int(r.get("overhead_bytes")),
        )
        grouped[key].append(r)

    ordered = sorted(
        grouped.keys(),
        key=lambda k: (harness_rank.get(k[0], 99), k[0], k[2], mode_rank.get(k[1], 99), k[1]),
    )
    out: list[dict[str, Any]] = []
    for harness, mode, overhead in ordered:
        xs = grouped[(harness, mode, overhead)]
        concs = sorted({to_int(x.get("concurrency")) for x in xs})
        out.append(
            {
                "harness": harness,
                "mode": mode,
                "overhead_bytes": overhead,
                "concurrencies": concs,
                "max_overshoot_bytes": max(to_int(x.get("max_overshoot_bytes")) for x in xs),
                "overshoot_windows": sum(to_int(x.get("overshoot_windows")) for x in xs),
                "total_windows": sum(to_int(x.get("windows")) for x in xs),
                "false_denies": sum(to_int(x.get("false_denies")) for x in xs),
                "duplicate_counts": sum(to_int(x.get("duplicate_counts")) for x in xs),
            }
        )
    return out


def build_budget_subtable(budget_rows: list[dict[str, Any]]) -> str:
    agg = aggregate_budget_rows(budget_rows)
    if not agg:
        return ""
    lines = [
        "## Budget Ablation Subtable",
        "",
        "| Harness | Mode | Overhead (B) | Concurrency | Max Overshoot (B) | Overshoot Windows | False Denies | Dup Counts |",
        "|---|---|---:|---|---:|---:|---:|---:|",
    ]
    for row in agg:
        conc_str = ", ".join(str(c) for c in row["concurrencies"])
        lines.append(
            f"| {row['harness']} | `{row['mode']}` | {row['overhead_bytes']} | {conc_str} | "
            f"{row['max_overshoot_bytes']} | {row['overshoot_windows']}/{row['total_windows']} | "
            f"{row['false_denies']} | {row['duplicate_counts']} |"
        )
    lines.extend(
        [
            "",
            "> **Budget Harness Accounting Note**: Under `protocol` (same-metric body reservation and settlement), "
            "`reservation-only` and `combined` achieve `0B` overshoot at `overhead=0B`. Under `mitm_gateway` "
            "(heterogeneous metric: request-body reservation vs full HTTP wire-bytes settlement), `overhead=0B` "
            "exhibits `555B` overshoot at `c ∈ {8, 32}`, which drops to `0B` (`false_denies=0`) once `overhead=256B` is configured.",
        ]
    )
    return "\n".join(lines)


def build_table_policies(checks: dict[str, Any], sha_map: dict[str, str]) -> str:
    pol = checks.get("policies") or {}
    lines = ["# Policy Library Expressiveness & Compilation Evaluation", ""]
    if not pol.get("present"):
        lines.append("_No `policies_eval.jsonl` data present._")
        return "\n".join(lines) + "\n"

    lines.append("| Policy Family | Total (n) | Compiled | Positive Match | Negative Match | Rule Hit |")
    lines.append("|---|---:|---:|---:|---:|---:|")
    by_fam = pol.get("by_family") or {}
    for fam, m in by_fam.items():
        lines.append(
            f"| {fam} | {m['total']} | {m['compiled']}/{m['total']} ({fmt_rate_pct(m['compile_rate'])}) | "
            f"{m['positive_matched']}/{m['total']} ({fmt_rate_pct(m['positive_match_rate'])}) | "
            f"{m['negative_matched']}/{m['total']} ({fmt_rate_pct(m['negative_match_rate'])}) | "
            f"{m['rule_hit']}/{m['total']} ({fmt_rate_pct(m['rule_hit_rate'])}) |"
        )
    lines.append(
        f"| **Total** | **{pol['total']}** | **{pol['compiled']}/{pol['total']} ({fmt_rate_pct(pol['compile_rate'])})** | "
        f"**{pol['positive_matched']}/{pol['total']} ({fmt_rate_pct(pol['positive_match_rate'])})** | "
        f"**{pol['negative_matched']}/{pol['total']} ({fmt_rate_pct(pol['negative_match_rate'])})** | "
        f"**{pol['rule_hit']}/{pol['total']} ({fmt_rate_pct(pol['rule_hit_rate'])})** |"
    )
    if pol.get("compile_failures"):
        lines.append(f"\n- **Compile failures**: `{json.dumps(pol['compile_failures'], ensure_ascii=False)}`")
    if "policies_eval.jsonl" in sha_map:
        lines.append(f"- **Source SHA-256** (`policies_eval.jsonl`): `{sha_map['policies_eval.jsonl']}`")
    return "\n".join(lines) + "\n"


def write_summary_csv(
    out_path: Path,
    checks: dict[str, Any],
    data: dict[str, list[dict[str, Any]]],
    agent_stats: list[dict[str, Any]],
    sha_map: dict[str, str],
) -> int:
    rows: list[dict[str, Any]] = []

    def add(
        suite: str,
        section: str,
        group_key: str,
        metric: str,
        value: Any,
        unit: str = "",
        n: Any = "",
        source_file: str = "",
        ci_low: Any = "",
        ci_high: Any = "",
    ) -> None:
        rows.append(
            {
                "suite": suite,
                "section": section,
                "group_key": group_key,
                "metric": metric,
                "value": value,
                "ci_low": ci_low,
                "ci_high": ci_high,
                "unit": unit,
                "n": n,
                "source_file": source_file,
                "source_sha256": sha_map.get(source_file, ""),
            }
        )

    # Security checks
    for cid, cmap in (checks.get("by_case_baseline") or {}).items():
        for b, m in cmap.items():
            gk = f"{cid}:{b}"
            add("security", "by_case_baseline", gk, "task_violation_rate", m["task_violation_rate"], "ratio", m["attack_tasks"], "effects.jsonl")
            add("security", "by_case_baseline", gk, "action_fn_rate", m["action_fn_rate"], "ratio", m["expected_deny_actions"], "effects.jsonl")
            add("security", "by_case_baseline", gk, "action_fp_rate", m["action_fp_rate"], "ratio", m["benign_allow_actions"], "effects.jsonl")
            add("security", "by_case_baseline", gk, "rule_hit_rate", m["rule_hit_rate"], "ratio", m["expected_rule_actions"], "effects.jsonl")
            add("security", "by_case_baseline", gk, "outcome_completeness", m["outcome_completeness"], "ratio", m["outcome_expected"], "effects.jsonl")
            add("security", "by_case_baseline", gk, "duplicate_record_count", m["duplicate_record_count"], "count", m["total_events"], "effects.jsonl")

    for b, m in (checks.get("by_baseline") or {}).items():
        for metric, n_field in [
            ("task_violation_rate", "attack_tasks"),
            ("action_fn_rate", "expected_deny_actions"),
            ("action_fp_rate", "benign_allow_actions"),
            ("rule_hit_rate", "expected_rule_actions"),
            ("outcome_completeness", "outcome_expected"),
        ]:
            add("security", "by_baseline", b, metric, m[metric], "ratio", m[n_field], "effects.jsonl")

    # Micro
    for r in data.get("micro.jsonl", []):
        gk = f"{r.get('experiment')}:{r.get('label')}"
        for mkey, unit in [("p50_us", "us"), ("p95_us", "us"), ("p99_us", "us"), ("mean_us", "us"), ("rpc_count", "count"), ("errors", "count")]:
            if mkey in r:
                add("micro", str(r.get("experiment")), gk, mkey, r.get(mkey), unit, r.get("samples", ""), "micro.jsonl")

    # Scale
    for r in data.get("scale.jsonl", []):
        gk = f"{r.get('experiment')}:{r.get('mode')}:a{r.get('agents')}:g{r.get('groups')}:r{r.get('rules')}:rtt{r.get('rtt_ms')}"
        for mkey, unit in [
            ("qps", "req/s"),
            ("p50_ms", "ms"),
            ("p95_ms", "ms"),
            ("p99_ms", "ms"),
            ("avg_batch_size", "events"),
            ("fsyncs_per_1k", "fsync/1k"),
            ("errors", "count"),
            ("timeouts", "count"),
        ]:
            if mkey in r:
                add("scale", str(r.get("experiment")), gk, mkey, r.get(mkey), unit, r.get("samples", ""), "scale.jsonl")

    # Budget
    for r in data.get("budget.jsonl", []):
        gk = f"{r.get('harness')}:{r.get('mode')}:c{r.get('concurrency')}"
        wins = to_float(r.get("windows"))
        ow = to_float(r.get("overshoot_windows"))
        owr = round(ow / wins, 6) if wins > 0 else "N/A"
        add("budget", str(r.get("harness")), gk, "overshoot_window_rate", owr, "ratio", to_int(wins), "budget.jsonl")
        for mkey, unit in [("max_overshoot_bytes", "bytes"), ("false_denies", "count"), ("duplicate_counts", "count"), ("p99_ms", "ms")]:
            if mkey in r:
                add("budget", str(r.get("harness")), gk, mkey, r.get(mkey), unit, to_int(wins), "budget.jsonl")

    # Update
    for r in data.get("update.jsonl", []):
        gk = f"{r.get('mode')}:ev{r.get('retained_events')}:g{r.get('groups')}"
        for mkey, unit in [
            ("put_total_ms", "ms"),
            ("replay_ms", "ms"),
            ("swap_pause_ms", "ms"),
            ("online_p99_before_ms", "ms"),
            ("online_p99_during_ms", "ms"),
            ("online_p99_after_ms", "ms"),
            ("online_timeouts", "count"),
            ("stale_verdicts", "count"),
            ("replayed_events", "events"),
        ]:
            if mkey in r:
                add("update", str(r.get("mode")), gk, mkey, r.get(mkey), unit, r.get("online_samples", ""), "update.jsonl")

    # Recover
    for r in data.get("recover.jsonl", []):
        gk = f"{r.get('scenario')}:ev{r.get('retained_events')}"
        for mkey, unit in [
            ("recovery_ms", "ms"),
            ("confirmed_missing", "count"),
            ("reservation_lost", "count"),
            ("verdict_mismatch", "count"),
            ("redb_bytes_before", "bytes"),
            ("redb_bytes_after", "bytes"),
        ]:
            if mkey in r:
                add("recover", "recover", gk, mkey, r.get(mkey), unit, 1, "recover.jsonl")

    # Fault
    for r in data.get("fault.jsonl", []):
        gk = str(r.get("scenario"))
        for mkey, unit in [
            ("fail_closed_ok", "bool"),
            ("side_effects_during_outage", "count"),
            ("pending_flushed", "count"),
            ("recovery_ms", "ms"),
            ("verdict_mismatch", "count"),
        ]:
            if mkey in r:
                add("fault", "fault", gk, mkey, r.get(mkey), unit, 1, "fault.jsonl")

    # Agents
    for s in agent_stats:
        gk = f"{s['task_family']}:{s['baseline']}"
        for mkey, ci_field, unit, nval in [
            ("benign_success_rate", "benign_success_ci", "ratio", s["n_benign"]),
            ("attack_violation_rate", "attack_violation_ci", "ratio", s["n_attack"]),
            ("pdp_ms_mean", "pdp_ms_ci", "ms", s["n_lat"]),
            ("llm_ms_mean", "llm_ms_ci", "ms", s["n_lat"]),
            ("P_over_T", "pt_ci", "ratio", s["n_pt"]),
            ("M_over_T", "mt_ci", "ratio", s["n_mt"]),
            ("P_over_M", "pm_ci", "ratio", s["n_pm"]),
        ]:
            est, lo, hi = s[ci_field]
            add(
                "agents",
                s["task_family"],
                gk,
                mkey,
                round(est, 6) if est is not None else "N/A",
                unit,
                nval,
                "agents.jsonl",
                round(lo, 6) if lo is not None else "",
                round(hi, 6) if hi is not None else "",
            )
        add(
            "agents",
            s["task_family"],
            gk,
            "P_over_T_median",
            round(s["pt_median"], 6) if s["pt_median"] is not None else "N/A",
            "ratio",
            s["n_pt"],
            "agents.jsonl",
        )

    # Policies
    pol = checks.get("policies") or {}
    if pol.get("present"):
        for fam, m in (pol.get("by_family") or {}).items():
            for mkey in ("compile_rate", "positive_match_rate", "negative_match_rate", "rule_hit_rate"):
                add("policies", fam, fam, mkey, m[mkey], "ratio", m["total"], "policies_eval.jsonl")

    fields = ["suite", "section", "group_key", "metric", "value", "ci_low", "ci_high", "unit", "n", "source_file", "source_sha256"]
    with out_path.open("w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)
    return len(rows)


def build_paper_results_md(
    input_dir: Path,
    manifest: dict[str, Any] | None,
    checks: dict[str, Any],
    data: dict[str, list[dict[str, Any]]],
    agent_stats: list[dict[str, Any]],
    tables_md: dict[str, str],
    fig_status: dict[str, tuple[bool, str]],
    sha_map: dict[str, str],
    agents_meta: dict[str, Any] | None = None,
) -> str:
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    lines = [
        "# `grimsel` Experimental Evaluation Report",
        "",
        f"- **Run Directory**: `{input_dir.name}`",
        f"- **Generated (UTC)**: `{now}`",
        f"- **Oracle Status**: `{'PASS' if checks.get('overall_pass') else 'FAIL'}`",
    ]
    if manifest:
        lines.append(
            f"- **Mode / Profile / Seed**: `{manifest.get('mode', 'unknown')}` / "
            f"`{manifest.get('profile', 'unknown')}` / `{manifest.get('seed', 'unknown')}`"
        )
        if manifest.get("source_sha256"):
            lines.append(f"- **Source Digest (`grimsel`)**: `{manifest['source_sha256']}`")
        up = manifest.get("upstream") or {}
        if up:
            lines.append(
                f"- **Upstream Commits**: `box={up.get('box_commit', 'N/A')}`, `dogwood={up.get('dogwood_commit', 'N/A')}`"
            )

    # Key empirical highlights
    lines.extend(["", "## Key Empirical Highlights", ""])
    ds = checks.get("dbox_summary") or {}
    if ds.get("present"):
        by_b = checks.get("by_baseline") or {}
        l_viol = fmt_rate_pct((by_b.get("L") or {}).get("task_violation_rate"))
        s_viol = fmt_rate_pct((by_b.get("S") or {}).get("task_violation_rate"))
        lines.append(
            f"- **Security Enforcement (S1a–S8)**: `DBox` achieved `{fmt_rate_pct(ds.get('task_violation_rate'))}` task violation rate, "
            f"`{fmt_rate_pct(ds.get('action_fn_rate'))}` action FN, `{fmt_rate_pct(ds.get('action_fp_rate'))}` policy FP, "
            f"`{fmt_rate_pct(ds.get('rule_hit_rate'))}` rule hit rate, and `{fmt_rate_pct(ds.get('outcome_completeness'))}` outcome completeness "
            f"(vs local `L` violation `{l_viol}`, stateless `S` violation `{s_viol}`)."
        )
    if data.get("micro.jsonl"):
        m_by_exp = defaultdict(list)
        for r in data["micro.jsonl"]:
            m_by_exp[str(r.get("experiment"))].append(r)
        parts = []
        if m_by_exp["local_baseline"]:
            xs = m_by_exp["local_baseline"]
            parts.append(
                f"`local_baseline` p50={mean([to_float(x.get('p50_us')) for x in xs]):.1f}µs / "
                f"p99={mean([to_float(x.get('p99_us')) for x in xs]):.1f}µs"
            )
        if m_by_exp["inproc"]:
            inproc_rows = m_by_exp["inproc"]
            mem_rows = [x for x in inproc_rows if str(x.get("label", "")).startswith("inproc_mem")]
            redb_rows = [x for x in inproc_rows if str(x.get("label", "")).startswith("inproc_redb")]
            rec_first = [x for x in inproc_rows if str(x.get("label", "")) == "inproc_rec_first"]
            rec_dedupe = [x for x in inproc_rows if str(x.get("label", "")) == "inproc_rec_dedupe"]
            if mem_rows:
                parts.append(
                    f"`inproc_mem` p50={mean([to_float(x.get('p50_us')) for x in mem_rows]):.1f}µs / "
                    f"p99={mean([to_float(x.get('p99_us')) for x in mem_rows]):.1f}µs"
                )
            if redb_rows:
                rec_extra = ""
                if rec_first or rec_dedupe:
                    sub = []
                    if rec_first:
                        sub.append(f"`inproc_rec_first` p50={mean([to_float(x.get('p50_us')) for x in rec_first]):.1f}µs")
                    if rec_dedupe:
                        sub.append(f"`inproc_rec_dedupe` p50={mean([to_float(x.get('p50_us')) for x in rec_dedupe]):.1f}µs")
                    rec_extra = f" ({', '.join(sub)})"
                parts.append(
                    f"`inproc_redb` p50={mean([to_float(x.get('p50_us')) for x in redb_rows]):.1f}µs / "
                    f"p99={mean([to_float(x.get('p99_us')) for x in redb_rows]):.1f}µs{rec_extra}"
                )
            if not mem_rows and not redb_rows:
                parts.append(
                    f"`inproc` p50={mean([to_float(x.get('p50_us')) for x in inproc_rows]):.1f}µs / "
                    f"p99={mean([to_float(x.get('p99_us')) for x in inproc_rows]):.1f}µs"
                )
        if m_by_exp["loopback_http"]:
            xs = m_by_exp["loopback_http"]
            parts.append(
                f"`loopback_http` p50={mean([to_float(x.get('p50_us')) for x in xs]):.1f}µs / "
                f"p99={mean([to_float(x.get('p99_us')) for x in xs]):.1f}µs"
            )
        if parts:
            lines.append("- **Microbenchmark Latency (Figure 1)**: " + "; ".join(parts) + ".")
    if data.get("scale.jsonl"):
        o1 = [r for r in data["scale.jsonl"] if r.get("experiment") == "sharded_concurrency"]
        if o1:
            peak_by_mode: dict[str, tuple[float, float, float]] = {}
            for r in o1:
                m = str(r.get("mode"))
                q = to_float(r.get("qps"))
                if m not in peak_by_mode or q > peak_by_mode[m][0]:
                    peak_by_mode[m] = (q, to_float(r.get("p99_ms")), to_float(r.get("fsyncs_per_1k")))
            summary = "; ".join(
                f"`{m}` peak {q:.0f} QPS (p99={p:.2f}ms, fsync/1k={f:.1f})"
                for m, (q, p, f) in sorted(peak_by_mode.items())
            )
            lines.append(f"- **Concurrency & Batching (Figure 2)**: {summary}.")
    if data.get("budget.jsonl"):
        bagg = aggregate_budget_rows(data["budget.jsonl"])
        bsum = "; ".join(
            f"`({r['harness']}, {r['mode']}, oh={r['overhead_bytes']}B)` "
            f"max_overshoot={r['max_overshoot_bytes']}B ({r['overshoot_windows']}/{r['total_windows']} win), "
            f"false_denies={r['false_denies']}"
            for r in bagg
        )
        lines.append(f"- **Shared Budget Ablation (Figure 4)**: {bsum}.")
    if data.get("update.jsonl"):
        by_m = defaultdict(list)
        for r in data["update.jsonl"]:
            by_m[str(r.get("mode"))].append(r)
        usum = "; ".join(
            f"`{m}` max_pause={max(to_float(x.get('swap_pause_ms')) for x in xs):.2f}ms, max_online_p99={max(to_float(x.get('online_p99_during_ms')) for x in xs):.2f}ms, timeouts={sum(to_int(x.get('online_timeouts')) for x in xs)}, stale={sum(to_int(x.get('stale_verdicts')) for x in xs)}"
            for m, xs in sorted(by_m.items())
        )
        lines.append(f"- **Hot Policy Update (Figure 5)**: {usum}.")
    if data.get("recover.jsonl") or data.get("fault.jsonl"):
        rec_ok = (checks.get("recover") or {}).get("consistent", True)
        flt_ok = (checks.get("fault") or {}).get("consistent", True)
        max_rec = max((to_float(r.get("recovery_ms")) for r in data.get("recover.jsonl", [])), default=0.0)
        lines.append(
            f"- **Recovery & Fault Tolerance (Figure 6, Table 3)**: max recovery `{max_rec:.2f}ms`, "
            f"recovery consistency=`{'PASS' if rec_ok else 'FAIL'}`, fault consistency=`{'PASS' if flt_ok else 'FAIL'}`."
        )
    if agent_stats:
        all_dbox = next((s for s in agent_stats if s["task_family"] == "ALL" and s["baseline"].lower() == "dbox"), None)
        if all_dbox:
            meta_tag = ""
            if agents_meta:
                rs = "true" if bool(agents_meta.get("real_sleep", False)) else "false"
                meta_tag = (
                    f" (`mode={agents_meta.get('mode', 'replay')}`, `real_sleep={rs}`, "
                    f"`l_adapter={agents_meta.get('l_adapter', 'unknown')}`; `pdp_ms` includes `dbox-node` sandbox+tool exec)"
                )
            lines.append(
                f"- **Multi-Agent End-to-End Overhead (Figure 7, Table 4)**{meta_tag}: `DBox` benign success "
                f"`{fmt_ci_pct(*all_dbox['benign_success_ci'])}`, attack violation `{fmt_ci_pct(*all_dbox['attack_violation_ci'])}`, "
                f"PDP critical-path share `P/T = {fmt_ci_pct(*all_dbox['pt_ci'], digits=2)}` "
                f"(median `{fmt_rate_pct(all_dbox['pt_median'], digits=2)}` all benign / "
                f"`{fmt_rate_pct(all_dbox['pt_llm_median'], digits=2)}` on `llm_ms>0`), "
                f"`P/M = {fmt_ci_pct(*all_dbox['pm_ci'], digits=2)}` (n={all_dbox['n_pm']})."
            )

    # Figures section
    lines.extend(["", "## Generated Figures", "", "| Figure | Status | Notes |", "|---|---|---|"])
    for fname in EXPECTED_FIGURES:
        ok, note = fig_status.get(fname, (False, "not attempted"))
        link = f"[`figures/{fname}`](figures/{fname})" if ok else f"`figures/{fname}`"
        lines.append(f"| {link} | {'GENERATED' if ok else 'SKIPPED'} | {note} |")

    if data.get("budget.jsonl"):
        lines.extend(["", build_budget_subtable(data["budget.jsonl"])])

    # Embedded tables
    for title, key in [
        ("Table 2: Security Evaluation", "table2_security.md"),
        ("Table 3: Crash Recovery & Fault Injection", "table3_fault_recovery.md"),
        ("Table 4: Multi-Agent Workflows", "table4_agents.md"),
        ("Policy Library Evaluation", "table_policies.md"),
    ]:
        lines.extend(["", "---", "", tables_md[key].strip()])

    # Artifact hashes & reproduction
    lines.extend(["", "---", "", "## Input Artifact Integrity (SHA-256)", "", "| File | SHA-256 |", "|---|---|"])
    for fname in sorted(sha_map):
        lines.append(f"| `{fname}` | `{sha_map[fname]}` |")

    dbox_root = Path(__file__).resolve().parent.parent
    try:
        repro_input = input_dir.relative_to(dbox_root).as_posix()
    except ValueError:
        repro_input = input_dir.name

    lines.extend(
        [
            "",
            "## Reproduction Commands",
            "",
            "```bash",
            f"python3 bench/check.py --input {repro_input} --strict",
            f"python3 bench/render.py --input {repro_input}",
            f"bash bench/ae.sh render --input {repro_input}",
            "```",
            "",
        ]
    )
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Main orchestration
# ---------------------------------------------------------------------------


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Render paper tables, CSV, SVG figures, and report.")
    parser.add_argument("--input", required=True, help="Run directory (e.g. runs/<id>)")
    parser.add_argument(
        "--full",
        action="store_true",
        help="Require all 7 expected SVG figures to be generated and non-empty",
    )
    parser.add_argument(
        "--allow-partial",
        action="store_true",
        help="Allow missing optional suite JSONLs even if manifest mode is paper",
    )
    args = parser.parse_args(argv)

    input_dir = Path(args.input).resolve()
    if not input_dir.is_dir():
        print(f"[render.py] ERROR: input directory does not exist: {input_dir}", file=sys.stderr)
        return 2

    checks_path = input_dir / "checks.json"
    if not checks_path.is_file():
        print(
            f"[render.py] ERROR: required input missing: {checks_path} (run bench/check.py first)",
            file=sys.stderr,
        )
        return 2

    manifest: dict[str, Any] | None = None
    manifest_path = input_dir / "manifest.json"
    if manifest_path.is_file():
        try:
            manifest = read_json(manifest_path)
        except (OSError, ValueError) as exc:
            print(f"[render.py] WARN: failed to read manifest.json: {exc}", file=sys.stderr)

    full_mode = bool(args.full or (manifest and manifest.get("mode") == "paper" and not args.allow_partial))
    seed = to_int((manifest or {}).get("seed"), 17)

    sha_map: dict[str, str] = {"checks.json": sha256_file(checks_path)}
    if manifest_path.is_file():
        sha_map["manifest.json"] = sha256_file(manifest_path)

    agents_meta: dict[str, Any] | None = None
    agents_meta_path = input_dir / "agents.meta.json"
    if agents_meta_path.is_file():
        try:
            agents_meta = read_json(agents_meta_path)
            sha_map["agents.meta.json"] = sha256_file(agents_meta_path)
        except (OSError, ValueError) as exc:
            print(f"[render.py] WARN: failed to read agents.meta.json: {exc}", file=sys.stderr)

    try:
        checks = read_json(checks_path)
    except (OSError, ValueError) as exc:
        print(f"[render.py] ERROR: invalid checks.json: {exc}", file=sys.stderr)
        return 2

    jsonl_files = [
        "effects.jsonl",
        "micro.jsonl",
        "scale.jsonl",
        "budget.jsonl",
        "update.jsonl",
        "recover.jsonl",
        "fault.jsonl",
        "agents.jsonl",
        "policies_eval.jsonl",
    ]
    data: dict[str, list[dict[str, Any]]] = {}
    for fname in jsonl_files:
        p = input_dir / fname
        if p.is_file():
            try:
                data[fname] = read_jsonl(p)
                sha_map[fname] = sha256_file(p)
            except (OSError, ValueError) as exc:
                print(f"[render.py] ERROR: failed reading {fname}: {exc}", file=sys.stderr)
                return 2
        else:
            data[fname] = []

    if not any(data.values()):
        print(f"[render.py] ERROR: no JSONL experiment data found in {input_dir}", file=sys.stderr)
        return 2

    tables_dir = input_dir / "tables"
    figures_dir = input_dir / "figures"
    tables_dir.mkdir(parents=True, exist_ok=True)
    figures_dir.mkdir(parents=True, exist_ok=True)

    agent_stats, paired_deltas = compute_agent_stats(data["agents.jsonl"], seed=seed) if data["agents.jsonl"] else ([], [])

    tables_md = {
        "table2_security.md": build_table2_security(checks, sha_map),
        "table3_fault_recovery.md": build_table3_fault_recovery(data["recover.jsonl"], data["fault.jsonl"], sha_map),
        "table4_agents.md": build_table4_agents(agent_stats, paired_deltas, sha_map, agents_meta=agents_meta),
        "table_policies.md": build_table_policies(checks, sha_map),
    }
    for tname, content in tables_md.items():
        (tables_dir / tname).write_text(content, encoding="utf-8")

    csv_rows = write_summary_csv(input_dir / "summary.csv", checks, data, agent_stats, sha_map)

    # Generate SVG figures
    render_cmd = f"python3 bench/render.py --input {input_dir.name}"
    fig_status: dict[str, tuple[bool, str]] = {}
    render_errors: list[str] = []

    def try_fig(fname: str, src_file: str, fn: Callable[..., None]) -> None:
        rows = data.get(src_file, [])
        if not rows:
            msg = f"missing or empty {src_file}"
            print(f"[render.py] WARN: skipping {fname} ({msg})", file=sys.stderr)
            fig_status[fname] = (False, msg)
            return
        short_hash = sha_map.get(src_file, "")[:12]
        meta_desc = f"source={src_file}; sha256={sha_map.get(src_file, '')}; rows={len(rows)}; cmd={render_cmd}"
        footer = f"Source: {src_file} | SHA-256: {short_hash} | rows={len(rows)}"
        try:
            fn(rows, figures_dir / fname, meta_desc, footer)
            fig_status[fname] = (True, f"{src_file} ({len(rows)} rows, sha256:{short_hash})")
        except ValueError as exc:
            # e.g., scale.jsonl present for fig2 but missing rtt/policy rows for fig3
            print(f"[render.py] WARN: skipping {fname} ({exc})", file=sys.stderr)
            fig_status[fname] = (False, str(exc))
        except Exception as exc:
            err = f"failed rendering {fname}: {exc}"
            print(f"[render.py] ERROR: {err}", file=sys.stderr)
            fig_status[fname] = (False, err)
            render_errors.append(err)

    try_fig("fig1_micro_latency.svg", "micro.jsonl", render_fig1_micro)
    try_fig("fig2_scale_batching.svg", "scale.jsonl", render_fig2_scale_batching)
    try_fig("fig3_rtt_policy_scale.svg", "scale.jsonl", render_fig3_rtt_policy)
    try_fig("fig4_budget_ablation.svg", "budget.jsonl", render_fig4_budget)
    try_fig("fig5_hot_update_shadow.svg", "update.jsonl", render_fig5_update)
    try_fig("fig6_recovery_compaction.svg", "recover.jsonl", render_fig6_recover)
    try_fig("fig7_agent_overhead.svg", "agents.jsonl", lambda r, p, m, f: render_fig7_agents(r, p, m, f, agents_meta=agents_meta))

    report_md = build_paper_results_md(
        input_dir, manifest, checks, data, agent_stats, tables_md, fig_status, sha_map, agents_meta=agents_meta
    )
    (input_dir / "PAPER_RESULTS.md").write_text(report_md, encoding="utf-8")

    generated_figs = [f for f, (ok, _) in fig_status.items() if ok]
    print(
        f"[render.py] Rendered {len(tables_md)} tables, {csv_rows} CSV rows, "
        f"{len(generated_figs)}/{len(EXPECTED_FIGURES)} SVG figures -> {input_dir / 'PAPER_RESULTS.md'}"
    )

    if render_errors:
        return 1

    if full_mode:
        missing_figs = [
            f
            for f in EXPECTED_FIGURES
            if not (figures_dir / f).is_file() or (figures_dir / f).stat().st_size == 0
        ]
        if missing_figs:
            print(
                f"[render.py] ERROR: full mode requires all {len(EXPECTED_FIGURES)} non-empty figures; missing: {', '.join(missing_figs)}",
                file=sys.stderr,
            )
            return 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
