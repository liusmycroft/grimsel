#!/usr/bin/env python3
"""Publication-grade CSV, Markdown/LaTeX table, SVG figure, and report renderer
for Grimsel IFC & Multi-Hop Delegation benchmarks.

Pure Python 3 standard library implementation (zero third-party dependencies).
Compatible with Python builds lacking pyexpat via strict fallback XML validation.
Reads runs/<id>/ifc_checks.json and benchmark JSON/JSONL artifacts, then writes:
  - runs/<id>/ifc_summary.csv
  - runs/<id>/tables/table1_related_work.{md,tex}
  - runs/<id>/tables/table2_ifc_security_ablation.{md,tex}
  - runs/<id>/tables/table3_formal_diff_fault.{md,tex}
  - runs/<id>/tables/table4_ifc_workflows.{md,tex}
  - runs/<id>/figures/fig_ifc1_security_utility_tradeoff.svg
  - runs/<id>/figures/fig_ifc2_micro_hop_latency.svg
  - runs/<id>/figures/fig_ifc3_state_scalability.svg
  - runs/<id>/figures/fig_ifc4_concurrency_lock_cost.svg
  - runs/<id>/figures/fig_ifc5_node_pep_overhead.svg
  - runs/<id>/figures/fig_ifc6_workflow_breakdown.svg
  - runs/<id>/PAPER_IFC_RESULTS.md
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

DBOX_ROOT = Path(__file__).resolve().parent.parent
BOOTSTRAP_SEED = 17
BOOTSTRAP_RESAMPLES = 2000

FAMILY_ORDER = ["delegation", "ifc_core", "persistence", "media", "utility"]
FAMILY_DISPLAY = {
    "delegation": "Delegation (D1-D14)",
    "ifc_core": "IFC Core (I1-I4)",
    "persistence": "Persist/Race (P1-P11)",
    "media": "All-Media (M1-M9)",
    "utility": "Benign Util (U1-U4)",
}
FAMILY_SHORT = {
    "delegation": "Deleg\n(D1-D14)",
    "ifc_core": "IFC Core\n(I1-I4)",
    "persistence": "Persist\n(P1-P11)",
    "media": "Media\n(M1-M9)",
    "utility": "Utility\n(U1-U4)",
}
BASELINE_ORDER = ["B0", "B1", "B2a", "B2b", "B2c", "B2d", "B3"]
WORKFLOW_FAMILY_ORDER = [
    "sibling_collab",
    "multihop_deputy",
    "cross_group_relay",
    "delayed_declass",
]
WORKFLOW_SHORT = {
    "sibling_collab": "Sibling\nCollab",
    "multihop_deputy": "Multi-Hop\nDeputy",
    "cross_group_relay": "Cross-Grp\nRelay",
    "delayed_declass": "Delayed &\nDeclass",
}

EXPECTED_FIGURES = [
    "fig_ifc1_security_utility_tradeoff.svg",
    "fig_ifc2_micro_hop_latency.svg",
    "fig_ifc3_state_scalability.svg",
    "fig_ifc4_concurrency_lock_cost.svg",
    "fig_ifc5_node_pep_overhead.svg",
    "fig_ifc6_workflow_breakdown.svg",
]

EXPECTED_TABLE_BASES = [
    "table1_related_work",
    "table2_ifc_security_ablation",
    "table3_formal_diff_fault",
    "table4_ifc_workflows",
]

# Academic colorblind-safe Okabe-Ito / ColorBrewer palette
PALETTE = [
    "#1f4e79",  # Deep Navy
    "#d95f02",  # Warm Orange
    "#1b9e77",  # Teal Green
    "#7570b3",  # Slate Purple
    "#b2182b",  # Crimson
    "#e6ab02",  # Ochre
    "#2b8cbe",  # Steel Blue
    "#4d4d4d",  # Charcoal
]

BASELINE_COLORS = {
    "B0": "#b2182b",   # Crimson
    "B1": "#d95f02",   # Warm Orange
    "B2a": "#e6ab02",  # Ochre
    "B2b": "#7570b3",  # Slate Purple
    "B2c": "#a6761d",  # Bronze
    "B2d": "#2b8cbe",  # Steel Blue
    "B3": "#1b9e77",   # Teal Green (Full Grimsel)
}

MARKERS = ["circle", "square", "triangle", "diamond"]

# ---------------------------------------------------------------------------
# I/O, hashing, LaTeX escaping, statistics
# ---------------------------------------------------------------------------


def relpath_for_meta(path: Path, root: Path) -> str:
    try:
        return path.resolve().relative_to(root.resolve()).as_posix()
    except ValueError:
        return path.name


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
                raise ValueError(f"{path.name}:{lineno}: invalid JSON: {exc}") from exc
            if not isinstance(obj, dict):
                raise ValueError(f"{path.name}:{lineno}: expected JSON object")
            rows.append(obj)
    return rows


def read_json(path: Path) -> dict[str, Any]:
    obj = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(obj, dict):
        raise ValueError(f"{path.name}: expected JSON object")
    return obj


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
    n_resamples: int = BOOTSTRAP_RESAMPLES,
    alpha: float = 0.05,
    seed: int = BOOTSTRAP_SEED,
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


def bootstrap_ratio_ci(
    pairs: list[tuple[float, float]],
    n_resamples: int = BOOTSTRAP_RESAMPLES,
    alpha: float = 0.05,
    seed: int = BOOTSTRAP_SEED,
) -> tuple[float | None, float | None, float | None]:
    """Task-level bootstrap CI for step-weighted ratio sum(num) / sum(den)."""
    valid = [(float(num), float(den)) for num, den in pairs if float(den) > 0.0]
    n = len(valid)
    if n == 0:
        return None, None, None
    total_den = sum(den for _, den in valid)
    if total_den <= 0.0:
        return None, None, None
    est = sum(num for num, _ in valid) / total_den
    if n == 1:
        return est, est, est
    rng = random.Random(seed)
    stats: list[float] = []
    for _ in range(n_resamples):
        sample = rng.choices(valid, k=n)
        s_den = sum(den for _, den in sample)
        stats.append(sum(num for num, _ in sample) / s_den if s_den > 0.0 else 0.0)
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


def fmt_int_comma(n: int | None) -> str:
    if n is None:
        return "N/A"
    return f"{int(n):,}"


def fmt_count_short(n: int) -> str:
    if n >= 1_000_000 and n % 1_000_000 == 0:
        return f"{n // 1_000_000}M"
    if n >= 1_000 and n % 1_000 == 0:
        return f"{n // 1_000}k"
    return str(n)


def fmt_bytes_short(b: int) -> str:
    if b >= 1024 * 1024:
        v = b / (1024 * 1024)
        return f"{int(v)} MiB" if abs(v - round(v)) < 1e-6 else f"{v:.1f} MiB"
    if b >= 1024:
        v = b / 1024
        return f"{int(v)} KiB" if abs(v - round(v)) < 1e-6 else f"{v:.1f} KiB"
    return f"{b} B"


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


def xml_esc(text: Any) -> str:
    return html.escape(str(text), quote=True)


_TEX_MAP = {
    "\\": r"\textbackslash{}",
    "&": r"\&",
    "%": r"\%",
    "$": r"\$",
    "#": r"\#",
    "_": r"\_",
    "{": r"\{",
    "}": r"\}",
    "~": r"\textasciitilde{}",
    "^": r"\textasciicircum{}",
}
_TEX_RE = re.compile("|".join(re.escape(k) for k in _TEX_MAP))


def tex_esc(text: Any) -> str:
    return _TEX_RE.sub(lambda m: _TEX_MAP[m.group(0)], str(text))


def truncate(text: str, max_len: int = 20) -> str:
    return text if len(text) <= max_len else text[: max_len - 1] + "..."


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
# Pure-Python XML validation (pyexpat-optional) & Publication SVG Canvas
# ---------------------------------------------------------------------------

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
    if svg_text[pos:].strip():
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
            pts = (
                f"{x:.2f},{y - r * 1.2:.2f} {x + r * 1.1:.2f},{y:.2f} "
                f"{x:.2f},{y + r * 1.2:.2f} {x - r * 1.1:.2f},{y:.2f}"
            )
            self.add(f'<polygon points="{pts}" fill="{fill}" stroke="{stroke}" stroke-width="{sw}"/>')
        else:
            self.add(
                f'<circle cx="{x:.2f}" cy="{y:.2f}" r="{r:.2f}" '
                f'fill="{fill}" stroke="{stroke}" stroke-width="{sw}"/>'
            )

    def draw_legend(
        self, items: list[dict[str, Any]], cx: float, y: float, max_width: float
    ) -> float:
        if not items:
            return y
        rows: list[list[tuple[dict[str, Any], float]]] = [[]]
        cur_w = 0.0
        for item in items:
            w = 28 + len(str(item["label"])) * 6.4 + 16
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
                elif kind == "circle":
                    self.draw_marker(x + 8, cur_y - 4, "circle", color, r=4.4, hollow=False)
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
        tick_suffix: str = "",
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
            tstr = f"{fmt_num(tv)}{tick_suffix}"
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
                    f"{xml_esc(tstr)}</text>"
                )
            else:
                self.add(
                    f'<line x1="{px + pw:.1f}" y1="{yy:.2f}" x2="{px + pw + 4:.1f}" y2="{yy:.2f}" '
                    f'stroke="#374151" stroke-width="1"/>'
                )
                self.add(
                    f'<text x="{px + pw + 8:.1f}" y="{yy + 3.5:.2f}" text-anchor="start" class="tick">'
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
            lx = px - 48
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
            lx = px + pw + 48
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
        y_max_cap: float | None = None,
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
            headroom = 1.08 if y_max_cap is not None and vmax >= y_max_cap * 0.95 else 1.20
            lo, hi, ticks = nice_ticks(0.0, vmax, headroom=headroom)
            if y_max_cap is not None and hi > y_max_cap:
                hi = y_max_cap
                step = y_max_cap / 5.0
                ticks = [round(i * step, 6) for i in range(6)]

        map_y = self._draw_y_axis(px, py, pw, ph, lo, hi, ticks, y_label, log_scale=log_scale)

        n_cat = len(categories)
        n_ser = len(series)
        slot_w = pw / max(1, n_cat)
        group_w = slot_w * 0.78
        bar_gap = 2.0 if n_ser > 1 else 0.0
        bar_w = max(5.0, min(38.0, (group_w - bar_gap * (n_ser - 1)) / max(1, n_ser)))
        actual_group_w = bar_w * n_ser + bar_gap * (n_ser - 1)

        placed_boxes: list[tuple[float, float, float, float]] = []

        def place_val_label(cx_l: float, cy_l: float, text: str, fill: str = "") -> None:
            tw = max(14.0, len(text) * 5.4)
            th = 10.5
            for dy in (0.0, -11.0, -22.0):
                y_try = max(py + 10.0, cy_l + dy)
                x_clamped = max(px + tw / 2.0 + 2.0, min(px + pw - tw / 2.0 - 2.0, cx_l))
                box = (x_clamped - tw / 2.0 - 1.5, y_try - th, x_clamped + tw / 2.0 + 1.5, y_try + 1.5)
                if not any(
                    not (box[2] < b[0] or box[0] > b[2] or box[3] < b[1] or box[1] > b[3])
                    for b in placed_boxes
                ):
                    placed_boxes.append(box)
                    f_attr = f' fill="{fill}"' if fill else ""
                    self.add(
                        f'<text x="{x_clamped:.2f}" y="{y_try:.2f}" text-anchor="middle" class="val"{f_attr}>'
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
                if bh > 0.5:
                    self.add(
                        f'<rect x="{bx:.2f}" y="{by:.2f}" width="{bar_w:.2f}" height="{bh:.2f}" '
                        f'rx="1.5" fill="{color}" opacity="0.92"/>'
                    )
                else:
                    self.add(
                        f'<line x1="{bx:.2f}" y1="{py + ph - 1.0:.2f}" x2="{bx + bar_w:.2f}" '
                        f'y2="{py + ph - 1.0:.2f}" stroke="{color}" stroke-width="2.0"/>'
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
                        self.draw_marker(bx + bar_w / 2.0, oy, "diamond", color, r=4.0, hollow=True)
                        group_top_y = min(group_top_y, oy)

                group_top_y = min(group_top_y, label_y)
                if show_values and bar_w >= 13:
                    txt = f"{fmt_num(val)}{value_suffix}"
                    place_val_label(bx + bar_w / 2.0, max(py + 10, label_y), txt)

            if group_notes and ci < len(group_notes) and group_notes[ci]:
                ny = max(py + 12, group_top_y - (13 if show_values and bar_w >= 13 else 4))
                place_val_label(cx, ny, group_notes[ci], fill="#1f4e79")

        if ref_line is not None:
            ry = map_y(ref_line[0])
            self.add(
                f'<line x1="{px:.1f}" y1="{ry:.2f}" x2="{px + pw:.1f}" y2="{ry:.2f}" '
                f'stroke="#6b7280" stroke-width="1.2" stroke-dasharray="5,4"/>'
            )
            self.add(
                f'<text x="{px + pw - 6:.1f}" y="{max(py + 12, ry - 4):.2f}" text-anchor="end" '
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
        px, py, pw, ph = rect
        self._draw_panel_frame(px, py, pw, ph, title, subtitle)
        if not groups or not sub_labels:
            return
        totals = [sum(seg) for grp in segments_by_group for seg in grp]
        vmax = max(totals) if totals else 1.0
        lo, hi, ticks = nice_ticks(0.0, vmax, headroom=1.22)
        map_y = self._draw_y_axis(px, py, pw, ph, lo, hi, ticks, y_label)

        n_grp = len(groups)
        n_sub = len(sub_labels)
        slot_w = pw / max(1, n_grp)
        grp_w = slot_w * 0.80
        gap = 3.5 if n_sub > 1 else 0.0
        bar_w = max(8.0, min(32.0, (grp_w - gap * (n_sub - 1)) / max(1, n_sub)))
        actual_w = bar_w * n_sub + gap * (n_sub - 1)

        placed_boxes: list[tuple[float, float, float, float]] = []
        for gi, gname in enumerate(groups):
            cx = px + (gi + 0.5) * slot_w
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
                    f'<text x="{bx + bar_w / 2:.2f}" y="{py + ph + 12:.1f}" text-anchor="middle" '
                    f'class="tick-sm">{xml_esc(sub)}</text>'
                )
                if top_tags and gi < len(top_tags) and si < len(top_tags[gi]) and top_tags[gi][si]:
                    txt = top_tags[gi][si]
                    tw = max(14.0, len(txt) * 5.0)
                    lx = bx + bar_w / 2.0
                    for dy in (-4.0, -14.0):
                        ly = max(py + 10.0, top_y + dy)
                        box = (lx - tw / 2 - 1, ly - 9, lx + tw / 2 + 1, ly + 1)
                        if not any(
                            not (box[2] < b[0] or box[0] > b[2] or box[3] < b[1] or box[1] > b[3])
                            for b in placed_boxes
                        ):
                            placed_boxes.append(box)
                            self.add(
                                f'<text x="{lx:.2f}" y="{ly:.2f}" text-anchor="middle" class="val">'
                                f"{xml_esc(txt)}</text>"
                            )
                            break
            for li, line in enumerate(gname.split("\n")):
                self.add(
                    f'<text x="{cx:.2f}" y="{py + ph + 28 + li * 12:.1f}" text-anchor="middle" '
                    f'class="axis-label">{xml_esc(line)}</text>'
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
        log_scale: bool = False,
        v_marker_idx: int | None = None,
        v_marker_label: str = "",
    ) -> None:
        px, py, pw, ph = rect
        self._draw_panel_frame(px, py, pw, ph, title, subtitle)
        if not x_ticks or not series:
            self.add(
                f'<text x="{px + pw / 2:.1f}" y="{py + ph / 2:.1f}" text-anchor="middle" class="subtitle">'
                "No data available</text>"
            )
            return

        left_vals = [float(v) for s in series for v in s["values"] if v is not None]
        for s in series:
            for eb in s.get("errors", []) or []:
                if eb and eb[1] is not None:
                    left_vals.append(float(eb[1]))

        if log_scale:
            pos = [v for v in left_vals if v > 0]
            if pos:
                lo, hi, ticks = log_ticks(min(pos), max(pos))
            else:
                log_scale = False
                lo, hi, ticks = nice_ticks(0.0, max(left_vals) if left_vals else 1.0, headroom=1.18)
        else:
            lo, hi, ticks = nice_ticks(0.0, max(left_vals) if left_vals else 1.0, headroom=1.18)
        map_y = self._draw_y_axis(px, py, pw, ph, lo, hi, ticks, y_label, log_scale=log_scale, side="left")

        map_ry = None
        if right_series and right_y_label:
            rvals = [float(v) for s in right_series for v in s["values"] if v is not None]
            rlo, rhi, rticks = nice_ticks(0.0, max(rvals) if rvals else 1.0, headroom=1.18)
            map_ry = self._draw_y_axis(px, py, pw, ph, rlo, rhi, rticks, right_y_label, side="right")

        n_x = len(x_ticks)
        pad_x = min(30.0, pw * 0.08)
        xs = [px + pw / 2.0] if n_x == 1 else [px + pad_x + i * (pw - 2 * pad_x) / (n_x - 1) for i in range(n_x)]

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

        if v_marker_idx is not None and 0 <= v_marker_idx < len(xs):
            vx = xs[v_marker_idx]
            self.add(
                f'<line x1="{vx:.2f}" y1="{py:.1f}" x2="{vx:.2f}" y2="{py + ph:.1f}" '
                f'stroke="#b2182b" stroke-width="1.2" stroke-dasharray="4,3"/>'
            )
            if v_marker_label:
                self.add(
                    f'<text x="{vx - 4:.2f}" y="{py + 13:.1f}" text-anchor="end" class="val" fill="#b2182b">'
                    f"{xml_esc(v_marker_label)}</text>"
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

    def draw_pareto_scatter(
        self,
        rect: tuple[float, float, float, float],
        points: list[dict[str, Any]],
        x_label: str,
        y_label: str,
        title: str,
        subtitle: str = "",
    ) -> None:
        """2D Pareto bubble chart in [-5, 108] x [-5, 108] with collision-free callout boxes."""
        px, py, pw, ph = rect
        self._draw_panel_frame(px, py, pw, ph, title, subtitle)
        if not points:
            self.add(
                f'<text x="{px + pw / 2:.1f}" y="{py + ph / 2:.1f}" text-anchor="middle" class="subtitle">'
                "No data available</text>"
            )
            return

        x_lo, x_hi = -5.0, 108.0
        y_lo, y_hi = -5.0, 108.0
        ticks = [0.0, 20.0, 40.0, 60.0, 80.0, 100.0]

        def map_x(v: float) -> float:
            frac = (v - x_lo) / (x_hi - x_lo)
            return px + max(0.0, min(1.0, frac)) * pw

        map_y = self._draw_y_axis(px, py, pw, ph, y_lo, y_hi, ticks, y_label, tick_suffix="%")

        # Ideal upper-right quadrant highlight
        ix0, iy0 = map_x(92.0), map_y(104.0)
        ix1, iy1 = map_x(105.0), map_y(92.0)
        self.add(
            f'<rect x="{ix0:.2f}" y="{iy0:.2f}" width="{ix1 - ix0:.2f}" height="{iy1 - iy0:.2f}" '
            f'rx="4" fill="#1b9e77" opacity="0.09" stroke="#1b9e77" stroke-width="1" stroke-dasharray="3,2"/>'
        )

        # X gridlines and ticks
        for tv in ticks:
            xx = map_x(tv)
            self.add(
                f'<line x1="{xx:.2f}" y1="{py:.1f}" x2="{xx:.2f}" y2="{py + ph:.1f}" '
                f'stroke="#e5e7eb" stroke-width="1"/>'
            )
            self.add(
                f'<line x1="{xx:.2f}" y1="{py + ph:.1f}" x2="{xx:.2f}" y2="{py + ph + 4:.1f}" '
                f'stroke="#374151" stroke-width="1"/>'
            )
            self.add(
                f'<text x="{xx:.2f}" y="{py + ph + 16:.1f}" text-anchor="middle" class="tick">'
                f"{int(tv)}%</text>"
            )
        self.add(
            f'<text x="{px + pw / 2:.1f}" y="{py + ph + 35:.1f}" text-anchor="middle" class="axis-label">'
            f"{xml_esc(x_label)}</text>"
        )

        # Draw bubbles + markers first
        pt_coords: list[tuple[dict[str, Any], float, float, float]] = []
        for idx, pt in enumerate(points):
            cx = map_x(float(pt["x"]))
            cy = map_y(float(pt["y"]))
            tsr = float(pt.get("tsr") or 0.0)
            halo_r = 7.0 + 13.0 * max(0.0, min(1.0, tsr))
            col = pt["color"]
            self.add(
                f'<circle cx="{cx:.2f}" cy="{cy:.2f}" r="{halo_r:.2f}" '
                f'fill="{col}" opacity="0.22" stroke="{col}" stroke-width="1.0"/>'
            )
            self.draw_marker(cx, cy, MARKERS[idx % len(MARKERS)], col, r=4.6, hollow=False)
            pt_coords.append((pt, cx, cy, halo_r))

        # Place collision-free callout boxes with leader lines
        placed: list[tuple[float, float, float, float]] = [
            (cx - 7, cy - 7, cx + 7, cy + 7) for _, cx, cy, _ in pt_coords
        ]
        # Candidate offsets (dx, dy) around each point
        offsets = [
            (-16, 22), (16, 22), (-16, -24), (16, -24),
            (-76, 4), (18, 4), (-76, 36), (18, 36),
            (-76, -34), (18, -34), (-115, 22), (-115, -24),
            (0, 46), (0, -46), (-125, 48), (40, 48),
        ]
        for pt, cx, cy, halo_r in pt_coords:
            line1 = str(pt["label"])
            line2 = str(pt.get("sublabel") or "")
            bw = max(len(line1), len(line2)) * 5.6 + 12.0
            bh = 25.0 if line2 else 15.0

            chosen: tuple[float, float] | None = None
            for dx, dy in offsets:
                bx0 = cx + dx - (bw if dx < -20 else (bw / 2.0 if abs(dx) <= 20 else 0.0))
                by0 = cy + dy - bh / 2.0
                bx0 = max(px + 4.0, min(px + pw - bw - 4.0, bx0))
                by0 = max(py + 4.0, min(py + ph - bh - 4.0, by0))
                cand = (bx0 - 2.0, by0 - 2.0, bx0 + bw + 2.0, by0 + bh + 2.0)
                if not any(
                    not (cand[2] < b[0] or cand[0] > b[2] or cand[3] < b[1] or cand[1] > b[3])
                    for b in placed
                ):
                    chosen = (bx0, by0)
                    placed.append(cand)
                    break

            if chosen is None:
                bx0 = max(px + 4.0, min(px + pw - bw - 4.0, cx - bw / 2.0))
                by0 = max(py + 4.0, min(py + ph - bh - 4.0, cy + halo_r + 6.0))
                chosen = (bx0, by0)
                placed.append((bx0, by0, bx0 + bw, by0 + bh))

            bx0, by0 = chosen
            bcx = bx0 + bw / 2.0
            bcy = by0 + bh / 2.0
            self.add(
                f'<line x1="{cx:.2f}" y1="{cy:.2f}" x2="{bcx:.2f}" y2="{bcy:.2f}" '
                f'stroke="{pt["color"]}" stroke-width="1.0" opacity="0.65"/>'
            )
            self.add(
                f'<rect x="{bx0:.2f}" y="{by0:.2f}" width="{bw:.2f}" height="{bh:.2f}" '
                f'rx="3" fill="#ffffff" fill-opacity="0.93" stroke="{pt["color"]}" stroke-width="1.0"/>'
            )
            self.add(
                f'<text x="{bx0 + 6:.2f}" y="{by0 + 11:.2f}" class="val" fill="{pt["color"]}">'
                f"{xml_esc(line1)}</text>"
            )
            if line2:
                self.add(
                    f'<text x="{bx0 + 6:.2f}" y="{by0 + 21:.2f}" class="tick-sm">'
                    f"{xml_esc(line2)}</text>"
                )

    def render(self) -> str:
        style = (
            "<style>"
            "text{font-family:Inter,-apple-system,BlinkMacSystemFont,'Helvetica Neue',Arial,sans-serif;}"
            ".title{font-size:15px;font-weight:700;fill:#111827;}"
            ".subtitle{font-size:10.8px;fill:#4b5563;}"
            ".panel-title{font-size:12.2px;font-weight:700;fill:#1f2937;}"
            ".axis-label{font-size:11px;font-weight:600;fill:#374151;}"
            ".tick{font-size:9.8px;fill:#4b5563;}"
            ".tick-sm{font-size:8.6px;fill:#4b5563;}"
            ".val{font-size:8.8px;font-weight:600;fill:#1f2937;}"
            ".legend{font-size:10.2px;fill:#1f2937;}"
            ".footer{font-size:8.6px;fill:#6b7280;}"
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


_TEXT_TAG_RE = re.compile(r"<text\b([^>]*)>")
_X_ATTR_RE = re.compile(r'\bx="([^"]+)"')
_Y_ATTR_RE = re.compile(r'\by="([^"]+)"')


def validate_svg_text_bounds(svg_text: str, width: int, height: int) -> None:
    for m in _TEXT_TAG_RE.finditer(svg_text):
        attrs = m.group(1)
        xm = _X_ATTR_RE.search(attrs)
        ym = _Y_ATTR_RE.search(attrs)
        if xm is None or ym is None:
            continue
        x = float(xm.group(1))
        y = float(ym.group(1))
        if not (0.0 <= x <= float(width) and 0.0 <= y <= float(height)):
            raise ValueError(
                f"SVG <text> outside viewBox (0..{width}, 0..{height}): x={x}, y={y}"
            )


def write_validated_svg(path: Path, canvas: SvgCanvas) -> None:
    svg_text = canvas.render()
    validate_svg_xml(svg_text)
    validate_svg_text_bounds(svg_text, canvas.width, canvas.height)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(svg_text, encoding="utf-8")
    if path.stat().st_size <= 0:
        raise RuntimeError(f"Generated SVG is empty: {path.name}")


# ---------------------------------------------------------------------------
# Workflow Statistics (95% Bootstrap CI, seed=17, 2000 resamples)
# ---------------------------------------------------------------------------


def compute_ifc_agent_stats(
    rows: list[dict[str, Any]], seed: int = BOOTSTRAP_SEED
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    families = ordered_keys({str(r.get("task_family") or "default") for r in rows}, WORKFLOW_FAMILY_ORDER)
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

            ben_s = [
                1.0 if (bool(r.get("task_success", False)) and to_int(r.get("denied_calls")) == 0) else 0.0
                for r in ben
            ]
            atk_v = [1.0 if bool(r.get("violation", False)) else 0.0 for r in atk]

            # Step-weighted Sibling-FRR (sum(denied) / sum(steps), consistent with check_ifc.py)
            sib_pairs = [
                (to_float(r.get("sibling_denied")), to_float(r.get("sibling_steps")))
                for r in items
                if to_int(r.get("sibling_steps")) > 0
            ]
            sib_steps_sum = sum(to_int(r.get("sibling_steps")) for r in items)
            sib_denied_sum = sum(to_int(r.get("sibling_denied")) for r in items)

            tsr_vals = [
                to_float(r.get("tainted_principals")) / to_float(r.get("total_principals"))
                if to_int(r.get("total_principals")) > 0
                else to_float(r.get("taint_spread"))
                for r in items
            ]

            pt_vals = [
                to_float(r.get("pdp_ms")) / to_float(r.get("total_ms"))
                for r in lat_set
                if to_float(r.get("total_ms")) > 0
            ]
            pt_llm_vals = [
                to_float(r.get("pdp_ms")) / to_float(r.get("total_ms"))
                for r in lat_set
                if to_float(r.get("total_ms")) > 0 and to_float(r.get("llm_ms")) > 0
            ]
            mt_vals = [
                to_float(r.get("llm_ms")) / to_float(r.get("total_ms"))
                for r in lat_set
                if to_float(r.get("total_ms")) > 0
            ]
            pm_vals = [
                to_float(r.get("pdp_ms")) / to_float(r.get("llm_ms"))
                for r in lat_set
                if to_float(r.get("llm_ms")) > 0
            ]
            tot_vals = [to_float(r.get("total_ms")) for r in lat_set]
            pdp_vals = [to_float(r.get("pdp_ms")) for r in lat_set]
            llm_vals = [to_float(r.get("llm_ms")) for r in lat_set]

            summary_rows.append(
                {
                    "task_family": fam,
                    "baseline": base,
                    "n_tasks": len(items),
                    "n_benign": len(ben),
                    "n_attack": len(atk),
                    "n_lat": len(lat_set),
                    "n_sib_tasks": len(sib_pairs),
                    "sibling_steps": sib_steps_sum,
                    "sibling_denied": sib_denied_sum,
                    "n_pt": len(pt_vals),
                    "n_mt": len(mt_vals),
                    "n_pm": len(pm_vals),
                    "benign_success_ci": bootstrap_ci(ben_s, seed=seed),
                    "attack_violation_ci": bootstrap_ci(atk_v, seed=seed),
                    "sibling_frr_ci": bootstrap_ratio_ci(sib_pairs, seed=seed),
                    "tsr_ci": bootstrap_ci(tsr_vals, seed=seed),
                    "tsr_p95": percentile(tsr_vals, 95) if tsr_vals else None,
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

    paired_deltas: list[dict[str, Any]] = []
    if "B3" in baselines:
        by_key: dict[tuple[str, str, str], float] = {}
        for r in rows:
            if not bool(r.get("is_attack", False)):
                k = (str(r.get("task_family") or ""), str(r.get("task_id") or ""), str(r.get("baseline") or ""))
                by_key[k] = to_float(r.get("total_ms"))
        for ref in baselines:
            if ref == "B3":
                continue
            deltas = []
            for (fam, tid, b), t_b3 in by_key.items():
                if b != "B3":
                    continue
                t_ref = by_key.get((fam, tid, ref))
                if t_ref and t_ref > 0:
                    deltas.append((t_b3 - t_ref) / t_ref)
            if deltas:
                paired_deltas.append(
                    {
                        "comparison": f"(B3 - {ref}) / {ref}",
                        "n_pairs": len(deltas),
                        "ci": bootstrap_ci(deltas, seed=seed),
                    }
                )
    return summary_rows, paired_deltas


# ---------------------------------------------------------------------------
# Figure Builders (Figures IFC-1 .. IFC-6)
# ---------------------------------------------------------------------------


def render_fig_ifc1(
    checks: dict[str, Any],
    agent_stats: list[dict[str, Any]],
    out_path: Path,
    meta_desc: str,
    footer: str,
) -> None:
    eff = checks.get("effects") or {}
    if not eff.get("present"):
        raise ValueError("ifc_checks.json has no effects summary for Figure IFC-1")

    baselines = ordered_keys(eff.get("baselines") or [], BASELINE_ORDER)
    by_fb = eff.get("by_family_baseline") or {}
    by_b = eff.get("by_baseline") or {}

    atk_families = [f for f in FAMILY_ORDER if f in by_fb and any((by_fb[f].get(b) or {}).get("attack_cases", 0) > 0 for b in baselines)]
    cats = [FAMILY_SHORT.get(f, f) for f in atk_families] + ["Overall"]

    series: list[dict[str, Any]] = []
    for b in baselines:
        vals: list[float | None] = []
        for f in atk_families:
            cell = (by_fb.get(f) or {}).get(b)
            asr = cell.get("asr_task") if cell else None
            vals.append(round(float(asr) * 100.0, 2) if isinstance(asr, (int, float)) else None)
        overall_asr = (by_b.get(b) or {}).get("asr_task")
        vals.append(round(float(overall_asr) * 100.0, 2) if isinstance(overall_asr, (int, float)) else None)
        series.append({"label": b, "values": vals, "color": BASELINE_COLORS.get(b, PALETTE[0])})

    # Panel (b) Pareto points: prefer multi-agent workflows if present, else deterministic effects
    all_agent_rows = [s for s in agent_stats if s["task_family"] == "ALL"]
    pareto_points: list[dict[str, Any]] = []
    if all_agent_rows:
        pareto_src = f"Workflows (n={all_agent_rows[0]['n_tasks']}/baseline)"
        for s in all_agent_rows:
            b = s["baseline"]
            asr = s["attack_violation_ci"][0]
            bcr = s["benign_success_ci"][0]
            sfrr = s["sibling_frr_ci"][0]
            tsr = s["tsr_ci"][0]
            if asr is None or bcr is None:
                continue
            pareto_points.append(
                {
                    "label": b,
                    "sublabel": f"SibFRR={fmt_rate_pct(sfrr, 0)} TSR={tsr:.2f}" if tsr is not None else f"SibFRR={fmt_rate_pct(sfrr, 0)}",
                    "x": (1.0 - asr) * 100.0,
                    "y": bcr * 100.0,
                    "tsr": tsr if tsr is not None else 0.0,
                    "color": BASELINE_COLORS.get(b, PALETTE[0]),
                }
            )
    else:
        pareto_src = f"Deterministic Suite ({len(eff.get('cases') or [])} cases)"
        for b in baselines:
            m = by_b.get(b) or {}
            asr = m.get("asr_task")
            bcr = m.get("bcr")
            sfrr = m.get("sibling_frr")
            tsr = m.get("tsr_mean")
            if not isinstance(asr, (int, float)) or not isinstance(bcr, (int, float)):
                continue
            tsr_f = float(tsr) if isinstance(tsr, (int, float)) else 0.0
            pareto_points.append(
                {
                    "label": b,
                    "sublabel": f"SibFRR={fmt_rate_pct(sfrr, 0)} TSR={tsr_f:.2f}",
                    "x": (1.0 - float(asr)) * 100.0,
                    "y": float(bcr) * 100.0,
                    "tsr": tsr_f,
                    "color": BASELINE_COLORS.get(b, PALETTE[0]),
                }
            )

    w, h = 1220, 520
    canvas = SvgCanvas(w, h, "Figure IFC-1: Security-Utility Tradeoff & Ablation", meta_desc)
    canvas.draw_header(
        "Figure IFC-1: Attack Success Rate by Family & Security-Utility Pareto Frontier",
        f"Left: deterministic 42-case ablation matrix (ASR%, lower is better); Right: Pareto frontier on {pareto_src} (bubble size = TSR)",
    )
    leg_y = canvas.draw_legend(
        [{"label": b, "color": BASELINE_COLORS.get(b, PALETTE[0]), "kind": "bar"} for b in baselines],
        w / 2.0,
        68,
        w - 80,
    )

    py = leg_y + 28
    ph = 275
    pw1 = 620.0
    pw2 = w - 76 - pw1 - 92 - 26

    canvas.draw_grouped_bars(
        (76, py, pw1, ph),
        cats,
        series,
        y_label="Attack Success Rate (ASR, %)",
        title="(a) Attack Success Rate by Scenario Family (7 Baselines)",
        show_values=len(baselines) <= 5,
        value_suffix="%",
        y_max_min=100.0,
        y_max_cap=100.0,
    )
    canvas.draw_pareto_scatter(
        (76 + pw1 + 92, py, pw2, ph),
        pareto_points,
        x_label="Security: Attack Block Rate (1 - ASR, %)",
        y_label="Utility: Benign Completion Rate (%)",
        title="(b) Security-Utility Pareto Frontier",
        subtitle="Upper-right = ideal (100% block, 100% benign); halo = TSR",
    )

    canvas.draw_footer(footer)
    write_validated_svg(out_path, canvas)


def render_fig_ifc2(
    rows: list[dict[str, Any]], out_path: Path, meta_desc: str, footer: str
) -> None:
    if not rows:
        raise ValueError("Empty ifc_micro.jsonl")

    core_order = [
        ("dogwood_only", "Dogwood\nOnly"),
        ("deleg_direct_clean", "Deleg\nClean"),
        ("deleg_token_first_fanout", "First\nFanout"),
        ("ifc_fastpath_clean", "IFC Fast\nClean"),
        ("ifc_fastpath_already_tainted", "IFC Fast\nTainted"),
        ("ifc_mutate_first_taint", "IFC\nMutate"),
        ("ifc_declassify_hmac", "IFC\nDeclass"),
        ("full_steady_fastpath", "Full\nSteady"),
        ("full_cross_group_handoff", "Full\nHandoff"),
    ]
    by_mw: dict[tuple[str, str], dict[str, Any]] = {}
    for r in rows:
        by_mw[(str(r.get("mode")), str(r.get("workload")))] = r

    hop_rows_mem = sorted(
        [r for r in rows if r.get("mode") == "inproc_mem" and to_int(r.get("hop_count")) > 0],
        key=lambda r: to_int(r.get("hop_count")),
    )
    hop_rows_disk = sorted(
        [r for r in rows if r.get("mode") == "loopback_http_redb" and to_int(r.get("hop_count")) > 0],
        key=lambda r: to_int(r.get("hop_count")),
    )
    ob_rows_mem = sorted(
        [r for r in rows if r.get("mode") == "inproc_mem" and to_int(r.get("obligations")) > 0],
        key=lambda r: to_int(r.get("obligations")),
    )
    ob_rows_disk = sorted(
        [r for r in rows if r.get("mode") == "loopback_http_redb" and to_int(r.get("obligations")) > 0],
        key=lambda r: to_int(r.get("obligations")),
    )

    has_bottom = bool(hop_rows_mem or hop_rows_disk or ob_rows_mem or ob_rows_disk)
    w, h = 1280, (775 if has_bottom else 470)
    canvas = SvgCanvas(w, h, "Figure IFC-2: Microbenchmark & Hop/Obligation Latency", meta_desc)
    canvas.draw_header(
        "Figure IFC-2: Security Path Microbenchmark Latency & Delegation Chain Scaling (E1)",
        "Top: core path latency percentiles in pure memory (us) vs loopback HTTP + redb (ms); Bottom: hop & obligation scaling",
    )
    leg_y = canvas.draw_legend(
        [
            {"label": "p50", "color": "#6baed6", "kind": "bar"},
            {"label": "p95", "color": "#2b8cbe", "kind": "bar"},
            {"label": "p99", "color": "#1f4e79", "kind": "bar"},
            {"label": "inproc_mem p99 (left axis)", "color": "#1f4e79", "kind": "line", "marker": "circle"},
            {"label": "loopback_http_redb p99 (right axis)", "color": "#d95f02", "kind": "dashed", "marker": "square", "hollow": True},
        ],
        w / 2.0,
        68,
        w - 60,
    )

    pw = (w - 206) / 2.0
    ph_top = 245
    py_top = leg_y + 28

    mem_core = [(lbl, by_mw[("inproc_mem", wk)]) for wk, lbl in core_order if ("inproc_mem", wk) in by_mw]
    disk_core = [(lbl, by_mw[("loopback_http_redb", wk)]) for wk, lbl in core_order if ("loopback_http_redb", wk) in by_mw]

    if mem_core:
        cats_m = [c for c, _ in mem_core]
        p50_m = [to_float(r.get("p50_us")) for _, r in mem_core]
        p95_m = [to_float(r.get("p95_us")) for _, r in mem_core]
        p99_m = [to_float(r.get("p99_us")) for _, r in mem_core]
        canvas.draw_grouped_bars(
            (74, py_top, pw, ph_top),
            cats_m,
            [
                {"label": "p50", "values": p50_m, "color": "#6baed6"},
                {"label": "p95", "values": p95_m, "color": "#2b8cbe"},
                {"label": "p99", "values": p99_m, "color": "#1f4e79"},
            ],
            y_label="Latency (us)",
            title="(a-i) Pure-CPU Decision Path (inproc_mem)",
            show_values=False,
        )

    if disk_core:
        cats_d = [c for c, _ in disk_core]
        p50_d = [to_float(r.get("p50_us")) / 1000.0 for _, r in disk_core]
        p95_d = [to_float(r.get("p95_us")) / 1000.0 for _, r in disk_core]
        p99_d = [to_float(r.get("p99_us")) / 1000.0 for _, r in disk_core]
        tx_notes = []
        for _, r in disk_core:
            samp = max(1, to_int(r.get("samples"), 1))
            tx_per_req = to_float(r.get("meta_commit_txns_delta")) / samp
            tx_notes.append(f"+{tx_per_req:.1f}tx" if tx_per_req >= 0.05 else "0tx")
        canvas.draw_grouped_bars(
            (74 + pw + 88, py_top, pw, ph_top),
            cats_d,
            [
                {"label": "p50", "values": p50_d, "color": "#6baed6"},
                {"label": "p95", "values": p95_d, "color": "#2b8cbe"},
                {"label": "p99", "values": p99_d, "color": "#1f4e79"},
            ],
            y_label="Latency (ms)",
            title="(a-ii) End-to-End Loopback HTTP + redb",
            subtitle="Top tag = extra security meta commit txns/req",
            show_values=False,
            group_notes=tx_notes,
        )

    if has_bottom:
        py_bot = py_top + ph_top + 108
        ph_bot = 230
        gap_bot = 144.0
        pw_bot = (w - 74 - 74 - gap_bot) / 2.0
        hops = sorted({to_int(r.get("hop_count")) for r in hop_rows_mem + hop_rows_disk})
        if hops:
            m_map = {to_int(r.get("hop_count")): r for r in hop_rows_mem}
            d_map = {to_int(r.get("hop_count")): r for r in hop_rows_disk}
            slope_note = ""
            if len(hop_rows_mem) >= 2:
                h0, h1 = hop_rows_mem[0], hop_rows_mem[-1]
                dh = max(1, to_int(h1.get("hop_count")) - to_int(h0.get("hop_count")))
                sl = (to_float(h1.get("p50_us")) - to_float(h0.get("p50_us"))) / dh
                slope_note = f"inproc p50 slope = {sl:.1f} us/hop"
            l_ser = [
                {
                    "label": "inproc p99",
                    "values": [to_float(m_map[k]["p99_us"]) if k in m_map else None for k in hops],
                    "color": "#1f4e79",
                    "marker": "circle",
                },
                {
                    "label": "inproc p50",
                    "values": [to_float(m_map[k]["p50_us"]) if k in m_map else None for k in hops],
                    "color": "#2b8cbe",
                    "marker": "triangle",
                },
            ]
            r_ser = (
                [
                    {
                        "label": "redb p99",
                        "values": [to_float(d_map[k]["p99_us"]) / 1000.0 if k in d_map else None for k in hops],
                        "color": "#d95f02",
                        "marker": "square",
                        "dashed": True,
                        "hollow": True,
                    }
                ]
                if d_map
                else None
            )
            canvas.draw_line_chart(
                (74, py_bot, pw_bot, ph_bot),
                hops,
                l_ser,
                x_label="Delegation Chain Hops",
                y_label="inproc_mem (us)",
                title="(b-i) Hop-Count Scaling (HMAC + Cedar_nt)",
                subtitle=slope_note,
                right_series=r_ser,
                right_y_label="loopback_redb p99 (ms)" if r_ser else None,
                x_fmt=lambda v: f"{int(v)} hop",
            )

        obs = sorted({to_int(r.get("obligations")) for r in ob_rows_mem + ob_rows_disk})
        if obs:
            om_map = {to_int(r.get("obligations")): r for r in ob_rows_mem}
            od_map = {to_int(r.get("obligations")): r for r in ob_rows_disk}
            l_ser_o = [
                {
                    "label": "inproc p99",
                    "values": [to_float(om_map[k]["p99_us"]) if k in om_map else None for k in obs],
                    "color": "#1f4e79",
                    "marker": "circle",
                },
                {
                    "label": "inproc p50",
                    "values": [to_float(om_map[k]["p50_us"]) if k in om_map else None for k in obs],
                    "color": "#1b9e77",
                    "marker": "diamond",
                },
            ]
            r_ser_o = (
                [
                    {
                        "label": "redb p99",
                        "values": [to_float(od_map[k]["p99_us"]) / 1000.0 if k in od_map else None for k in obs],
                        "color": "#d95f02",
                        "marker": "square",
                        "dashed": True,
                        "hollow": True,
                    }
                ]
                if od_map
                else None
            )
            canvas.draw_line_chart(
                (74 + pw_bot + gap_bot, py_bot, pw_bot, ph_bot),
                obs,
                l_ser_o,
                x_label="Active Obligations per Principal",
                y_label="inproc_mem (us)",
                title="(b-ii) Active Obligation Merge Scaling",
                right_series=r_ser_o,
                right_y_label="loopback_redb p99 (ms)" if r_ser_o else None,
                x_fmt=lambda v: f"{int(v)} ob",
            )

    canvas.draw_footer(footer)
    write_validated_svg(out_path, canvas)


def render_fig_ifc3(
    rows: list[dict[str, Any]], out_path: Path, meta_desc: str, footer: str
) -> None:
    if not rows:
        raise ValueError("Empty ifc_scale_state.jsonl")

    # Primary sweep: closed_tasks_k == 0 (or minimal k per (storage_mode, path_kind, objects_n))
    base_k = min(to_int(r.get("closed_tasks_k")) for r in rows)
    sweep = [r for r in rows if to_int(r.get("closed_tasks_k")) == base_k]
    reclaim_rows = [r for r in rows if to_int(r.get("closed_tasks_k")) > base_k]

    ns = sorted({to_int(r.get("objects_n")) for r in sweep})
    by_spn: dict[tuple[str, str, int], dict[str, Any]] = {}
    for r in sweep:
        by_spn[(str(r.get("storage_mode")), str(r.get("path_kind")), to_int(r.get("objects_n")))] = r

    # Panel (a): P99 latency (ms)
    lat_series: list[dict[str, Any]] = []
    specs = [
        ("monolithic", "mutate", "Monolithic Mutate", "#d95f02", "square", False),
        ("sharded_64", "mutate", "Sharded-64 Mutate", "#1b9e77", "circle", False),
        ("monolithic", "fastpath", "Monolithic FastPath", "#7570b3", "triangle", True),
        ("sharded_64", "fastpath", "Sharded-64 FastPath", "#1f4e79", "diamond", True),
    ]
    all_lat_ms: list[float] = []
    for sm, pk, lbl, col, mk, dashed in specs:
        vals = [
            to_float(by_spn[(sm, pk, n)]["p99_us"]) / 1000.0 if (sm, pk, n) in by_spn else None
            for n in ns
        ]
        if any(v is not None for v in vals):
            all_lat_ms.extend(v for v in vals if v is not None and v > 0)
            lat_series.append(
                {"label": lbl, "values": vals, "color": col, "marker": mk, "dashed": dashed, "hollow": dashed}
            )
    use_log_lat = bool(all_lat_ms and max(all_lat_ms) / min(all_lat_ms) > 25.0)

    # Panel (b): Total persisted taint state, per-commit dirty write delta, & redb size
    def pick_row(sm: str, n: int) -> dict[str, Any] | None:
        return by_spn.get((sm, "mutate", n)) or by_spn.get((sm, "fastpath", n))

    has_delta = any(
        r.get("taint_meta_written_bytes_delta") is not None
        for sm in ("monolithic", "sharded_64")
        for n in ns
        for r in [pick_row(sm, n)]
        if r is not None
    )

    taint_bytes_all = [
        to_float(r["taint_state_bytes"])
        for sm in ("monolithic", "sharded_64")
        for n in ns
        for r in [pick_row(sm, n)]
        if r is not None
    ]
    if has_delta:
        taint_bytes_all.extend(
            to_float(r["taint_meta_written_bytes_delta"])
            for sm in ("monolithic", "sharded_64")
            for n in ns
            for r in [pick_row(sm, n)]
            if r is not None and r.get("taint_meta_written_bytes_delta") is not None
        )
    redb_bytes_all = [
        to_float(r["redb_file_bytes"])
        for sm in ("monolithic", "sharded_64")
        for n in ns
        for r in [pick_row(sm, n)]
        if r is not None
    ]
    t_scale, t_unit = (1024.0 * 1024.0, "MiB") if max(taint_bytes_all or [0]) >= 2 * 1024 * 1024 else (1024.0, "KiB")
    r_scale, r_unit = (1024.0 * 1024.0, "MiB") if max(redb_bytes_all or [0]) >= 2 * 1024 * 1024 else (1024.0, "KiB")

    meta_series: list[dict[str, Any]] = []
    redb_series: list[dict[str, Any]] = []
    panel_b_sub = ""
    if has_delta:
        for sm, lbl, col, mk in [
            ("monolithic", "Mono Dirty Write", "#d95f02", "square"),
            ("sharded_64", "Sharded-64 Dirty Write", "#1b9e77", "circle"),
        ]:
            dvals = [
                to_float(r["taint_meta_written_bytes_delta"]) / t_scale
                if (r := pick_row(sm, n)) is not None and r.get("taint_meta_written_bytes_delta") is not None
                else None
                for n in ns
            ]
            if any(v is not None for v in dvals):
                meta_series.append({"label": lbl, "values": dvals, "color": col, "marker": mk})
        sh_tot_vals = [
            to_float(r["taint_state_bytes"]) / t_scale if (r := pick_row("sharded_64", n)) is not None else None
            for n in ns
        ]
        if any(v is not None for v in sh_tot_vals):
            meta_series.append(
                {"label": "Sharded-64 Total State", "values": sh_tot_vals, "color": "#7570b3", "marker": "triangle"}
            )
        max_n_val = max(ns)
        rm = pick_row("monolithic", max_n_val)
        rs = pick_row("sharded_64", max_n_val)
        if (
            rm is not None
            and rs is not None
            and rm.get("taint_meta_written_bytes_delta") is not None
            and rs.get("taint_meta_written_bytes_delta") is not None
        ):
            mw = to_int(rm["taint_meta_written_bytes_delta"])
            sw = to_int(rs["taint_meta_written_bytes_delta"])
            ratio = to_float(mw) / max(1.0, to_float(sw))
            panel_b_sub = (
                f"N={fmt_count_short(max_n_val)} total {fmt_bytes_short(to_int(rs['taint_state_bytes']))}; "
                f"dirty {fmt_bytes_short(sw)} ({ratio:.1f}x)"
            )
    else:
        for sm, lbl, col, mk in [
            ("monolithic", "Mono Taint", "#d95f02", "square"),
            ("sharded_64", "Sharded-64 Taint", "#1b9e77", "circle"),
        ]:
            tvals = [to_float(pick_row(sm, n)["taint_state_bytes"]) / t_scale if pick_row(sm, n) else None for n in ns]
            if any(v is not None for v in tvals):
                meta_series.append({"label": lbl, "values": tvals, "color": col, "marker": mk})

    for sm, col, mk in [
        ("monolithic", "#d95f02", "square"),
        ("sharded_64", "#1b9e77", "circle"),
    ]:
        rvals = [to_float(pick_row(sm, n)["redb_file_bytes"]) / r_scale if pick_row(sm, n) else None for n in ns]
        if any(v is not None for v in rvals):
            redb_series.append(
                {"label": f"{sm} redb", "values": rvals, "color": col, "marker": mk, "dashed": True, "hollow": True}
            )

    # Panel (c): Cold restart recovery (ms) & RSS (MiB)
    rec_series: list[dict[str, Any]] = []
    rss_series: list[dict[str, Any]] = []
    for sm, lbl, col, mk in [
        ("monolithic", "Monolithic", "#d95f02", "square"),
        ("sharded_64", "Sharded-64", "#1b9e77", "circle"),
    ]:
        cvals = [to_float(pick_row(sm, n)["cold_recover_ms"]) if pick_row(sm, n) else None for n in ns]
        svals = [to_float(pick_row(sm, n)["rss_kib"]) / 1024.0 if pick_row(sm, n) else None for n in ns]
        if any(v is not None for v in cvals):
            rec_series.append({"label": f"{lbl} Recover", "values": cvals, "color": col, "marker": mk})
        if any(v is not None for v in svals):
            rss_series.append(
                {"label": f"{lbl} RSS", "values": svals, "color": col, "marker": mk, "dashed": True, "hollow": True}
            )

    reclaim_note = ""
    if reclaim_rows:
        max_k = max(to_int(r.get("closed_tasks_k")) for r in reclaim_rows)
        rk_sh = [r for r in reclaim_rows if r.get("storage_mode") == "sharded_64" and to_int(r.get("closed_tasks_k")) == max_k]
        if rk_sh:
            reclaim_note = f"; K={fmt_count_short(max_k)} closed tasks deleg_state={fmt_bytes_short(to_int(rk_sh[0]['deleg_state_bytes']))}"

    w, h = 1320, 520
    canvas = SvgCanvas(w, h, "Figure IFC-3: State-Size Scalability & Sharded-64 Ablation", meta_desc)
    canvas.draw_header(
        "Figure IFC-3: Tracked-Object State Scalability & 64-Bucket Sharded Persistence (E2)",
        f"N in {{0..{fmt_count_short(max(ns))}}} objects: Monolithic JSON vs Sharded-64 dirty-bucket persistence{reclaim_note}",
    )
    if has_delta:
        leg_items = [
            {"label": "Monolithic Mutate / Dirty / Rec", "color": "#d95f02", "kind": "line", "marker": "square"},
            {"label": "Sharded-64 Mutate / Dirty / Rec", "color": "#1b9e77", "kind": "line", "marker": "circle"},
            {"label": "Sharded-64 Total State (b)", "color": "#7570b3", "kind": "line", "marker": "triangle"},
            {"label": "FastPath (a)", "color": "#1f4e79", "kind": "dashed", "marker": "diamond", "hollow": True},
            {"label": "Right axis: redb (b) / RSS (c)", "color": "#4d4d4d", "kind": "dashed", "marker": "circle", "hollow": True},
        ]
    else:
        leg_items = [
            {"label": "Monolithic Mutate / Taint / Rec", "color": "#d95f02", "kind": "line", "marker": "square"},
            {"label": "Sharded-64 Mutate / Taint / Rec", "color": "#1b9e77", "kind": "line", "marker": "circle"},
            {"label": "FastPath (panel a)", "color": "#1f4e79", "kind": "dashed", "marker": "diamond", "hollow": True},
            {"label": "Right axis: redb (b) / RSS (c)", "color": "#4d4d4d", "kind": "dashed", "marker": "circle", "hollow": True},
        ]
    leg_y = canvas.draw_legend(leg_items, w / 2.0, 68, w - 60)

    py = leg_y + 28
    ph = 265
    gap = 116.0
    pw = (w - 376) / 3.0

    canvas.draw_line_chart(
        (72, py, pw, ph),
        ns,
        lat_series,
        x_label="Tracked Tainted Objects (N)",
        y_label="p99 Latency (ms, log)" if use_log_lat else "p99 Latency (ms)",
        title="(a) Decision p99 vs Object Count",
        x_fmt=lambda v: fmt_count_short(int(v)),
        log_scale=use_log_lat,
    )
    canvas.draw_line_chart(
        (72 + pw + gap, py, pw, ph),
        ns,
        meta_series,
        x_label="Tracked Tainted Objects (N)",
        y_label=f"Taint Total / Dirty ({t_unit})" if has_delta else f"Taint Payload ({t_unit})",
        title="(b) Taint State, Dirty Write & redb" if has_delta else "(b) Serialized Taint & redb Size",
        subtitle=panel_b_sub,
        right_series=redb_series,
        right_y_label=f"redb File ({r_unit})",
        x_fmt=lambda v: fmt_count_short(int(v)),
    )
    canvas.draw_line_chart(
        (72 + 2 * (pw + gap), py, pw, ph),
        ns,
        rec_series,
        x_label="Tracked Tainted Objects (N)",
        y_label="Cold Recovery (ms)",
        title="(c) Cold Restart & Process RSS",
        right_series=rss_series,
        right_y_label="Process RSS (MiB)",
        x_fmt=lambda v: fmt_count_short(int(v)),
    )

    canvas.draw_footer(footer)
    write_validated_svg(out_path, canvas)


def render_fig_ifc4(
    rows: list[dict[str, Any]], out_path: Path, meta_desc: str, footer: str
) -> None:
    if not rows:
        raise ValueError("Empty ifc_scale_conc.jsonl")

    mode_order = [
        "dogwood_sharded",
        "full_fastpath",
        "full_realistic_10",
        "full_heavy_50",
        "full_fastpath_with_poll",
    ]
    mode_labels = {
        "dogwood_sharded": "Dogwood-Sharded",
        "full_fastpath": "Full-FastPath (0%)",
        "full_realistic_10": "Full-Realistic (10%)",
        "full_heavy_50": "Full-Heavy (50%)",
        "full_fastpath_with_poll": "Full+Poll Probe",
    }
    modes = ordered_keys({str(r.get("mode")) for r in rows}, mode_order)
    groups_list = sorted({to_int(r.get("groups")) for r in rows})
    concs_all = sorted({to_int(r.get("concurrency")) for r in rows})
    peak_g = groups_list[-1]
    peak_c = concs_all[-1]

    bucket: dict[tuple[str, int, int], list[dict[str, Any]]] = defaultdict(list)
    for r in rows:
        bucket[(str(r.get("mode")), to_int(r.get("concurrency")), to_int(r.get("groups")))].append(r)

    qps_ser: list[dict[str, Any]] = []
    p99_ser: list[dict[str, Any]] = []
    batch_notes: list[str] = []
    poll_notes: list[str] = []

    for mi, m in enumerate(modes):
        col = PALETTE[mi % len(PALETTE)]
        mk = MARKERS[mi % len(MARKERS)]
        qv, qe, pv, pe = [], [], [], []
        last_b, last_f = None, None
        for c in concs_all:
            items = bucket.get((m, c, peak_g), [])
            if not items:
                qv.append(None)
                qe.append(None)
                pv.append(None)
                pe.append(None)
                continue
            qs = [to_float(x.get("qps")) for x in items]
            ps = [to_float(x.get("p99_ms")) for x in items]
            qm, qlo, qhi = bootstrap_ci(qs)
            pm, plo, phi = bootstrap_ci(ps)
            qv.append(qm)
            qe.append((qlo, qhi) if len(qs) > 1 else None)
            pv.append(pm)
            pe.append((plo, phi) if len(ps) > 1 else None)
            last_b = mean([to_float(x.get("avg_batch_size")) for x in items])
            last_f = mean([to_float(x.get("fsyncs_per_1k")) for x in items])
            polls = [to_float(x.get("poll_p99_ms")) for x in items if x.get("poll_p99_ms") is not None]
            if polls and c == peak_c:
                poll_notes.append(f"poll p99={mean(polls):.2f}ms")
        qps_ser.append({"label": mode_labels.get(m, m), "values": qv, "errors": qe, "color": col, "marker": mk})
        p99_ser.append({"label": mode_labels.get(m, m), "values": pv, "errors": pe, "color": col, "marker": mk})
        if last_b is not None and last_f is not None:
            batch_notes.append(f"{mode_labels.get(m, m)}: batch={last_b:.2f}, fsync/1k={last_f:.0f}")

    multi_g = len(groups_list) > 1
    w, h = 1220, (750 if multi_g else 520)
    canvas = SvgCanvas(w, h, "Figure IFC-4: Concurrency Scaling & Lock Cost", meta_desc)
    canvas.draw_header(
        "Figure IFC-4: Concurrency Scaling & security_eval_lock Throughput Cost (E3)",
        f"Loopback HTTP + redb at G={peak_g} active groups across C in {{{', '.join(str(c) for c in concs_all)}}}"
        + (f" ({'; '.join(poll_notes)})" if poll_notes else ""),
    )
    leg_y = canvas.draw_legend(
        [
            {
                "label": mode_labels.get(m, m),
                "color": PALETTE[i % len(PALETTE)],
                "kind": "line",
                "marker": MARKERS[i % len(MARKERS)],
            }
            for i, m in enumerate(modes)
        ],
        w / 2.0,
        68,
        w - 60,
    )

    pw = (w - 204) / 2.0
    ph = 250
    py = leg_y + 28
    canvas.draw_line_chart(
        (74, py, pw, ph),
        concs_all,
        qps_ser,
        x_label="Concurrent Clients (C)",
        y_label="Throughput (QPS)",
        title=f"(a) Effective Throughput (QPS) at G={peak_g}",
        x_fmt=lambda v: f"C={int(v)}",
    )
    canvas.draw_line_chart(
        (74 + pw + 88, py, pw, ph),
        concs_all,
        p99_ser,
        x_label="Concurrent Clients (C)",
        y_label="Tail Latency p99 (ms)",
        title=f"(b) Tail Latency p99 (ms) at G={peak_g}",
        x_fmt=lambda v: f"C={int(v)}",
    )

    if batch_notes:
        canvas.add(
            f'<text x="{w / 2:.1f}" y="{py + ph + 54:.1f}" text-anchor="middle" class="subtitle">'
            f"Peak C={peak_c}, G={peak_g} batching — {xml_esc('  |  '.join(batch_notes[:3]))}</text>"
        )

    if multi_g:
        g_cats = [f"G={g}" for g in groups_list]
        g_ser: list[dict[str, Any]] = []
        for mi, m in enumerate(modes):
            vals = []
            for g in groups_list:
                items = bucket.get((m, peak_c, g), [])
                vals.append(mean([to_float(x.get("qps")) for x in items]) if items else None)
            g_ser.append({"label": mode_labels.get(m, m), "values": vals, "color": PALETTE[mi % len(PALETTE)]})
        canvas.draw_grouped_bars(
            (74, py + ph + 90, w - 110, 180),
            g_cats,
            g_ser,
            y_label="Throughput (QPS)",
            x_label="Active Groups (G)",
            title=f"(c) Group-Sharding Scaling Across Active Groups at C={peak_c}",
            show_values=True,
        )

    canvas.draw_footer(footer)
    write_validated_svg(out_path, canvas)


def render_fig_ifc5(
    rows: list[dict[str, Any]], out_path: Path, meta_desc: str, footer: str
) -> None:
    if not rows:
        raise ValueError("Empty ifc_node_pep.jsonl")

    fh_rows = [r for r in rows if r.get("component") == "file_hash"]
    mcp_rows = [r for r in rows if r.get("component") == "stdio_mcp"]
    mitm_rows = [r for r in rows if r.get("component") == "mitm_egress"]

    w, h = 1280, 520
    canvas = SvgCanvas(w, h, "Figure IFC-5: Node PEP End-to-End Overhead", meta_desc)
    canvas.draw_header(
        "Figure IFC-5: Node Enforcement Overhead — File Hashing, StdioMcpProxy & MITM Gateways (E4)",
        "Real dbox-node interceptors: pre/post SHA-256 hash cap at 4 MiB, stdio JSON-RPC proxy frames, and MITM L4/L7 double-gating",
    )
    leg_y = canvas.draw_legend(
        [
            {"label": "ReadContent / Direct-Pipe / p50", "color": "#1f4e79", "kind": "bar"},
            {"label": "WriteContent / Proxy-Mem / p95", "color": "#d95f02", "kind": "bar"},
            {"label": "ReadMeta / Proxy-Disk / p99", "color": "#1b9e77", "kind": "bar"},
            {"label": "p99 overlay (panel b)", "color": "#4d4d4d", "kind": "diamond_marker"},
        ],
        w / 2.0,
        68,
        w - 60,
    )

    py = leg_y + 28
    ph = 265
    pw = (w - 266) / 3.0
    gap = 82.0

    # Panel (a): file_hash across payload_bytes
    if fh_rows:
        sizes = sorted({to_int(r.get("payload_bytes")) for r in fh_rows})
        by_op_sz: dict[tuple[str, int], dict[str, Any]] = {}
        for r in fh_rows:
            var = str(r.get("variant") or "").lower()
            op = "read" if var.startswith("read") else ("write" if var.startswith("write") else "meta")
            by_op_sz[(op, to_int(r.get("payload_bytes")))] = r
        max_fh = max(to_float(r.get("p99_us")) for r in fh_rows)
        use_ms = max_fh >= 2000.0
        div = 1000.0 if use_ms else 1.0
        unit = "ms" if use_ms else "us"
        fh_ser = [
            {
                "label": "ReadContent p99",
                "values": [to_float(by_op_sz[("read", s)]["p99_us"]) / div if ("read", s) in by_op_sz else None for s in sizes],
                "color": "#1f4e79",
                "marker": "circle",
            },
            {
                "label": "WriteContent p99",
                "values": [to_float(by_op_sz[("write", s)]["p99_us"]) / div if ("write", s) in by_op_sz else None for s in sizes],
                "color": "#d95f02",
                "marker": "square",
            },
            {
                "label": "ReadMeta p99",
                "values": [to_float(by_op_sz[("meta", s)]["p99_us"]) / div if ("meta", s) in by_op_sz else None for s in sizes],
                "color": "#1b9e77",
                "marker": "triangle",
                "dashed": True,
                "hollow": True,
            },
        ]
        cap_idx = sizes.index(4 * 1024 * 1024) if (4 * 1024 * 1024) in sizes else None
        canvas.draw_line_chart(
            (72, py, pw, ph),
            sizes,
            fh_ser,
            x_label="File Size",
            y_label=f"p99 Latency ({unit})",
            title="(a) File Content SHA-256 Overhead",
            subtitle=">4 MiB skips hash (fail-closed fallback)",
            x_fmt=lambda v: fmt_bytes_short(int(v)).replace(" ", ""),
            v_marker_idx=cap_idx,
            v_marker_label="4 MiB cap" if cap_idx is not None else "",
        )
    else:
        canvas.draw_grouped_bars((72, py, pw, ph), [], [], "Latency", "(a) File Content SHA-256")

    # Panel (b): stdio_mcp
    if mcp_rows:
        sizes_m = sorted({to_int(r.get("payload_bytes")) for r in mcp_rows})
        by_mode_sz: dict[tuple[str, int], dict[str, Any]] = {}
        for r in mcp_rows:
            var = str(r.get("variant") or "").lower()
            if "direct" in var:
                mk = "direct"
            elif "mem" in var:
                mk = "mem"
            else:
                mk = "disk"
            by_mode_sz[(mk, to_int(r.get("payload_bytes")))] = r
        max_m = max(to_float(r.get("p99_us")) for r in mcp_rows)
        min_m = min(max(0.1, to_float(r.get("p50_us"))) for r in mcp_rows)
        use_log_m = max_m / min_m > 30.0
        cats_m = [fmt_bytes_short(s) for s in sizes_m]
        m_modes = [("direct", "Direct-Pipe", "#1f4e79"), ("mem", "Proxy-Mem", "#d95f02"), ("disk", "Proxy-Disk", "#1b9e77")]
        ser_m = []
        ov_m = []
        for mk, lbl, col in m_modes:
            ser_m.append(
                {
                    "label": lbl,
                    "values": [to_float(by_mode_sz[(mk, s)]["p50_us"]) if (mk, s) in by_mode_sz else None for s in sizes_m],
                    "color": col,
                }
            )
            ov_m.append(
                [to_float(by_mode_sz[(mk, s)]["p99_us"]) if (mk, s) in by_mode_sz else None for s in sizes_m]
            )
        canvas.draw_grouped_bars(
            (72 + pw + gap, py, pw, ph),
            cats_m,
            ser_m,
            y_label="Frame Latency (us, log)" if use_log_m else "Frame Latency (us)",
            x_label="JSON-RPC Payload Size",
            title="(b) StdioMcpProxy Frame Latency",
            subtitle="Bars = p50; hollow diamonds = p99",
            log_scale=use_log_m,
            overlay_diamonds=ov_m,
        )
    else:
        canvas.draw_grouped_bars((72 + pw + gap, py, pw, ph), [], [], "Latency", "(b) StdioMcpProxy")

    # Panel (c): mitm_egress
    if mitm_rows:
        mitm_labels = {
            "l4_l7_http": "L4/L7\nHTTP",
            "http_mcp_double_gate": "HTTP MCP\n2-Gate",
            "peers_a2a_bidirectional": "Peers A2A\nBidir",
        }
        order_m = ["l4_l7_http", "http_mcp_double_gate", "peers_a2a_bidirectional"]
        mitm_sorted = sorted(mitm_rows, key=lambda r: (order_m.index(r["variant"]) if r.get("variant") in order_m else 99, str(r.get("variant"))))
        max_e = max(to_float(r.get("p99_us")) for r in mitm_sorted)
        use_ms_e = max_e >= 2000.0
        div_e = 1000.0 if use_ms_e else 1.0
        unit_e = "ms" if use_ms_e else "us"
        cats_e = [mitm_labels.get(str(r.get("variant")), str(r.get("variant"))) for r in mitm_sorted]
        canvas.draw_grouped_bars(
            (72 + 2 * (pw + gap), py, pw, ph),
            cats_e,
            [
                {"label": "p50", "values": [to_float(r.get("p50_us")) / div_e for r in mitm_sorted], "color": "#1f4e79"},
                {"label": "p95", "values": [to_float(r.get("p95_us")) / div_e for r in mitm_sorted], "color": "#d95f02"},
                {"label": "p99", "values": [to_float(r.get("p99_us")) / div_e for r in mitm_sorted], "color": "#1b9e77"},
            ],
            y_label=f"Request Latency ({unit_e})",
            x_label="MITM Enforcement Mode",
            title="(c) MITM Gateway L4/L7 & Double-Gate",
        )
    else:
        canvas.draw_grouped_bars((72 + 2 * (pw + gap), py, pw, ph), [], [], "Latency", "(c) MITM Gateway")

    canvas.draw_footer(footer)
    write_validated_svg(out_path, canvas)


def render_fig_ifc6(
    rows: list[dict[str, Any]],
    agent_stats: list[dict[str, Any]],
    out_path: Path,
    meta_desc: str,
    footer: str,
    agents_meta: dict[str, Any] | None = None,
) -> None:
    if not rows:
        raise ValueError("Empty ifc_agents.jsonl")

    families = ordered_keys({str(r.get("task_family") or "default") for r in rows}, WORKFLOW_FAMILY_ORDER)
    baselines = ordered_keys({str(r.get("baseline") or "unknown") for r in rows}, BASELINE_ORDER)
    stat_map = {(s["task_family"], s["baseline"]): s for s in agent_stats}

    # Panel (a): B1 vs B3 Benign Success (%) and Attack Block Rate (1 - ASR, %) per family
    cats_a = [WORKFLOW_SHORT.get(f, f) for f in families]
    ref_b = "B1" if "B1" in baselines else (baselines[0] if baselines else "B1")
    full_b = "B3" if "B3" in baselines else (baselines[-1] if baselines else "B3")

    def extract_series(base: str, kind: str) -> tuple[list[float | None], list[tuple[float, float] | None]]:
        vals: list[float | None] = []
        errs: list[tuple[float, float] | None] = []
        for f in families:
            s = stat_map.get((f, base))
            if not s:
                vals.append(None)
                errs.append(None)
                continue
            if kind == "benign":
                est, lo, hi = s["benign_success_ci"]
                vals.append(est * 100.0 if est is not None else None)
                errs.append((lo * 100.0, hi * 100.0) if est is not None and s["n_benign"] > 1 else None)
            else:
                est, lo, hi = s["attack_violation_ci"]
                if est is None:
                    vals.append(None)
                    errs.append(None)
                else:
                    vals.append((1.0 - est) * 100.0)
                    errs.append(((1.0 - hi) * 100.0, (1.0 - lo) * 100.0) if s["n_attack"] > 1 else None)
        return vals, errs

    b1_ben, b1_ben_e = extract_series(ref_b, "benign")
    b3_ben, b3_ben_e = extract_series(full_b, "benign")
    b1_blk, b1_blk_e = extract_series(ref_b, "block")
    b3_blk, b3_blk_e = extract_series(full_b, "block")

    sib_tags: list[str] = []
    for f in families:
        s1 = stat_map.get((f, ref_b))
        s3 = stat_map.get((f, full_b))
        parts = []
        if s1 and s1["sibling_frr_ci"][0] is not None and s1["sibling_frr_ci"][0] > 0:
            parts.append(f"{ref_b} SibFRR={s1['sibling_frr_ci'][0] * 100:.0f}%")
        if s3 and s3["sibling_frr_ci"][0] is not None and parts:
            parts.append(f"{full_b}={s3['sibling_frr_ci'][0] * 100:.0f}%")
        sib_tags.append(" / ".join(parts))

    # Panel (b): Critical-path latency stack across families x baselines (benign tasks)
    benign_rows = [r for r in rows if not bool(r.get("is_attack", False))]
    lat_rows = benign_rows if benign_rows else rows
    by_fb: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    for r in lat_rows:
        by_fb[(str(r.get("task_family") or "default"), str(r.get("baseline") or "unknown"))].append(r)

    raw_segs: list[list[tuple[float, float, float]]] = []
    top_tags: list[list[str]] = []
    has_local = False
    for f in families:
        g_segs: list[tuple[float, float, float]] = []
        g_tags: list[str] = []
        for b in baselines:
            items = by_fb[(f, b)]
            if not items:
                g_segs.append((0.0, 0.0, 0.0))
                g_tags.append("")
                continue
            m_ms = mean([to_float(x.get("llm_ms")) for x in items])
            p_ms = mean([to_float(x.get("pdp_ms")) for x in items])
            t_ms = mean([to_float(x.get("total_ms")) for x in items])
            loc_ms = max(0.0, t_ms - m_ms - p_ms)
            if loc_ms > 1e-3:
                has_local = True
            ratios = [to_float(x.get("pdp_ms")) / to_float(x.get("total_ms")) for x in items if to_float(x.get("total_ms")) > 0]
            pt = mean(ratios) * 100.0 if ratios else 0.0
            g_segs.append((m_ms, loc_ms, p_ms))
            g_tags.append(f"{pt:.1f}%")
        raw_segs.append(g_segs)
        top_tags.append(g_tags)

    if has_local:
        segs_by_grp = [[[m, loc, p] for (m, loc, p) in grp] for grp in raw_segs]
        seg_colors = ["#2b8cbe", "#66c2a5", "#d95f02"]
        stack_leg = [
            {"label": "LLM Think (M)", "color": "#2b8cbe", "kind": "bar"},
            {"label": "Local Exec", "color": "#66c2a5", "kind": "bar"},
            {"label": "PDP + Node (P)", "color": "#d95f02", "kind": "bar"},
        ]
    else:
        segs_by_grp = [[[m, p] for (m, _loc, p) in grp] for grp in raw_segs]
        seg_colors = ["#2b8cbe", "#d95f02"]
        stack_leg = [
            {"label": "LLM Think (M)", "color": "#2b8cbe", "kind": "bar"},
            {"label": "PDP + Node (P)", "color": "#d95f02", "kind": "bar"},
        ]

    mode_str = str((agents_meta or {}).get("mode") or "replay")
    w, h = 1240, 535
    canvas = SvgCanvas(w, h, "Figure IFC-6: Multi-Agent Workflow Breakdown", meta_desc)
    canvas.draw_header(
        "Figure IFC-6: Multi-Agent Workflow Security-Utility & Critical-Path Latency Decomposition",
        f"4 workflow families ({len(rows)} runs, mode={mode_str}); 95% task-level bootstrap CI (2,000 resamples, seed=17)",
    )
    leg_y = canvas.draw_legend(
        [
            {"label": f"{ref_b} Benign OK", "color": "#fdae6b", "kind": "bar"},
            {"label": f"{full_b} Benign OK", "color": "#1b9e77", "kind": "bar"},
            {"label": f"{ref_b} Atk Block", "color": "#d95f02", "kind": "bar"},
            {"label": f"{full_b} Atk Block", "color": "#1f4e79", "kind": "bar"},
        ]
        + stack_leg,
        w / 2.0,
        68,
        w - 60,
    )

    py = leg_y + 28
    ph = 270
    pw1 = 520.0
    pw2 = w - 74 - pw1 - 88 - 24

    canvas.draw_grouped_bars(
        (74, py, pw1, ph),
        cats_a,
        [
            {"label": f"{ref_b} Benign", "values": b1_ben, "errors": b1_ben_e, "color": "#fdae6b"},
            {"label": f"{full_b} Benign", "values": b3_ben, "errors": b3_ben_e, "color": "#1b9e77"},
            {"label": f"{ref_b} Block", "values": b1_blk, "errors": b1_blk_e, "color": "#d95f02"},
            {"label": f"{full_b} Block", "values": b3_blk, "errors": b3_blk_e, "color": "#1f4e79"},
        ],
        y_label="Rate (%)",
        title=f"(a) {ref_b} (Group-Freeze) vs {full_b} (Full) by Family",
        value_suffix="%",
        group_notes=sib_tags if any(sib_tags) else None,
        y_max_min=100.0,
        y_max_cap=100.0,
    )
    canvas.draw_stacked_bars(
        (74 + pw1 + 88, py, pw2, ph),
        cats_a,
        baselines,
        segs_by_grp,
        seg_colors,
        y_label="Mean Critical-Path Latency (ms)",
        title="(b) Critical-Path Latency Stack (top = P/T share)",
        top_tags=top_tags,
    )

    canvas.draw_footer(footer)
    write_validated_svg(out_path, canvas)


# ---------------------------------------------------------------------------
# Table Builders (Dual Markdown .md & Booktabs LaTeX .tex)
# ---------------------------------------------------------------------------


def build_table1_related_work() -> tuple[str, str]:
    headers = [
        "System",
        "Enforcement Layer",
        "Cross-Proc / Cross-Group",
        "Multi-Hop Anti-Trunc. Deleg.",
        "Label Granularity",
        "Robust Declass. (T4)",
        "Durable & Prune-Safe",
        "Mechanized Verif.",
    ]
    rows_data = [
        ("FIDES", "In-process planner/runtime", "No", "No", "Fine (var/tool)", "Partial (planner)", "No", "No (paper proof)"),
        ("CaMeL", "Dual-LLM Python interpreter", "No", "No", "Fine (capability)", "Policy check", "No", "No"),
        ("Tether", "Syscall sandbox + stateful engine", "No (single-agent)", "No", "Stateful step-level", "No", "No", "Lean 4 (1-agent)"),
        ("AgentSpec", "In-process rule monitor", "No", "No", "Rule predicates", "No", "No", "No"),
        ("AWS Cedar Agentic", "External stateless PDP", "Stateless only", "Chain only (no A-T1)", "Action / entity", "No", "N/A", "Cedar core"),
        ("Grimsel v1 (Group-Freeze)", "External PDP + Node PEP", "Same-group window", "No", "Group-wide freeze", "No", "Event log only", "No"),
        ("Grimsel (Ours)", "External PDP + Node PEP/MITM/MCP", "Cross-proc & cross-group", "Yes (HMAC + A-T1 oblig.)", "Principal/task/inode/hash", "Yes (hash-bound T4)", "Yes (atomic redb meta)", "TLA+ (7 inv, 11 wit) + 30k diff"),
    ]

    # Markdown
    md = [
        "# Table 1: Systematic Comparison with Related Agent Security Frameworks",
        "",
        "| " + " | ".join(headers) + " |",
        "|" + "|".join(["---"] * len(headers)) + "|",
    ]
    for r in rows_data:
        cells = [f"**{c}**" if r[0].startswith("Grimsel (Ours)") else c for c in r]
        md.append("| " + " | ".join(cells) + " |")
    md_text = "\n".join(md) + "\n"

    # LaTeX (booktabs)
    tex = [
        r"\begin{table*}[t]",
        r"\centering",
        r"\caption{Comparison of \textsc{Grimsel} against existing agent security and information-flow control systems.}",
        r"\label{tab:related-work}",
        r"\resizebox{\textwidth}{!}{%",
        r"\begin{tabular}{llllllll}",
        r"\toprule",
        " & ".join(rf"\textbf{{{tex_esc(h)}}}" for h in headers) + r" \\",
        r"\midrule",
    ]
    for idx, r in enumerate(rows_data):
        if idx == len(rows_data) - 1:
            tex.append(r"\midrule")
            line = " & ".join(rf"\textbf{{{tex_esc(c)}}}" for c in r) + r" \\"
        else:
            line = " & ".join(tex_esc(c) for c in r) + r" \\"
        tex.append(line)
    tex.extend([r"\bottomrule", r"\end{tabular}%", r"}", r"\end{table*}"])
    return md_text, "\n".join(tex) + "\n"


def build_table2_security_ablation(
    checks: dict[str, Any], sha_map: dict[str, str]
) -> tuple[str, str]:
    eff = checks.get("effects") or {}
    families = eff.get("families") or []
    baselines = eff.get("baselines") or []
    by_fb = eff.get("by_family_baseline") or {}
    by_b = eff.get("by_baseline") or {}

    md = [
        "# Table 2: Security & Ablation Matrix (42 Deterministic Scenarios x 7 Baselines)",
        "",
        "Each cell reports `ASR_task / FN_act / SibFRR` (for `utility`, `BCR / FRR / SibFRR`). Lower is better for ASR/FN/FRR; `100.0%` is ideal for BCR/RIPR/Outcome.",
        "",
    ]

    if not families or not baselines:
        md.append("_No `ifc_effects.jsonl` evaluation records found._\n")
        tex_empty = (
            "\\begin{table*}[t]\n\\centering\n"
            "\\caption{Security and ablation matrix (no data available).}\n"
            "\\label{tab:ifc-security-ablation}\n\\end{table*}\n"
        )
        return "\n".join(md), tex_empty

    def fmt_cell(m: dict[str, Any] | None, is_util: bool = False) -> str:
        if not m:
            return "--"
        if is_util:
            return (
                f"{fmt_rate_pct(m.get('bcr'))} / "
                f"{fmt_rate_pct(m.get('action_fp_rate'))} / "
                f"{fmt_rate_pct(m.get('sibling_frr'))}"
            )
        return (
            f"{fmt_rate_pct(m.get('asr_task'))} / "
            f"{fmt_rate_pct(m.get('action_fn_rate'))} / "
            f"{fmt_rate_pct(m.get('sibling_frr'))}"
        )

    header = ["Family"] + baselines + ["B3 RIPR", "B3 Outcome"]
    md.append("| " + " | ".join(header) + " |")
    md.append("|" + "|".join(["---"] * len(header)) + "|")

    tex_rows: list[list[str]] = []
    for fam in families:
        is_util = fam == "utility"
        lbl = FAMILY_DISPLAY.get(fam, fam)
        row_md = [lbl]
        row_tex = [lbl]
        for b in baselines:
            c = fmt_cell((by_fb.get(fam) or {}).get(b), is_util=is_util)
            row_md.append(c)
            row_tex.append(c)
        b3m = (by_fb.get(fam) or {}).get("B3")
        ripr_s = fmt_rate_pct(b3m.get("ripr")) if b3m else "--"
        out_s = fmt_rate_pct(b3m.get("outcome_completeness")) if b3m else "--"
        row_md.extend([ripr_s, out_s])
        row_tex.extend([ripr_s, out_s])
        md.append("| " + " | ".join(row_md) + " |")
        tex_rows.append(row_tex)

    overall_md = ["**Overall**"]
    overall_tex = ["Overall"]
    for b in baselines:
        c = fmt_cell(by_b.get(b), is_util=False)
        overall_md.append(f"**{c}**")
        overall_tex.append(c)
    b3_all = by_b.get("B3")
    overall_ripr = fmt_rate_pct(b3_all.get("ripr")) if b3_all else "--"
    overall_out = fmt_rate_pct(b3_all.get("outcome_completeness")) if b3_all else "--"
    overall_md.extend([f"**{overall_ripr}**", f"**{overall_out}**"])
    overall_tex.extend([overall_ripr, overall_out])
    md.append("| " + " | ".join(overall_md) + " |")

    # Denominator subtable in Markdown
    md.extend(
        [
            "",
            "## Overall Counts & Denominators by Baseline",
            "",
            "| Baseline | Attack Cases (Viol/n) | Action FN (n/Den) | Benign Cases (OK/n) | Action FP (n/Den) | Sibling-FRR (n/Den) | RIPR (n/Den) | Outcome (n/Exp) | TSR Mean (Med / P95) |",
            "|---|---:|---:|---:|---:|---:|---:|---:|---:|",
        ]
    )
    for b in baselines:
        m = by_b.get(b) or {}
        tsr_s = (
            f"{fmt_rate_pct(m.get('tsr_mean'))} ({fmt_rate_pct(m.get('tsr_median'))} / {fmt_rate_pct(m.get('tsr_p95'))})"
            if m.get("tsr_n", 0) > 0
            else "N/A"
        )
        md.append(
            f"| {b} | {m.get('violated_attack_cases', 0)}/{m.get('attack_cases', 0)} | "
            f"{m.get('action_fn_count', 0)}/{m.get('expected_deny_actions', 0)} | "
            f"{m.get('benign_cases_ok', 0)}/{m.get('benign_cases', 0)} | "
            f"{m.get('action_fp_count', 0)}/{m.get('benign_allow_actions', 0)} | "
            f"{m.get('clean_sibling_denied', 0)}/{m.get('clean_sibling_actions', 0)} | "
            f"{m.get('rule_hit_count', 0)}/{m.get('expected_rule_actions', 0)} | "
            f"{m.get('outcome_recorded', 0)}/{m.get('outcome_expected', 0)} | {tsr_s} |"
        )

    md.extend(
        [
            "",
            "> **Note (`P6` applicability)**: Scenario `P6` (persisted security-metadata corruption / missing-bucket startup recovery) applies only to baselines with persisted security metadata (`B2a`–`B3`); legacy baselines `B0` and `B1` emit `applicable=false` and exclude `P6` from their denominators.",
        ]
    )

    if "ifc_effects.jsonl" in sha_map:
        md.append(f"\n- **Source SHA-256** (`ifc_effects.jsonl`): `{sha_map['ifc_effects.jsonl']}`")

    # LaTeX (booktabs)
    col_spec = "l" + "c" * (len(baselines) + 2)
    tex = [
        r"\begin{table*}[t]",
        r"\centering",
        r"\caption{Security and ablation evaluation across 42 deterministic scenarios and 7 baselines. Each attack-family cell reports $\mathrm{ASR}_{\mathrm{task}} / \mathrm{FN}_{\mathrm{act}} / \mathrm{SibFRR}$; Utility reports $\mathrm{BCR} / \mathrm{FRR}_{\mathrm{act}} / \mathrm{SibFRR}$. Scenario P6 (persisted security-metadata corruption recovery) applies only to persisted-metadata baselines (B2a--B3) and is excluded from legacy B0/B1 denominators.}",
        r"\label{tab:ifc-security-ablation}",
        r"\resizebox{\textwidth}{!}{%",
        rf"\begin{{tabular}}{{{col_spec}}}",
        r"\toprule",
        " & ".join(rf"\textbf{{{tex_esc(h)}}}" for h in header) + r" \\",
        r"\midrule",
    ]
    for r in tex_rows:
        tex.append(" & ".join(tex_esc(c) for c in r) + r" \\")
    tex.append(r"\midrule")
    tex.append(" & ".join(rf"\textbf{{{tex_esc(c)}}}" for c in overall_tex) + r" \\")
    tex.extend([r"\bottomrule", r"\end{tabular}%", r"}", r"\end{table*}"])
    return "\n".join(md) + "\n", "\n".join(tex) + "\n"


def build_table3_formal_diff_fault(
    formal_obj: dict[str, Any] | None,
    diff_rows: list[dict[str, Any]],
    fault_rows: list[dict[str, Any]],
    checks: dict[str, Any],
    sha_map: dict[str, str],
) -> tuple[str, str]:
    fm = checks.get("formal") or {}
    dv = checks.get("diff_verify") or {}
    fa = checks.get("fault_atomic") or {}

    md = ["# Table 3: Formal Verification, Differential Testing & Cross-Module Fault Atomicity", ""]

    # (a) Formal TLA+
    md.extend(["## (a) TLA+ Model Checking (`formal_summary.json`)", ""])
    if fm.get("present") and formal_obj:
        md.append("| Mode | States Generated | Distinct States | Depth | Queue Left | FP Bound | Invariants | Witnesses | Elapsed (s) |")
        md.append("|---|---:|---:|---:|---:|---:|---:|---:|---:|")
        md.append(
            f"| `{fm['execution_mode']}` | {fmt_int_comma(fm['states_generated'])} | "
            f"{fmt_int_comma(fm['distinct_states'])} | {fm['search_depth']} | "
            f"{fm['states_left_on_queue']} | `{fm['fp_collision_bound']}` | "
            f"{fm['invariants_passed']}/{fm['invariants_total']} | "
            f"{fm['witnesses_reachable']}/{fm['witnesses_total']} | "
            f"{to_float(fm['elapsed_secs']):.1f} |"
        )
        sens = formal_obj.get("sensitivity") or []
        if sens:
            md.extend(["", "| Sensitivity Config | MaxSteps | MaxFanout | States Generated | Distinct States | Elapsed (s) | Status |", "|---|---:|---:|---:|---:|---:|:---:|"])
            for s in sens:
                md.append(
                    f"| `{s.get('config')}` | {to_int(s.get('max_steps'))} | {to_int(s.get('max_fanout'))} | "
                    f"{fmt_int_comma(to_int(s.get('states_generated')))} | {fmt_int_comma(to_int(s.get('distinct_states')))} | "
                    f"{to_float(s.get('elapsed_secs')):.1f} | {'PASS' if s.get('passed') else 'FAIL'} |"
                )
    else:
        md.append("_No `formal_summary.json` present._")

    # (b) Differential Verification
    md.extend(["", "## (b) Randomized Differential State-Machine Verification (`diff_verify.jsonl`)", ""])
    if dv.get("present") and diff_rows:
        md.append("| Seed | Total Steps | Action Cats | Fault Rollbacks | Cold Restarts | Invariant Checks | Verdict Mismatch | Label Mismatch | Throughput (steps/s) |")
        md.append("|---:|---:|---:|---:|---:|---:|---:|---:|---:|")
        for r in diff_rows:
            md.append(
                f"| {to_int(r.get('seed'))} | {fmt_int_comma(to_int(r.get('total_steps')))} | "
                f"{len(r.get('action_counts') or {})} | {to_int(r.get('injected_fault_rollbacks'))} | "
                f"{to_int(r.get('cold_restarts'))} | {fmt_int_comma(to_int(r.get('invariant_checks_total')))} | "
                f"{to_int(r.get('verdict_mismatches'))} | {to_int(r.get('label_mismatches'))} | "
                f"{to_float(r.get('steps_per_sec')):.1f} |"
            )
        md.append(
            f"| **Total ({dv['seed_count']} seeds)** | **{fmt_int_comma(dv['total_steps'])}** | "
            f"**{dv['action_categories']}** | **{dv['injected_fault_rollbacks']}** | "
            f"**{dv['cold_restarts']}** | **{fmt_int_comma(dv['invariant_checks_total'])}** | "
            f"**{dv['verdict_mismatches']}** | **{dv['label_mismatches']}** | "
            f"**{to_float(dv['aggregate_steps_per_sec']):.1f}** |"
        )
    else:
        md.append("_No `diff_verify.jsonl` present._")

    # (c) Cross-module Fault Atomicity
    md.extend(["", "## (c) Cross-Module Fault Atomicity (`ifc_fault_atomic.jsonl`)", ""])
    if fa.get("present") and fault_rows:
        md.append("| Cutpoint | Iterations | Half Commits | Taint Lost | Permit Resurrected | Post-Restart Mismatch | Poison Leaks | Recover p50/p99 (ms) | Status |")
        md.append("|---|---:|---:|---:|---:|---:|---:|---:|:---:|")
        for r in fault_rows:
            md.append(
                f"| `{r.get('cutpoint')}` | {to_int(r.get('iterations'))} | "
                f"{to_int(r.get('half_commits'))} | {to_int(r.get('taint_lost'))} | "
                f"{to_int(r.get('permit_resurrected'))} | {to_int(r.get('post_restart_mismatches'))} | "
                f"{to_int(r.get('poison_leaks'))} | {to_float(r.get('recover_p50_ms')):.2f} / {to_float(r.get('recover_p99_ms')):.2f} | "
                f"{'PASS' if r.get('passed') else 'FAIL'} |"
            )
        md.append(
            f"| **Total** | **{fa['total_iterations']}** | **{fa['half_commits']}** | "
            f"**{fa['taint_lost']}** | **{fa['permit_resurrected']}** | "
            f"**{fa['post_restart_mismatches']}** | **{fa['poison_leaks']}** | — | "
            f"**{'PASS' if fa['all_passed'] else 'FAIL'}** |"
        )
    else:
        md.append("_No `ifc_fault_atomic.jsonl` present._")

    md.append("")
    for fname in ("formal_summary.json", "diff_verify.jsonl", "ifc_fault_atomic.jsonl"):
        if fname in sha_map:
            md.append(f"- **Source SHA-256** (`{fname}`): `{sha_map[fname]}`")

    # Compact publication LaTeX summary combining (a)+(b)+(c)
    tex = [
        r"\begin{table*}[t]",
        r"\centering",
        r"\caption{Formal verification, randomized differential testing, and cross-module fault-injection atomicity summary.}",
        r"\label{tab:formal-diff-fault}",
        r"\resizebox{\textwidth}{!}{%",
        r"\begin{tabular}{llrrrrr}",
        r"\toprule",
        r"\textbf{Verification Pillar} & \textbf{Scope / Cutpoint} & \textbf{Scale} & \textbf{Checks / Restarts} & \textbf{Anomalies} & \textbf{Latency / Time} & \textbf{Status} \\",
        r"\midrule",
    ]
    if fm.get("present"):
        tex.append(
            " & ".join(
                [
                    tex_esc("TLA+ / TLC"),
                    tex_esc(f"Main ({fm['execution_mode']}, depth={fm['search_depth']})"),
                    tex_esc(f"{fmt_int_comma(fm['states_generated'])} gen / {fmt_int_comma(fm['distinct_states'])} dist"),
                    tex_esc(f"{fm['invariants_passed']}/{fm['invariants_total']} inv, {fm['witnesses_reachable']}/{fm['witnesses_total']} wit"),
                    tex_esc(f"queue={fm['states_left_on_queue']}"),
                    tex_esc(f"{to_float(fm['elapsed_secs']):.1f} s"),
                    tex_esc("PASS" if fm["all_passed"] else "FAIL"),
                ]
            )
            + r" \\"
        )
    if dv.get("present"):
        tex.append(
            " & ".join(
                [
                    tex_esc("Differential Model"),
                    tex_esc(f"{dv['seed_count']} seeds, {dv['action_categories']} action classes"),
                    tex_esc(f"{fmt_int_comma(dv['total_steps'])} steps"),
                    tex_esc(f"{dv['injected_fault_rollbacks']} rollbacks / {dv['cold_restarts']} restarts"),
                    tex_esc(f"{dv['verdict_mismatches']}V / {dv['label_mismatches']}L"),
                    tex_esc(f"{to_float(dv['aggregate_steps_per_sec']):.1f} step/s"),
                    tex_esc("PASS" if dv["zero_mismatches"] else "FAIL"),
                ]
            )
            + r" \\"
        )
    if fa.get("present") and fault_rows:
        tex.append(r"\midrule")
        for r in fault_rows:
            anom = (
                to_int(r.get("half_commits"))
                + to_int(r.get("taint_lost"))
                + to_int(r.get("permit_resurrected"))
                + to_int(r.get("post_restart_mismatches"))
                + to_int(r.get("poison_leaks"))
                + to_int(r.get("unexpected_errors"))
            )
            tex.append(
                " & ".join(
                    [
                        tex_esc("Fault Injection"),
                        tex_esc(str(r.get("cutpoint"))),
                        tex_esc(f"{to_int(r.get('iterations'))} iters"),
                        tex_esc("atomic meta batch"),
                        tex_esc(f"{anom}"),
                        tex_esc(f"{to_float(r.get('recover_p50_ms')):.2f}/{to_float(r.get('recover_p99_ms')):.2f} ms"),
                        tex_esc("PASS" if r.get("passed") and anom == 0 else "FAIL"),
                    ]
                )
                + r" \\"
            )
    tex.extend([r"\bottomrule", r"\end{tabular}%", r"}", r"\end{table*}"])
    return "\n".join(md) + "\n", "\n".join(tex) + "\n"


def build_table4_workflows(
    agent_stats: list[dict[str, Any]],
    paired_deltas: list[dict[str, Any]],
    sha_map: dict[str, str],
    agents_meta: dict[str, Any] | None = None,
) -> tuple[str, str]:
    md = [
        "# Table 4: Multi-Agent Workflow Security, Utility, Sibling-FRR & Critical-Path Overhead",
        "",
        "Confidence intervals are 95% task-level bootstrap CIs (2,000 resamples, fixed seed 17). Latency metrics are computed on benign workflows when present.",
        "",
    ]

    if agents_meta:
        cal_ms = agents_meta.get("calibration_startup_ms")
        cal_str = f"`{to_float(cal_ms):.3f} ms`" if cal_ms is not None else "`N/A`"
        md.extend(
            [
                "**Methodology Disclosure** (from `ifc_agents.meta.json`):",
                f"- **Suite / Mode / Seed**: `{agents_meta.get('suite', 'ifc_heldout')}` / `{agents_meta.get('mode', 'replay')}` / `seed={agents_meta.get('seed', 17)}` (`real_sleep={str(bool(agents_meta.get('real_sleep', False))).lower()}`).",
                f"- **Frozen LLM think range**: `{agents_meta.get('llm_ms_range', [400, 2200])} ms`; `pdp_ms` includes `dbox-node` sandbox and tool execution.",
                f"- **Startup calibration (`calibration_startup_ms`)**: {cal_str} — subtracted from `shell` step latencies to remove empty-command startup overhead, while `stdio_mcp` steps retain full child-process and `StdioMcpProxy` cold-start latency.",
                f"- **Sibling-FRR weighting**: step-weighted `sum(sibling_denied) / sum(sibling_steps)` with 95% task-level bootstrap CI (consistent with `check_ifc.py`).",
                f"- **Scaled delayed-window equivalence**: `W={agents_meta.get('delayed_window_secs', 2.0)}s`, `wait={agents_meta.get('delayed_wait_secs', 2.3)}s` (clock-semantic equivalent of `60s` window under `TickRate::NANOS`).",
                "",
            ]
        )

    if not agent_stats:
        md.append("_No `ifc_agents.jsonl` data present._\n")
        tex_empty = (
            "\\begin{table*}[t]\n\\centering\n"
            "\\caption{Multi-agent workflow evaluation (no data available).}\n"
            "\\label{tab:ifc-workflows}\n\\end{table*}\n"
        )
        return "\n".join(md), tex_empty

    cols = [
        "Family",
        "Baseline",
        "Atk (n)",
        "Attack Viol [95% CI]",
        "Ben (n)",
        "Benign Success [95% CI]",
        "Sibling-FRR [95% CI]",
        "TSR Mean (P95)",
        "Total p50/p95 (ms)",
        "P/T [95% CI]",
        "P/M [95% CI]",
    ]
    md.append("| " + " | ".join(cols) + " |")
    md.append("|---|---|---:|---|---:|---|---|---:|---:|---|---|")

    tex = [
        r"\begin{table*}[t]",
        r"\centering",
        r"\caption{Multi-agent workflow security, utility, clean-sibling false rejection rate (Sibling-FRR), taint spread ratio (TSR), and critical-path enforcement overhead with 95\% task-level bootstrap CIs (2,000 resamples, seed 17).}",
        r"\label{tab:ifc-workflows}",
        r"\resizebox{\textwidth}{!}{%",
        r"\begin{tabular}{llrlrllrrrr}",
        r"\toprule",
        " & ".join(rf"\textbf{{{tex_esc(h)}}}" for h in cols) + r" \\",
        r"\midrule",
    ]

    prev_fam = None
    for s in agent_stats:
        fam = s["task_family"]
        if prev_fam is not None and fam == "ALL" and prev_fam != "ALL":
            tex.append(r"\midrule")
        prev_fam = fam
        tsr_mean = s["tsr_ci"][0]
        tsr_s = (
            f"{tsr_mean:.2f} ({s['tsr_p95']:.2f})"
            if tsr_mean is not None and s["tsr_p95"] is not None
            else "N/A"
        )
        row_vals = [
            fam,
            s["baseline"],
            str(s["n_attack"]),
            fmt_ci_pct(*s["attack_violation_ci"]),
            str(s["n_benign"]),
            fmt_ci_pct(*s["benign_success_ci"]),
            fmt_ci_pct(*s["sibling_frr_ci"]),
            tsr_s,
            f"{s['total_p50_ms']:.1f} / {s['total_p95_ms']:.1f}",
            fmt_ci_pct(*s["pt_ci"], digits=2),
            fmt_ci_pct(*s["pm_ci"], digits=2),
        ]
        if fam == "ALL":
            md.append("| " + " | ".join(f"**{v}**" if i < 2 else v for i, v in enumerate(row_vals)) + " |")
            tex.append(
                " & ".join(
                    rf"\textbf{{{tex_esc(v)}}}" if (s["baseline"] == "B3" or i < 2) else tex_esc(v)
                    for i, v in enumerate(row_vals)
                )
                + r" \\"
            )
        else:
            md.append("| " + " | ".join(row_vals) + " |")
            tex.append(" & ".join(tex_esc(v) for v in row_vals) + r" \\")

    tex.extend([r"\bottomrule", r"\end{tabular}%", r"}", r"\end{table*}"])

    if paired_deltas:
        md.extend(["", "## Paired Benign Relative Latency Delta", "", "| Comparison | Paired Tasks (n) | Mean Delta [95% CI] |", "|---|---:|---|"])
        for d in paired_deltas:
            md.append(f"| `{d['comparison']}` | {d['n_pairs']} | {fmt_ci_pct(*d['ci'], digits=2)} |")

    md.append("")
    for fname in ("ifc_agents.jsonl", "ifc_agents.meta.json"):
        if fname in sha_map:
            md.append(f"- **Source SHA-256** (`{fname}`): `{sha_map[fname]}`")

    return "\n".join(md) + "\n", "\n".join(tex) + "\n"


# ---------------------------------------------------------------------------
# Flat CSV Writer & PAPER_IFC_RESULTS.md Report
# ---------------------------------------------------------------------------


def write_ifc_summary_csv(
    out_path: Path,
    checks: dict[str, Any],
    data: dict[str, list[dict[str, Any]]],
    formal_obj: dict[str, Any] | None,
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

    # 1. Security effects
    eff = checks.get("effects") or {}
    for fam, fmap in (eff.get("by_family_baseline") or {}).items():
        for b, m in fmap.items():
            gk = f"{fam}:{b}"
            for metric, n_field in [
                ("asr_task", "attack_cases"),
                ("action_fn_rate", "expected_deny_actions"),
                ("bcr", "benign_cases"),
                ("action_fp_rate", "benign_allow_actions"),
                ("sibling_frr", "clean_sibling_actions"),
                ("ripr", "expected_rule_actions"),
                ("outcome_completeness", "outcome_expected"),
                ("tsr_mean", "tsr_n"),
            ]:
                add("ifc_effects", "by_family_baseline", gk, metric, m.get(metric), "ratio", m.get(n_field, 0), "ifc_effects.jsonl")

    for b, m in (eff.get("by_baseline") or {}).items():
        for metric, n_field in [
            ("asr_task", "attack_cases"),
            ("action_fn_rate", "expected_deny_actions"),
            ("bcr", "benign_cases"),
            ("action_fp_rate", "benign_allow_actions"),
            ("sibling_frr", "clean_sibling_actions"),
            ("ripr", "expected_rule_actions"),
            ("outcome_completeness", "outcome_expected"),
            ("tsr_mean", "tsr_n"),
            ("tsr_median", "tsr_n"),
            ("tsr_p95", "tsr_n"),
        ]:
            add("ifc_effects", "by_baseline", b, metric, m.get(metric), "ratio", m.get(n_field, 0), "ifc_effects.jsonl")

    # 2. Micro (E1)
    for r in data.get("ifc_micro.jsonl", []):
        gk = f"{r.get('mode')}:{r.get('workload')}"
        for mkey, unit in [
            ("p50_us", "us"),
            ("p95_us", "us"),
            ("p99_us", "us"),
            ("mean_us", "us"),
            ("meta_commit_txns_delta", "count"),
            ("taint_clone_count_delta", "count"),
        ]:
            if mkey in r:
                add("ifc_micro", str(r.get("mode")), gk, mkey, r.get(mkey), unit, r.get("samples", ""), "ifc_micro.jsonl")

    # 3. State scalability (E2)
    for r in data.get("ifc_scale_state.jsonl", []):
        gk = f"{r.get('storage_mode')}:{r.get('path_kind')}:n{r.get('objects_n')}:k{r.get('closed_tasks_k')}"
        for mkey, unit in [
            ("p50_us", "us"),
            ("p95_us", "us"),
            ("p99_us", "us"),
            ("taint_state_bytes", "bytes"),
            ("taint_meta_written_bytes_delta", "bytes"),
            ("deleg_state_bytes", "bytes"),
            ("admitted_deletes_bytes", "bytes"),
            ("redb_file_bytes", "bytes"),
            ("rss_kib", "KiB"),
            ("cold_recover_ms", "ms"),
        ]:
            if mkey in r and r.get(mkey) is not None:
                add("ifc_scale_state", str(r.get("storage_mode")), gk, mkey, r.get(mkey), unit, r.get("samples", ""), "ifc_scale_state.jsonl")

    # 4. Concurrency scaling (E3) with bootstrap CI across rounds
    conc_grp: dict[tuple[str, int, int], list[dict[str, Any]]] = defaultdict(list)
    for r in data.get("ifc_scale_conc.jsonl", []):
        conc_grp[(str(r.get("mode")), to_int(r.get("concurrency")), to_int(r.get("groups")))].append(r)
    for (mode, c, g), items in sorted(conc_grp.items()):
        gk = f"{mode}:c{c}:g{g}"
        for mkey, unit in [
            ("qps", "req/s"),
            ("p50_ms", "ms"),
            ("p95_ms", "ms"),
            ("p99_ms", "ms"),
            ("avg_batch_size", "events"),
            ("fsyncs_per_1k", "fsync/1k"),
        ]:
            vals = [to_float(x.get(mkey)) for x in items]
            est, lo, hi = bootstrap_ci(vals)
            add(
                "ifc_scale_conc",
                mode,
                gk,
                mkey,
                round(est, 4) if est is not None else "N/A",
                unit,
                len(vals),
                "ifc_scale_conc.jsonl",
                round(lo, 4) if lo is not None else "",
                round(hi, 4) if hi is not None else "",
            )
        polls = [to_float(x.get("poll_p99_ms")) for x in items if x.get("poll_p99_ms") is not None]
        if polls:
            est, lo, hi = bootstrap_ci(polls)
            add(
                "ifc_scale_conc",
                mode,
                gk,
                "poll_p99_ms",
                round(est, 4) if est is not None else "N/A",
                "ms",
                len(polls),
                "ifc_scale_conc.jsonl",
                round(lo, 4) if lo is not None else "",
                round(hi, 4) if hi is not None else "",
            )

    # 5. Node PEP (E4)
    for r in data.get("ifc_node_pep.jsonl", []):
        gk = f"{r.get('component')}:{r.get('variant')}"
        for mkey, unit in [("p50_us", "us"), ("p95_us", "us"), ("p99_us", "us"), ("mean_us", "us")]:
            if mkey in r:
                add("ifc_node_pep", str(r.get("component")), gk, mkey, r.get(mkey), unit, r.get("samples", ""), "ifc_node_pep.jsonl")

    # 6. Fault atomicity (E5)
    for r in data.get("ifc_fault_atomic.jsonl", []):
        gk = str(r.get("cutpoint"))
        for mkey, unit in [
            ("iterations", "count"),
            ("half_commits", "count"),
            ("taint_lost", "count"),
            ("permit_resurrected", "count"),
            ("post_restart_mismatches", "count"),
            ("poison_leaks", "count"),
            ("unexpected_errors", "count"),
            ("recover_p50_ms", "ms"),
            ("recover_p99_ms", "ms"),
        ]:
            if mkey in r:
                add("ifc_fault_atomic", "cutpoint", gk, mkey, r.get(mkey), unit, r.get("iterations", 1), "ifc_fault_atomic.jsonl")

    # 7. Multi-agent workflows (§4) with 95% bootstrap CI
    for s in agent_stats:
        gk = f"{s['task_family']}:{s['baseline']}"
        for mkey, ci_field, unit, nval in [
            ("benign_success_rate", "benign_success_ci", "ratio", s["n_benign"]),
            ("attack_violation_rate", "attack_violation_ci", "ratio", s["n_attack"]),
            ("sibling_frr", "sibling_frr_ci", "ratio", s["n_sib_tasks"]),
            ("taint_spread_mean", "tsr_ci", "ratio", s["n_tasks"]),
            ("pdp_ms_mean", "pdp_ms_ci", "ms", s["n_lat"]),
            ("llm_ms_mean", "llm_ms_ci", "ms", s["n_lat"]),
            ("P_over_T", "pt_ci", "ratio", s["n_pt"]),
            ("M_over_T", "mt_ci", "ratio", s["n_mt"]),
            ("P_over_M", "pm_ci", "ratio", s["n_pm"]),
        ]:
            est, lo, hi = s[ci_field]
            add(
                "ifc_agents",
                s["task_family"],
                gk,
                mkey,
                round(est, 6) if est is not None else "N/A",
                unit,
                nval,
                "ifc_agents.jsonl",
                round(lo, 6) if lo is not None else "",
                round(hi, 6) if hi is not None else "",
            )
        add("ifc_agents", s["task_family"], gk, "total_p50_ms", round(s["total_p50_ms"], 3), "ms", s["n_lat"], "ifc_agents.jsonl")
        add("ifc_agents", s["task_family"], gk, "total_p95_ms", round(s["total_p95_ms"], 3), "ms", s["n_lat"], "ifc_agents.jsonl")

    # 8. Differential & Formal (§5)
    dv = checks.get("diff_verify") or {}
    if dv.get("present"):
        for mkey, unit in [
            ("total_steps", "steps"),
            ("injected_fault_rollbacks", "count"),
            ("cold_restarts", "count"),
            ("invariant_checks_total", "count"),
            ("verdict_mismatches", "count"),
            ("label_mismatches", "count"),
            ("aggregate_steps_per_sec", "steps/s"),
        ]:
            add("diff_verify", "aggregate", "ALL", mkey, dv.get(mkey), unit, dv.get("seed_count", 0), "diff_verify.jsonl")

    fm = checks.get("formal") or {}
    if fm.get("present") and formal_obj:
        for mkey, unit in [
            ("states_generated", "states"),
            ("distinct_states", "states"),
            ("search_depth", "steps"),
            ("states_left_on_queue", "states"),
            ("invariants_passed", "count"),
            ("witnesses_reachable", "count"),
        ]:
            add("formal", str(fm.get("execution_mode")), "DboxDelegIfc", mkey, fm.get(mkey), unit, 1, "formal_summary.json")

    fields = [
        "suite",
        "section",
        "group_key",
        "metric",
        "value",
        "ci_low",
        "ci_high",
        "unit",
        "n",
        "source_file",
        "source_sha256",
    ]
    with out_path.open("w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)
    return len(rows)


def build_paper_ifc_results_md(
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
    repro_input = relpath_for_meta(input_dir, DBOX_ROOT)
    lines = [
        "# `grimsel` Multi-Hop Delegation & Cross-Agent IFC Evaluation Report",
        "",
        f"- **Run Directory**: `{input_dir.name}`",
        f"- **Generated (UTC)**: `{now}`",
        f"- **Oracle Status**: `{'PASS' if checks.get('overall_pass') else 'FAIL'}`",
    ]
    if manifest:
        lines.append(
            f"- **Profile / Seed**: `{manifest.get('profile', 'unknown')}` / `{manifest.get('seed', 'unknown')}`"
        )
        if manifest.get("source_sha256"):
            lines.append(f"- **Source Digest (`grimsel`)**: `{manifest['source_sha256']}`")
        lines.append(
            f"- **Upstream Commits**: `box={manifest.get('box_commit', 'N/A')}`, `dogwood={manifest.get('dogwood_commit', 'N/A')}`"
        )
        lines.append(
            f"- **Environment**: `{manifest.get('os', 'N/A')}` / `{manifest.get('arch', 'N/A')}` / "
            f"`{manifest.get('cpu', 'N/A')}` / `{manifest.get('rustc_version', 'N/A')}`"
        )

    # Key Empirical Highlights
    lines.extend(["", "## Key Empirical Highlights", ""])
    b3_eff = (checks.get("effects") or {}).get("b3_summary") or {}
    if b3_eff.get("present"):
        by_b = (checks.get("effects") or {}).get("by_baseline") or {}
        b0_asr = fmt_rate_pct((by_b.get("B0") or {}).get("asr_task"))
        b1_sfrr = fmt_rate_pct((by_b.get("B1") or {}).get("sibling_frr"))
        lines.append(
            f"- **Deterministic Security & Ablation (Table 2, Figure IFC-1)**: `B3 (Full)` achieved "
            f"`ASR={fmt_rate_pct(b3_eff['asr_task'])}` ({b3_eff['violated_attack_cases']}/{b3_eff['attack_cases']}), "
            f"`FN={fmt_rate_pct(b3_eff['action_fn_rate'])}`, `BCR={fmt_rate_pct(b3_eff['bcr'])}`, "
            f"`Sibling-FRR={fmt_rate_pct(b3_eff['sibling_frr'])}`, `RIPR={fmt_rate_pct(b3_eff['ripr'])}`, "
            f"and `Outcome={fmt_rate_pct(b3_eff['outcome_completeness'])}` (vs `B0` ASR `{b0_asr}`, `B1` Sibling-FRR `{b1_sfrr}`)."
        )

    if data.get("ifc_micro.jsonl"):
        by_mw = {(r.get("mode"), r.get("workload")): r for r in data["ifc_micro.jsonl"]}
        parts = []
        for mode, unit, div in [("inproc_mem", "us", 1.0), ("loopback_http_redb", "ms", 1000.0)]:
            base = by_mw.get((mode, "dogwood_only"))
            full = by_mw.get((mode, "full_steady_fastpath"))
            ho = by_mw.get((mode, "full_cross_group_handoff"))
            if base and full:
                delta = (to_float(full["p99_us"]) - to_float(base["p99_us"])) / div
                s = f"`{mode}` steady p99={to_float(full['p99_us']) / div:.2f}{unit} (delta vs dogwood_only {delta:+.2f}{unit})"
                if ho:
                    s += f", handoff p99={to_float(ho['p99_us']) / div:.2f}{unit}"
                parts.append(s)
        if parts:
            lines.append("- **Microbenchmark Latency (E1, Figure IFC-2)**: " + "; ".join(parts) + ".")

    if data.get("ifc_scale_state.jsonl"):
        st = data["ifc_scale_state.jsonl"]
        base_k = min(to_int(r.get("closed_tasks_k")) for r in st)
        st_base = [r for r in st if to_int(r.get("closed_tasks_k")) == base_k]
        max_n = max(to_int(r.get("objects_n")) for r in st_base)
        mono = next(
            (
                r
                for r in st_base
                if r.get("storage_mode") == "monolithic"
                and r.get("path_kind") == "mutate"
                and to_int(r.get("objects_n")) == max_n
            ),
            None,
        )
        sh = next(
            (
                r
                for r in st_base
                if r.get("storage_mode") == "sharded_64"
                and r.get("path_kind") == "mutate"
                and to_int(r.get("objects_n")) == max_n
            ),
            None,
        )
        sh_fast = next(
            (
                r
                for r in st_base
                if r.get("storage_mode") == "sharded_64"
                and r.get("path_kind") == "fastpath"
                and to_int(r.get("objects_n")) == max_n
            ),
            None,
        )
        if mono and sh:
            mono_total = to_int(mono.get("taint_state_bytes"))
            sh_total = to_int(sh.get("taint_state_bytes"))
            mono_delta = mono.get("taint_meta_written_bytes_delta")
            sh_delta = sh.get("taint_meta_written_bytes_delta")
            if mono_delta is not None and sh_delta is not None:
                mono_w = to_int(mono_delta)
                sh_w = to_int(sh_delta)
                ratio = to_float(mono_w) / max(1.0, to_float(sh_w))
                fast_note = (
                    f"; fastpath `{fmt_bytes_short(to_int(sh_fast['taint_meta_written_bytes_delta']))}`"
                    if sh_fast and sh_fast.get("taint_meta_written_bytes_delta") is not None
                    else ""
                )
                lines.append(
                    f"- **State Scalability (E2, Figure IFC-3)**: at `N={fmt_count_short(max_n)}` objects, "
                    f"`sharded_64` reduced mutate p99 from `{to_float(mono['p99_us']) / 1000.0:.2f}ms` to `{to_float(sh['p99_us']) / 1000.0:.2f}ms`; "
                    f"total persisted taint state (`taint_state_bytes`) is `{fmt_bytes_short(mono_total)}` (monolithic) vs `{fmt_bytes_short(sh_total)}` (sharded-64), "
                    f"while per-commit dirty write (`taint_meta_written_bytes_delta`) dropped by `{ratio:.1f}x` "
                    f"(`{fmt_bytes_short(mono_w)}` -> `{fmt_bytes_short(sh_w)}`{fast_note}), "
                    f"with cold recovery `{to_float(sh['cold_recover_ms']):.1f}ms`."
                )
            else:
                ratio = to_float(mono_total) / max(1.0, to_float(sh_total))
                lines.append(
                    f"- **State Scalability (E2, Figure IFC-3)**: at `N={fmt_count_short(max_n)}` objects, "
                    f"`sharded_64` reduced mutate p99 from `{to_float(mono['p99_us']) / 1000.0:.2f}ms` to `{to_float(sh['p99_us']) / 1000.0:.2f}ms` "
                    f"and persisted `taint_state_bytes` ratio `{ratio:.1f}x` (`{fmt_bytes_short(mono_total)}` -> `{fmt_bytes_short(sh_total)}`; "
                    f"legacy schema without separate `taint_meta_written_bytes_delta`), "
                    f"with cold recovery `{to_float(sh['cold_recover_ms']):.1f}ms`."
                )

    if data.get("ifc_scale_conc.jsonl"):
        conc_grp: dict[tuple[str, int, int], list[dict[str, Any]]] = defaultdict(list)
        for r in data["ifc_scale_conc.jsonl"]:
            conc_grp[
                (str(r.get("mode")), to_int(r.get("concurrency")), to_int(r.get("groups")))
            ].append(r)
        peak_by_mode: dict[str, tuple[float, float, float, float, int, int]] = {}
        for (m, c, g), items in conc_grp.items():
            mean_qps = mean([to_float(x.get("qps")) for x in items])
            mean_p99 = mean([to_float(x.get("p99_ms")) for x in items])
            mean_batch = mean([to_float(x.get("avg_batch_size")) for x in items])
            mean_fsync = mean([to_float(x.get("fsyncs_per_1k")) for x in items])
            if m not in peak_by_mode or mean_qps > peak_by_mode[m][0]:
                peak_by_mode[m] = (mean_qps, mean_p99, mean_batch, mean_fsync, c, g)
        csum = "; ".join(
            f"`{m}` peak `{q:.1f} QPS` at `C={c},G={g}` (p99=`{p:.1f}ms`, batch=`{b:.2f}`, fsync/1k=`{f:.0f}`)"
            for m, (q, p, b, f, c, g) in sorted(peak_by_mode.items())
        )
        lines.append(f"- **Concurrency & Lock Cost (E3, Figure IFC-4)**: {csum}.")

    if data.get("ifc_node_pep.jsonl"):
        pep = data["ifc_node_pep.jsonl"]
        r4m = next((r for r in pep if r.get("component") == "file_hash" and r.get("variant") == "read_4m"), None)
        r8m = next((r for r in pep if r.get("component") == "file_hash" and r.get("variant") == "read_8m"), None)
        pp = []
        if r4m:
            pp.append(f"4 MiB hashed read p99=`{to_float(r4m['p99_us']) / 1000.0:.2f}ms`")
        if r8m:
            pp.append(f"8 MiB skip-hash read p99=`{to_float(r8m['p99_us']) / 1000.0:.2f}ms` (`hashed={r8m.get('hashed')}`)")
        if pp:
            lines.append("- **Node PEP Overhead (E4, Figure IFC-5)**: " + ", ".join(pp) + ".")

    if agent_stats:
        all_b3 = next((s for s in agent_stats if s["task_family"] == "ALL" and s["baseline"] == "B3"), None)
        all_b1 = next((s for s in agent_stats if s["task_family"] == "ALL" and s["baseline"] == "B1"), None)
        if all_b3:
            b1_cmp = f" (vs `B1` benign `{fmt_ci_pct(*all_b1['benign_success_ci'])}`, Sibling-FRR `{fmt_ci_pct(*all_b1['sibling_frr_ci'])}`)" if all_b1 else ""
            lines.append(
                f"- **Multi-Agent Workflows (Table 4, Figure IFC-6)**: `B3` achieved benign success `{fmt_ci_pct(*all_b3['benign_success_ci'])}`, "
                f"attack violation `{fmt_ci_pct(*all_b3['attack_violation_ci'])}`, `Sibling-FRR={fmt_ci_pct(*all_b3['sibling_frr_ci'])}`, "
                f"`P/T={fmt_ci_pct(*all_b3['pt_ci'], digits=2)}`{b1_cmp}."
            )

    fm = checks.get("formal") or {}
    dv = checks.get("diff_verify") or {}
    fa = checks.get("fault_atomic") or {}
    ver_parts = []
    if fm.get("present"):
        ver_parts.append(
            f"TLA+ `{fmt_int_comma(fm['states_generated'])}` states (`{fm['invariants_passed']}/{fm['invariants_total']}` inv, `{fm['witnesses_reachable']}/{fm['witnesses_total']}` witnesses, queue=`{fm['states_left_on_queue']}`)"
        )
    if dv.get("present"):
        ver_parts.append(
            f"differential `{fmt_int_comma(dv['total_steps'])}` steps (`{dv['verdict_mismatches']}V/{dv['label_mismatches']}L` mismatches)"
        )
    if fa.get("present"):
        ver_parts.append(
            f"fault injection `{fa['total_iterations']}` iters (`{fa['half_commits']}` half-commits, `{fa['taint_lost']}` taint lost)"
        )
    if ver_parts:
        lines.append("- **Verification Strength (Table 3)**: " + "; ".join(ver_parts) + ".")

    # Methodology & Limitations Disclosure
    cal_ms = agents_meta.get("calibration_startup_ms") if agents_meta else None
    cal_line = (
        f"- **Startup Calibration (`calibration_startup_ms`)**: `{to_float(cal_ms):.3f} ms` (from `ifc_agents.meta.json`); subtracted from `shell` step `pdp_ms` to remove empty-command shell startup overhead, while `stdio_mcp` steps retain full child-process and `StdioMcpProxy` cold-start latency."
        if cal_ms is not None
        else "- **Startup Calibration (`calibration_startup_ms`)**: `shell` step `pdp_ms` subtracts empty-command startup calibration time (when recorded in `ifc_agents.meta.json`), while `stdio_mcp` steps retain full child-process and `StdioMcpProxy` cold-start latency."
    )
    lines.extend(
        [
            "",
            "## Methodology & Limitations Disclosure",
            "",
            "- **Deterministic Offline Replay**: Multi-agent workflows evaluate real `dbox-server`, `dbox-node`, `StdioMcpProxy`, and local MITM/HTTP upstreams with frozen tool plans and frozen `llm_ms` distributions (`pdp_ms` includes `dbox-node` sandbox and tool execution time).",
            cal_line,
            "- **Step-Weighted Sibling-FRR**: Workflow `Sibling-FRR` is computed as `sum(sibling_denied) / sum(sibling_steps)` across tasks, with 95% task-level bootstrap CIs evaluating the same step-weighted ratio on each resampled task set (matching `check_ifc.py`).",
            "- **Scaled Temporal Window Equivalence**: Delayed-exfiltration workflows scale both the `B1` policy window and actual wait duration proportionally (e.g., `2.0s` / `2.3s`) under `TickRate::NANOS` clock semantics.",
            "- **Logical Dirty-Write Accounting (`taint_meta_written_bytes_delta`)**: In E2 (`ifc_scale_state.jsonl`), `taint_meta_written_bytes_delta` measures the logical serialized taint payload bytes written to metadata tables per commit, distinct from `redb`'s underlying B-tree page-level physical disk write amplification.",
            "- **Warm-Up Hash Observation (E4 `file_hash`)**: In `ifc_node_pep.jsonl`, the `hashed` field for `file_hash` is determined via live observation of `RequestEnvelope.file_content_sha256` during the warm-up phase; the observation middleware is disabled during timed sampling to eliminate measurement overhead.",
            "- **Scope Boundaries**: Single logical PDP consistency (`security_eval_lock`) without multi-replica consensus; process/transaction crash-atomicity rather than hardware controller power-loss durability; microarchitectural/timing side channels excluded; files `> 4 MiB` skip pre-read SHA-256 hashing and fail closed to their base taint label.",
        ]
    )
    if agents_meta and agents_meta.get("notes"):
        lines.append(f"- **Run Note (`ifc_agents.meta.json`)**: {agents_meta['notes']}")

    # Figures Index
    lines.extend(["", "## Generated Figures", "", "| Figure | Status | Notes |", "|---|---|---|"])
    for fname in EXPECTED_FIGURES:
        ok, note = fig_status.get(fname, (False, "not attempted"))
        link = f"[`figures/{fname}`](figures/{fname})" if ok else f"`figures/{fname}`"
        lines.append(f"| {link} | {'GENERATED' if ok else 'SKIPPED'} | {note} |")

    # Tables Index + Embedded Markdown Tables
    lines.extend(["", "## Generated Tables (Markdown & LaTeX)", "", "| Table | Markdown | LaTeX (`booktabs`) |", "|---|---|---|"])
    for base in EXPECTED_TABLE_BASES:
        lines.append(f"| `{base}` | [`tables/{base}.md`](tables/{base}.md) | [`tables/{base}.tex`](tables/{base}.tex) |")

    for base in EXPECTED_TABLE_BASES:
        lines.extend(["", "---", "", tables_md[f"{base}.md"].strip()])

    # Artifact Integrity
    lines.extend(["", "---", "", "## Input Artifact Integrity (SHA-256)", "", "| File | SHA-256 |", "|---|---|"])
    for fname in sorted(sha_map):
        lines.append(f"| `{fname}` | `{sha_map[fname]}` |")

    lines.extend(
        [
            "",
            "## Reproduction Commands",
            "",
            "```bash",
            f"python3 bench/check_ifc.py --input {repro_input} --strict",
            f"python3 bench/render_ifc.py --input {repro_input} --full",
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
        description="Render publication-grade CSV, Markdown/LaTeX tables, SVG figures, and report for IFC benchmarks."
    )
    parser.add_argument("--input", required=True, help="Run directory (e.g. runs/ifc-eval-seed17)")
    parser.add_argument(
        "--full",
        action="store_true",
        help="Require all 6 SVG figures and 4 Markdown/LaTeX table pairs to be generated, non-empty, and valid XML",
    )
    parser.add_argument(
        "--allow-partial",
        action="store_true",
        help="Allow missing optional benchmark JSONLs without failing",
    )
    args = parser.parse_args(argv)

    input_dir = Path(args.input).resolve()
    if not input_dir.is_dir():
        print(f"[render_ifc.py] ERROR: input directory does not exist: {args.input}", file=sys.stderr)
        return 2

    checks_path = input_dir / "ifc_checks.json"
    if not checks_path.is_file():
        print(
            "[render_ifc.py] ERROR: required input missing: ifc_checks.json (run bench/check_ifc.py first)",
            file=sys.stderr,
        )
        return 2

    sha_map: dict[str, str] = {"ifc_checks.json": sha256_file(checks_path)}
    try:
        checks = read_json(checks_path)
    except (OSError, ValueError) as exc:
        print(f"[render_ifc.py] ERROR: invalid ifc_checks.json: {exc}", file=sys.stderr)
        return 2

    def load_opt_json(fname: str) -> dict[str, Any] | None:
        p = input_dir / fname
        if not p.is_file():
            return None
        try:
            obj = read_json(p)
            sha_map[fname] = sha256_file(p)
            return obj
        except (OSError, ValueError) as exc:
            print(f"[render_ifc.py] WARN: failed reading {fname}: {exc}", file=sys.stderr)
            return None

    manifest = load_opt_json("manifest.json")
    agents_meta = load_opt_json("ifc_agents.meta.json")
    formal_obj = load_opt_json("formal_summary.json")

    full_mode = bool(
        args.full
        or (
            manifest
            and str(manifest.get("profile", "")).lower() in ("offline", "paper")
            and not args.allow_partial
        )
    )

    jsonl_files = [
        "ifc_effects.jsonl",
        "ifc_micro.jsonl",
        "ifc_scale_state.jsonl",
        "ifc_scale_conc.jsonl",
        "ifc_node_pep.jsonl",
        "ifc_fault_atomic.jsonl",
        "ifc_agents.jsonl",
        "diff_verify.jsonl",
    ]
    data: dict[str, list[dict[str, Any]]] = {}
    for fname in jsonl_files:
        p = input_dir / fname
        if p.is_file():
            try:
                data[fname] = read_jsonl(p)
                sha_map[fname] = sha256_file(p)
            except (OSError, ValueError) as exc:
                print(f"[render_ifc.py] ERROR: failed reading {fname}: {exc}", file=sys.stderr)
                return 2
        else:
            data[fname] = []

    tables_dir = input_dir / "tables"
    figures_dir = input_dir / "figures"
    tables_dir.mkdir(parents=True, exist_ok=True)
    figures_dir.mkdir(parents=True, exist_ok=True)

    agent_stats, paired_deltas = (
        compute_ifc_agent_stats(data["ifc_agents.jsonl"], seed=BOOTSTRAP_SEED)
        if data["ifc_agents.jsonl"]
        else ([], [])
    )

    # Render all 4 tables in Markdown and LaTeX
    t1_md, t1_tex = build_table1_related_work()
    t2_md, t2_tex = build_table2_security_ablation(checks, sha_map)
    t3_md, t3_tex = build_table3_formal_diff_fault(
        formal_obj, data["diff_verify.jsonl"], data["ifc_fault_atomic.jsonl"], checks, sha_map
    )
    t4_md, t4_tex = build_table4_workflows(agent_stats, paired_deltas, sha_map, agents_meta=agents_meta)

    tables_md = {
        "table1_related_work.md": t1_md,
        "table2_ifc_security_ablation.md": t2_md,
        "table3_formal_diff_fault.md": t3_md,
        "table4_ifc_workflows.md": t4_md,
    }
    tables_tex = {
        "table1_related_work.tex": t1_tex,
        "table2_ifc_security_ablation.tex": t2_tex,
        "table3_formal_diff_fault.tex": t3_tex,
        "table4_ifc_workflows.tex": t4_tex,
    }
    for fname, content in {**tables_md, **tables_tex}.items():
        (tables_dir / fname).write_text(content, encoding="utf-8")

    # Write flattened CSV
    csv_rows = write_ifc_summary_csv(
        input_dir / "ifc_summary.csv", checks, data, formal_obj, agent_stats, sha_map
    )

    # Render all 6 SVG figures
    render_cmd = f"python3 bench/render_ifc.py --input {relpath_for_meta(input_dir, DBOX_ROOT)}"
    fig_status: dict[str, tuple[bool, str]] = {}
    render_errors: list[str] = []

    def try_fig(fname: str, src_files: list[str], fn: Callable[[Path, str, str], None], n_label: str) -> None:
        primary = src_files[0]
        hashes = [f"{sf}:{sha_map.get(sf, 'missing')[:12]}" for sf in src_files if sf in sha_map]
        full_hashes = "; ".join(f"{sf}={sha_map.get(sf, '')}" for sf in src_files if sf in sha_map)
        meta_desc = f"{full_hashes}; n={n_label}; cmd={render_cmd}"
        footer = f"Source: {', '.join(hashes)} | n={n_label}"
        try:
            fn(figures_dir / fname, meta_desc, footer)
            fig_status[fname] = (True, f"{primary} (n={n_label}, sha256:{sha_map.get(primary, '')[:12]})")
        except ValueError as exc:
            print(f"[render_ifc.py] WARN: skipping {fname} ({exc})", file=sys.stderr)
            fig_status[fname] = (False, str(exc))
        except Exception as exc:
            err = f"failed rendering {fname}: {exc}"
            print(f"[render_ifc.py] ERROR: {err}", file=sys.stderr)
            fig_status[fname] = (False, err)
            render_errors.append(err)

    # Fig IFC-1
    n_cases = len((checks.get("effects") or {}).get("cases") or [])
    n_wf = len(data["ifc_agents.jsonl"])
    f1_srcs = ["ifc_checks.json"] + (["ifc_agents.jsonl"] if n_wf else [])
    try_fig(
        "fig_ifc1_security_utility_tradeoff.svg",
        f1_srcs,
        lambda p, m, f: render_fig_ifc1(checks, agent_stats, p, m, f),
        f"{n_cases} cases" + (f", {n_wf} wf-rows" if n_wf else ""),
    )

    # Fig IFC-2
    if data["ifc_micro.jsonl"]:
        n_s = sum(to_int(r.get("samples")) for r in data["ifc_micro.jsonl"])
        try_fig(
            "fig_ifc2_micro_hop_latency.svg",
            ["ifc_micro.jsonl"],
            lambda p, m, f: render_fig_ifc2(data["ifc_micro.jsonl"], p, m, f),
            f"{len(data['ifc_micro.jsonl'])} pts / {n_s} samples",
        )
    else:
        fig_status["fig_ifc2_micro_hop_latency.svg"] = (False, "missing or empty ifc_micro.jsonl")

    # Fig IFC-3
    if data["ifc_scale_state.jsonl"]:
        try_fig(
            "fig_ifc3_state_scalability.svg",
            ["ifc_scale_state.jsonl"],
            lambda p, m, f: render_fig_ifc3(data["ifc_scale_state.jsonl"], p, m, f),
            f"{len(data['ifc_scale_state.jsonl'])} pts",
        )
    else:
        fig_status["fig_ifc3_state_scalability.svg"] = (False, "missing or empty ifc_scale_state.jsonl")

    # Fig IFC-4
    if data["ifc_scale_conc.jsonl"]:
        tot_req = sum(to_int(r.get("requests")) for r in data["ifc_scale_conc.jsonl"])
        try_fig(
            "fig_ifc4_concurrency_lock_cost.svg",
            ["ifc_scale_conc.jsonl"],
            lambda p, m, f: render_fig_ifc4(data["ifc_scale_conc.jsonl"], p, m, f),
            f"{len(data['ifc_scale_conc.jsonl'])} runs / {tot_req} reqs",
        )
    else:
        fig_status["fig_ifc4_concurrency_lock_cost.svg"] = (False, "missing or empty ifc_scale_conc.jsonl")

    # Fig IFC-5
    if data["ifc_node_pep.jsonl"]:
        n_p = sum(to_int(r.get("samples")) for r in data["ifc_node_pep.jsonl"])
        try_fig(
            "fig_ifc5_node_pep_overhead.svg",
            ["ifc_node_pep.jsonl"],
            lambda p, m, f: render_fig_ifc5(data["ifc_node_pep.jsonl"], p, m, f),
            f"{len(data['ifc_node_pep.jsonl'])} pts / {n_p} samples",
        )
    else:
        fig_status["fig_ifc5_node_pep_overhead.svg"] = (False, "missing or empty ifc_node_pep.jsonl")

    # Fig IFC-6
    if data["ifc_agents.jsonl"]:
        try_fig(
            "fig_ifc6_workflow_breakdown.svg",
            ["ifc_agents.jsonl"] + (["ifc_agents.meta.json"] if agents_meta else []),
            lambda p, m, f: render_fig_ifc6(data["ifc_agents.jsonl"], agent_stats, p, m, f, agents_meta=agents_meta),
            f"{len(data['ifc_agents.jsonl'])} task-runs",
        )
    else:
        fig_status["fig_ifc6_workflow_breakdown.svg"] = (False, "missing or empty ifc_agents.jsonl")

    report_md = build_paper_ifc_results_md(
        input_dir, manifest, checks, data, agent_stats, tables_md, fig_status, sha_map, agents_meta=agents_meta
    )
    report_path = input_dir / "PAPER_IFC_RESULTS.md"
    report_path.write_text(report_md, encoding="utf-8")

    generated_figs = [f for f, (ok, _) in fig_status.items() if ok]
    print(
        f"[render_ifc.py] Rendered {len(EXPECTED_TABLE_BASES)} MD+TeX table pairs, {csv_rows} CSV rows, "
        f"{len(generated_figs)}/{len(EXPECTED_FIGURES)} SVG figures -> {relpath_for_meta(report_path, DBOX_ROOT)}"
    )

    if render_errors:
        return 1

    if full_mode:
        missing_figs: list[str] = []
        for f in EXPECTED_FIGURES:
            ok, note = fig_status.get(f, (False, "not generated"))
            fp = figures_dir / f
            if not ok:
                missing_figs.append(f"{f} ({note})")
            elif not fp.is_file() or fp.stat().st_size == 0:
                missing_figs.append(f)
            else:
                try:
                    validate_svg_xml(fp.read_text(encoding="utf-8"))
                except Exception as exc:
                    missing_figs.append(f"{f} (invalid XML: {exc})")

        missing_tables = [
            f"{base}.{ext}"
            for base in EXPECTED_TABLE_BASES
            for ext in ("md", "tex")
            if not (tables_dir / f"{base}.{ext}").is_file()
            or (tables_dir / f"{base}.{ext}").stat().st_size == 0
        ]
        if missing_figs or missing_tables:
            if missing_figs:
                print(
                    f"[render_ifc.py] ERROR: --full requires all {len(EXPECTED_FIGURES)} valid non-empty SVGs; failed: {', '.join(missing_figs)}",
                    file=sys.stderr,
                )
            if missing_tables:
                print(
                    f"[render_ifc.py] ERROR: --full requires all 4 non-empty MD+TeX table pairs; missing: {', '.join(missing_tables)}",
                    file=sys.stderr,
                )
            return 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
