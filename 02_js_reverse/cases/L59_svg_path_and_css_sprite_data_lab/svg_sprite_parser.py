"""
L59 实战解析器（纯标准库零依赖）：SVG <path d="M/L/H/V"> 折线图数值反算 + CSS Sprite 图标偏移映射

直接运行自测：
    .venv/Scripts/python.exe 02_js_reverse/cases/L59_svg_path_and_css_sprite_data_lab/svg_sprite_parser.py
"""

from __future__ import annotations

import re
import sys
import xml.etree.ElementTree as ET
from typing import Any

PATH_TOKEN_RE = re.compile(r"([MLHVmlhv])|(-?\d+(?:\.\d+)?)")
BG_POS_RE = re.compile(r"background-position\s*:\s*(-?\d+(?:\.\d+)?)px\s+(-?\d+(?:\.\d+)?)px", re.IGNORECASE)
SPRITE_RULE_RE = re.compile(
    r"\.sprite-map\[data-label=['\"]([^'\"]+)['\"]\]\s*\{[^}]*background-position\s*:\s*(-?\d+)px\s+(-?\d+)px",
    re.IGNORECASE,
)


def parse_svg_path_points(d_attr: str) -> list[tuple[float, float]]:
    """
    解析 SVG <path d="..."> 中的 M/L/H/V（含小写相对命令 m/l/h/v），返回按序排列的 (x, y) 像素坐标列表。
    """
    tokens = [m.group(1) or m.group(2) for m in PATH_TOKEN_RE.finditer(d_attr)]
    points: list[tuple[float, float]] = []
    cmd = ""
    idx = 0
    cur_x = 0.0
    cur_y = 0.0

    while idx < len(tokens):
        tok = tokens[idx]
        if tok in "MLHVmlhv":
            cmd = tok
            idx += 1
            continue

        if cmd in ("M", "L"):
            cur_x = float(tokens[idx])
            cur_y = float(tokens[idx + 1])
            idx += 2
            points.append((cur_x, cur_y))
            if cmd == "M":
                cmd = "L"  # SVG 规范：M 后连续坐标对隐式视为 L
        elif cmd in ("m", "l"):
            cur_x += float(tokens[idx])
            cur_y += float(tokens[idx + 1])
            idx += 2
            points.append((cur_x, cur_y))
            if cmd == "m":
                cmd = "l"
        elif cmd == "H":
            cur_x = float(tokens[idx])
            idx += 1
            points.append((cur_x, cur_y))
        elif cmd == "h":
            cur_x += float(tokens[idx])
            idx += 1
            points.append((cur_x, cur_y))
        elif cmd == "V":
            cur_y = float(tokens[idx])
            idx += 1
            points.append((cur_x, cur_y))
        elif cmd == "v":
            cur_y += float(tokens[idx])
            idx += 1
            points.append((cur_x, cur_y))
        else:
            raise ValueError(f"Unsupported SVG path command: {cmd!r}")

    return points


def invert_y_to_value(
    y_px: float,
    *,
    plot_top: float,
    plot_bottom: float,
    y_min: float,
    y_max: float,
) -> float:
    """
    SVG 坐标系 y=0 在顶部（与数学笛卡尔坐标系上下颠倒！）：
        value = y_max - ((y_px - plot_top) / (plot_bottom - plot_top)) * (y_max - y_min)
    """
    plot_height = plot_bottom - plot_top
    if plot_height <= 0:
        raise ValueError("Invalid SVG plot height")
    ratio = (y_px - plot_top) / plot_height
    return round(y_max - ratio * (y_max - y_min), 2)


def extract_chart_and_sprites(html_text: str) -> dict[str, Any]:
    """
    从完整 HTML 页面中：
      1. 提取动态 CSS Sprite 偏移坐标 -> 评级标签字典；
      2. 解析 SVG Y 轴刻度（y_top/y_max, y_bottom/y_min）与 `<path id="price-line">`；
      3. 反算出所有历史价格数值与所有 SKU 的 CSS Sprite 评分！
    """
    # 1) 解析页面动态 <style> 中的 CSS Sprite 坐标映射表
    sprite_map: dict[tuple[int, int], str] = {}
    for label, x_str, y_str in SPRITE_RULE_RE.findall(html_text):
        sprite_map[(int(x_str), int(y_str))] = label

    # 2) 解析内嵌 <svg> 片段（使用标准库 xml.etree.ElementTree）
    svg_match = re.search(r"(<svg\b[^>]*>.*?</svg>)", html_text, re.DOTALL | re.IGNORECASE)
    if not svg_match:
        raise ValueError("HTML 中未找到 <svg> 图表节点")
    svg_root = ET.fromstring(svg_match.group(1))

    ticks: list[tuple[float, float]] = []  # (y_px, numeric_val)
    path_d = ""
    for elem in svg_root.iter():
        tag = elem.tag.split("}")[-1]
        if tag == "text" and elem.attrib.get("class") == "y-tick":
            y_px = float(elem.attrib["y"])
            val = float((elem.text or "").strip())
            ticks.append((y_px, val))
        elif tag == "path" and elem.attrib.get("id") == "price-line":
            path_d = elem.attrib.get("d", "")

    if len(ticks) < 2 or not path_d:
        raise ValueError("未能从 SVG 提取完整 Y 轴刻度或 price-line 路径")

    # 按 y_px 排序：最小 y_px 在最上方（对应最大值 y_max），最大 y_px 在最下方（对应最小值 y_min）
    ticks.sort(key=lambda t: t[0])
    plot_top, y_max = ticks[0]
    plot_bottom, y_min = ticks[-1]

    raw_points = parse_svg_path_points(path_d)
    recovered_prices = [
        invert_y_to_value(y, plot_top=plot_top, plot_bottom=plot_bottom, y_min=y_min, y_max=y_max)
        for _, y in raw_points
    ]

    # 3) 解析各商品卡片中空文本 <span class="ico-badge" data-sku="..." style="background-position: ...">
    badge_re = re.compile(
        r'<span\s+class="ico-badge"\s+data-sku="([^"]+)"\s+style="([^"]+)"\s*></span>',
        re.IGNORECASE,
    )
    recovered_ratings: dict[str, str] = {}
    for sku, style_str in badge_re.findall(html_text):
        m = BG_POS_RE.search(style_str)
        if not m:
            continue
        pos_key = (int(float(m.group(1))), int(float(m.group(2))))
        recovered_ratings[sku] = sprite_map.get(pos_key, f"UNKNOWN{pos_key}")

    return {
        "y_min": y_min,
        "y_max": y_max,
        "point_count": len(raw_points),
        "prices": recovered_prices,
        "ratings": recovered_ratings,
    }


if __name__ == "__main__":
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")

    pts = parse_svg_path_points("M 40,140 L 144,100 H 248 V 60 L 352,20")
    vals = [invert_y_to_value(y, plot_top=20.0, plot_bottom=180.0, y_min=200.0, y_max=360.0) for _, y in pts]
    assert vals == [240.0, 280.0, 280.0, 320.0, 360.0], f"反算不匹配: {vals}"
    print("[L59 svg_sprite_parser.py] SVG M/L/H/V 坐标反算自测 PASS")
    print(f"  解析点数={len(pts)} | 反算价格={vals}")
