"""
L24 实战案例：动态 PUA 字体二进制表 (MFNT: cmap + glyf 轮廓指纹) 与 CSS 像素偏移加解码器

零外部依赖（纯 Python 标准库 struct + hashlib），用紧凑透明的二进制结构还原真实
WOFF/TTF 动态字体反爬的核心机理：
    1. 每次请求随机把数字 '0'~'9' 重新映射到私用区码点 U+E600~U+E609（硬编码码点表必失效！）；
    2. 把 (codepoint -> glyph_id) 的 cmap 表 + 每个字形的矢量轮廓坐标点 (glyf) 打包成二进制字节流；
    3. 爬虫解析二进制字体 -> 计算每个字形的轮廓指纹 hash -> 与基准 0~9 轮廓库比对 -> 动态还原映射表！
    4. 同时演示电商/房产高频的 CSS 像素坐标乱序偏移（DOM 顺序打乱，按 style.left 从小到大排序还原）！

独立运行：
    .venv/Scripts/python.exe 02_js_reverse/cases/L24_font_woff_and_css_offset_lab/font_generator.py
"""

from __future__ import annotations

import base64
import hashlib
import random
import re
import struct
from typing import Any

MFNT_MAGIC = b"MFNT"
PUA_CODEPOINTS = [0xE600 + i for i in range(10)]

# 10 个阿拉伯数字的模拟字形矢量轮廓坐标点（真实 TTF/WOFF 中保存在 glyf 表的轮廓点集）
BASE_GLYPH_CONTOURS: dict[str, list[tuple[int, int]]] = {
    "0": [(100, 0), (400, 0), (450, 300), (400, 600), (100, 600), (50, 300)],
    "1": [(200, 520), (260, 600), (260, 0), (210, 0)],
    "2": [(80, 500), (250, 600), (420, 480), (280, 260), (80, 0), (430, 0)],
    "3": [(90, 540), (390, 560), (260, 310), (410, 140), (240, 0), (80, 60)],
    "4": [(340, 0), (340, 600), (70, 200), (430, 200)],
    "5": [(410, 600), (110, 600), (100, 340), (390, 310), (380, 40), (90, 20)],
    "6": [(380, 560), (130, 460), (90, 120), (260, 0), (410, 150), (240, 290)],
    "7": [(80, 600), (430, 600), (210, 0)],
    "8": [(250, 600), (400, 460), (250, 310), (420, 140), (250, 0), (80, 140), (250, 310), (100, 460)],
    "9": [(110, 40), (360, 140), (410, 480), (240, 600), (90, 450), (260, 310)],
}


def compute_contour_fingerprint(points: list[tuple[int, int]]) -> str:
    """对字形轮廓点集做确定性哈希，得到独立于码点和 glyph_id 的“字形指纹”"""
    canonical = ";".join(f"{x},{y}" for x, y in points)
    return hashlib.sha256(canonical.encode("ascii")).hexdigest()[:16]


# 爬虫侧预先制作一次并保存的“基准字形指纹 -> 真实数字”字典（真实项目对应首次肉眼标注一次基准 TTF）
REFERENCE_FINGERPRINT_TO_DIGIT: dict[str, str] = {
    compute_contour_fingerprint(pts): digit
    for digit, pts in BASE_GLYPH_CONTOURS.items()
}


def generate_dynamic_font_bundle(seed: int | None = None) -> dict[str, Any]:
    """
    模拟目标站后端：每次请求动态随机重排 PUA 码点与 glyph_id，打包为二进制 MFNT 字体载荷。
    二进制格式：
      Header : 4B magic ("MFNT") + 2B version(1) + 2B count(10)
      cmap   : count * (2B codepoint, 2B glyph_id)
      glyf   : count * (2B glyph_id, 2B num_pts, num_pts * (2B signed x, 2B signed y))
    """
    rng = random.Random(seed)
    digits = list("0123456789")
    codepoints = list(PUA_CODEPOINTS)
    glyph_ids = list(range(101, 111))
    rng.shuffle(codepoints)
    rng.shuffle(glyph_ids)

    digit_to_cp: dict[str, int] = {}
    cmap_entries: list[tuple[int, int]] = []
    glyf_entries: list[tuple[int, list[tuple[int, int]]]] = []

    for digit, cp, gid in zip(digits, codepoints, glyph_ids):
        digit_to_cp[digit] = cp
        cmap_entries.append((cp, gid))
        glyf_entries.append((gid, BASE_GLYPH_CONTOURS[digit]))

    # 打乱 glyf 存储顺序，验证解析器必须真正走 cmap -> glyph_id -> 轮廓指纹，不能猜顺序！
    rng.shuffle(glyf_entries)

    buf = bytearray()
    buf.extend(struct.pack(">4sHH", MFNT_MAGIC, 1, len(digits)))
    for cp, gid in cmap_entries:
        buf.extend(struct.pack(">HH", cp, gid))
    for gid, pts in glyf_entries:
        buf.extend(struct.pack(">HH", gid, len(pts)))
        for x, y in pts:
            buf.extend(struct.pack(">hh", x, y))

    font_bytes = bytes(buf)
    return {
        "font_bytes": font_bytes,
        "font_b64": base64.b64encode(font_bytes).decode("ascii"),
        "digit_to_cp": digit_to_cp,
    }


def parse_binary_font_to_digit_map(
    font_bytes: bytes,
    ref_fp_map: dict[str, str] = REFERENCE_FINGERPRINT_TO_DIGIT,
) -> dict[str, str]:
    """爬虫侧核心解码函数：解析二进制 MFNT(cmap + glyf) -> 轮廓指纹匹配 -> 返回 {PUA字符: 真实数字}"""
    if len(font_bytes) < 8:
        raise ValueError("字体二进制过短")
    magic, version, count = struct.unpack_from(">4sHH", font_bytes, 0)
    if magic != MFNT_MAGIC or version != 1:
        raise ValueError(f"非法字体魔数或版本: magic={magic!r}, version={version}")

    offset = 8
    cmap: dict[int, int] = {}
    for _ in range(count):
        cp, gid = struct.unpack_from(">HH", font_bytes, offset)
        offset += 4
        cmap[cp] = gid

    gid_to_fp: dict[int, str] = {}
    for _ in range(count):
        gid, num_pts = struct.unpack_from(">HH", font_bytes, offset)
        offset += 4
        pts: list[tuple[int, int]] = []
        for _ in range(num_pts):
            x, y = struct.unpack_from(">hh", font_bytes, offset)
            offset += 4
            pts.append((x, y))
        gid_to_fp[gid] = compute_contour_fingerprint(pts)

    pua_to_digit: dict[str, str] = {}
    for cp, gid in cmap.items():
        fp = gid_to_fp[gid]
        if fp not in ref_fp_map:
            raise KeyError(f"未识别的字形指纹: {fp}")
        pua_to_digit[chr(cp)] = ref_fp_map[fp]
    return pua_to_digit


def encode_text_with_pua(plain_text: str, digit_to_cp: dict[str, int]) -> str:
    """把明文中的阿拉伯数字替换成当次动态 PUA 码点"""
    return "".join(chr(digit_to_cp[ch]) if ch in digit_to_cp else ch for ch in plain_text)


def decode_pua_text(pua_text: str, pua_to_digit: dict[str, str]) -> str:
    """用动态还原出的映射表把 PUA 乱码还原回可读数字（同时兼容 &#xe601; HTML 实体形式）"""
    unescaped = re.sub(
        r"&#x([0-9a-fA-F]+);",
        lambda m: chr(int(m.group(1), 16)),
        pua_text,
    )
    return "".join(pua_to_digit.get(ch, ch) for ch in unescaped)


def encode_css_offset_html(value_str: str, step_px: int = 14, seed: int | None = None) -> str:
    """模拟 CSS 偏移反爬：把每个字符套上 <i class='d' style='left: XXpx'> 并打乱 DOM 顺序"""
    rng = random.Random(seed)
    tags = [
        f'<i class="d" style="left: {idx * step_px}px">{ch}</i>'
        for idx, ch in enumerate(value_str)
    ]
    if len(tags) > 1:
        original = list(tags)
        rng.shuffle(tags)
        if tags == original:
            tags.reverse()
    return '<span class="price-box">' + "".join(tags) + "</span>"


def decode_css_offset_html(html_snippet: str) -> tuple[str, str]:
    """返回 (按 DOM 顺序拼接的错误假文本, 按 style.left 像素排序还原的真实文本)"""
    matches = re.findall(r'style="left:\s*([0-9.]+)px">([^<]+)</i>', html_snippet)
    naive_dom_order = "".join(ch for _, ch in matches)
    sorted_chars = [ch for _, ch in sorted(matches, key=lambda pair: float(pair[0]))]
    return naive_dom_order, "".join(sorted_chars)


if __name__ == "__main__":
    b1 = generate_dynamic_font_bundle(seed=101)
    b2 = generate_dynamic_font_bundle(seed=202)
    assert b1["digit_to_cp"] != b2["digit_to_cp"], "两次动态字体映射应当不同"

    map1 = parse_binary_font_to_digit_map(b1["font_bytes"])
    map2 = parse_binary_font_to_digit_map(b2["font_bytes"])

    raw_salary = "18k-25k"
    enc1 = encode_text_with_pua(raw_salary, b1["digit_to_cp"])
    enc2 = encode_text_with_pua(raw_salary, b2["digit_to_cp"])
    assert enc1 != enc2
    assert decode_pua_text(enc1, map1) == raw_salary
    assert decode_pua_text(enc2, map2) == raw_salary

    css_html = encode_css_offset_html("2980", seed=77)
    wrong_dom, real_price = decode_css_offset_html(css_html)
    assert wrong_dom != "2980" and real_price == "2980"

    print("[L24 动态字体 + CSS偏移 | Python] font_generator.py 自测 PASS")
    print(f"  二进制字体 : MFNT {len(b1['font_bytes'])} bytes (含 cmap + 10 组 glyf 矢量轮廓)")
    print(f"  动态PUA演示: 原始 '{raw_salary}' -> R1码点={enc1.encode('unicode_escape').decode()} -> 还原 '{decode_pua_text(enc1, map1)}'")
    print(f"  CSS偏移演示: DOM乱序读作 '{wrong_dom}' -> 按 left 排序还原 '{real_price}'")
