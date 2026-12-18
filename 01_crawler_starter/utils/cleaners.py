"""商业数据清洗常用函数库（接单高频脏活统一封装）"""

from __future__ import annotations

import re
from typing import Optional

STAR_WORDS_MAP = {
    "one": 1,
    "two": 2,
    "three": 3,
    "four": 4,
    "five": 5,
    "一": 1,
    "二": 2,
    "三": 3,
    "四": 4,
    "五": 5,
}

ILLEGAL_FILENAME_RE = re.compile(r'[\\/:*?"<>|\r\n\t]+')
MULTI_SPACE_RE = re.compile(r"\s+")
HTML_TAG_RE = re.compile(r"<[^>]+>")


def strip_html_tags(text: Optional[str]) -> str:
    """去除商品标题等文本中夹杂的高亮 HTML 标签（如 <span class=H>YSL</span>）"""
    if not text:
        return ""
    return clean_text(HTML_TAG_RE.sub("", str(text)))


def parse_chinese_sales(text: Optional[str]) -> Optional[int]:
    """将 '2万+人付款' / '1.5万人收货' / '500+人付款' / '36人付款' 转为便于 Excel 排序的纯整数"""
    if not text:
        return None
    s = str(text).replace(",", "").strip()
    m = re.search(r"(\d+(?:\.\d+)?)\s*(万|千|w|W|k|K)?", s)
    if not m:
        return None
    num = float(m.group(1))
    unit = (m.group(2) or "").lower()
    if unit in ("万", "w"):
        return int(round(num * 10000))
    if unit in ("千", "k"):
        return int(round(num * 1000))
    return int(round(num))


def clean_text(text: Optional[str]) -> str:
    """去除首尾空白、&nbsp;、多余连续空格与换行"""
    if not text:
        return ""
    cleaned = text.replace("\xa0", " ").replace("\u3000", " ")
    return MULTI_SPACE_RE.sub(" ", cleaned).strip()


def extract_float(text: Optional[str]) -> Optional[float]:
    """从 '£51.77'、'¥1,299.50元' 等文本中提取纯浮点数"""
    if text is None:
        return None
    s = str(text).replace(",", "")
    m = re.search(r"-?\d+(?:\.\d+)?", s)
    return float(m.group(0)) if m else None


def extract_int(text: Optional[str]) -> Optional[int]:
    """从 'In stock (22 available)'、'171 分钟'、'1,024人评价' 中提取纯整数"""
    if text is None:
        return None
    s = str(text).replace(",", "")
    m = re.search(r"-?\d+", s)
    return int(m.group(0)) if m else None


def extract_date(text: Optional[str]) -> str:
    """提取常见日期格式并尽量规范为 YYYY-MM-DD"""
    if not text:
        return ""
    m = re.search(r"(\d{4})[-/.年](\d{1,2})[-/.月](\d{1,2})", text)
    if m:
        return f"{m.group(1)}-{int(m.group(2)):02d}-{int(m.group(3)):02d}"
    m2 = re.search(r"(\d{4})[-/.年](\d{1,2})", text)
    if m2:
        return f"{m2.group(1)}-{int(m2.group(2)):02d}"
    m3 = re.search(r"\b(\d{4})\b", text)
    return m3.group(1) if m3 else ""


def parse_star_rating(text: Optional[str]) -> Optional[int]:
    """把 'Three' / 'star-rating Four' / '五星' 转为 1~5 整数"""
    if not text:
        return None
    low = text.lower()
    for word, val in STAR_WORDS_MAP.items():
        if word in low:
            return val
    return extract_int(text)


def safe_filename(name: str, max_len: int = 80) -> str:
    """生成 Windows 安全文件名（防止保存图片/PDF 时因冒号/斜杠报错）"""
    cleaned = ILLEGAL_FILENAME_RE.sub("_", clean_text(name)).strip(" ._")
    return (cleaned or "unnamed")[:max_len]
