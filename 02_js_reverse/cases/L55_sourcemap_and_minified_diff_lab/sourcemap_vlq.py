"""
L55 生产维护核心工具（零依赖纯 Python 版）：
  1. Source Map v3 Base64-VLQ 编解码器（将压缩代码 (line, col) 精确反查回原始 TS/JS 文件、行号与变量名）
  2. 压缩前端 JS `v1 -> v2` 结构化 Diff 引擎（15 秒自动揪出网站改版后的新盐值、新请求头与新参数！）

直接运行自测：
    .venv/Scripts/python.exe 02_js_reverse/cases/L55_sourcemap_and_minified_diff_lab/sourcemap_vlq.py
"""

from __future__ import annotations

import re
import sys
from pathlib import Path
from typing import Any

B64_CHARS = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
B64_INDEX = {ch: idx for idx, ch in enumerate(B64_CHARS)}

VLQ_SHIFT = 5
VLQ_BASE = 1 << VLQ_SHIFT            # 32
VLQ_MASK = VLQ_BASE - 1              # 0x1F
VLQ_CONTINUATION_BIT = VLQ_BASE      # 0x20


def encode_vlq_int(value: int) -> str:
    """将单个有符号整数编码为 Source Map v3 标准 Base64-VLQ 字符串。"""
    vlq = ((-value) << 1) | 1 if value < 0 else (value << 1)
    out: list[str] = []
    while True:
        digit = vlq & VLQ_MASK
        vlq >>= VLQ_SHIFT
        if vlq > 0:
            digit |= VLQ_CONTINUATION_BIT
        out.append(B64_CHARS[digit])
        if vlq == 0:
            break
    return "".join(out)


def decode_vlq_segment(segment: str) -> list[int]:
    """将单个逗号分隔的 Base64-VLQ 片段解码为整数增量列表（4 元组或 5 元组）。"""
    values: list[int] = []
    idx = 0
    n = len(segment)
    while idx < n:
        result = 0
        shift = 0
        while True:
            ch = segment[idx]
            idx += 1
            digit = B64_INDEX[ch]
            continuation = (digit & VLQ_CONTINUATION_BIT) != 0
            result += (digit & VLQ_MASK) << shift
            shift += VLQ_SHIFT
            if not continuation:
                break
        is_neg = (result & 1) == 1
        magnitude = result >> 1
        values.append(-magnitude if is_neg else magnitude)
    return values


def build_sourcemap_v3(
    *,
    generated_file: str,
    source_path: str,
    source_content: str,
    names: list[str],
    entries: list[tuple[int, int, int, int, int | None]],
) -> dict[str, Any]:
    """
    根据绝对位置列表 `entries=[(gen_line0, gen_col0, orig_line0, orig_col0, name_idx_or_None), ...]`
    编码出 100% 符合 Source Map v3 规范的 JSON 字典（含真实 Base64-VLQ `mappings`）。
    """
    max_line = max((e[0] for e in entries), default=0)
    by_line: dict[int, list[tuple[int, int, int, int, int | None]]] = {i: [] for i in range(max_line + 1)}
    for e in entries:
        by_line[e[0]].append(e)

    prev_src = 0
    prev_orig_line = 0
    prev_orig_col = 0
    prev_name = 0

    line_strings: list[str] = []
    for line_idx in range(max_line + 1):
        prev_gen_col = 0
        segs: list[str] = []
        for _, gen_col, orig_line, orig_col, name_idx in sorted(by_line[line_idx], key=lambda x: x[1]):
            fields = [
                gen_col - prev_gen_col,
                0 - prev_src,
                orig_line - prev_orig_line,
                orig_col - prev_orig_col,
            ]
            prev_gen_col = gen_col
            prev_src = 0
            prev_orig_line = orig_line
            prev_orig_col = orig_col
            if name_idx is not None:
                fields.append(name_idx - prev_name)
                prev_name = name_idx
            segs.append("".join(encode_vlq_int(v) for v in fields))
        line_strings.append(",".join(segs))

    return {
        "version": 3,
        "file": generated_file,
        "sources": [source_path],
        "sourcesContent": [source_content],
        "names": names,
        "mappings": ";".join(line_strings),
    }


def parse_sourcemap_v3(smap: dict[str, Any]) -> list[dict[str, Any]]:
    """解码 Source Map v3 `mappings` 为完整绝对坐标映射表。"""
    if smap.get("version") != 3:
        raise ValueError("Only Source Map v3 is supported")
    sources = smap.get("sources", [])
    names = smap.get("names", [])
    contents = smap.get("sourcesContent", [])

    records: list[dict[str, Any]] = []
    src_idx = 0
    orig_line = 0
    orig_col = 0
    name_idx = 0

    for gen_line_0, line_str in enumerate(str(smap.get("mappings", "")).split(";")):
        if not line_str:
            continue
        gen_col = 0
        for seg in line_str.split(","):
            if not seg:
                continue
            vals = decode_vlq_segment(seg)
            gen_col += vals[0]
            if len(vals) >= 4:
                src_idx += vals[1]
                orig_line += vals[2]
                orig_col += vals[3]
                sym_name = None
                if len(vals) >= 5:
                    name_idx += vals[4]
                    sym_name = names[name_idx] if 0 <= name_idx < len(names) else None
                src_text_lines = (contents[src_idx].splitlines() if src_idx < len(contents) else [])
                orig_code_line = src_text_lines[orig_line].strip() if 0 <= orig_line < len(src_text_lines) else ""
                records.append(
                    {
                        "gen_line": gen_line_0 + 1,
                        "gen_col": gen_col,
                        "source": sources[src_idx] if 0 <= src_idx < len(sources) else "<unknown>",
                        "orig_line": orig_line + 1,
                        "orig_col": orig_col,
                        "name": sym_name,
                        "orig_code": orig_code_line,
                    }
                )
    return records


def lookup_original_position(smap: dict[str, Any], gen_line_1based: int, gen_col_0based: int) -> dict[str, Any] | None:
    """给定压缩代码的 (1-based 行号, 0-based 列号)，查找最匹配的原源码位置与变量名。"""
    candidates = [r for r in parse_sourcemap_v3(smap) if r["gen_line"] == gen_line_1based and r["gen_col"] <= gen_col_0based]
    if not candidates:
        return None
    return max(candidates, key=lambda r: r["gen_col"])


def diff_minified_js(v1_code: str, v2_code: str) -> dict[str, Any]:
    """
    对比网站改版前后的两份单行压缩 JS，自动提取新增/变更的字符串常量与关键表达式！
    """
    str_re = re.compile(r'"([^"\\]*)"|\'([^\'\\]*)\'')

    def _extract_strings(code: str) -> list[str]:
        return [m.group(1) if m.group(1) is not None else m.group(2) for m in str_re.finditer(code)]

    s1 = _extract_strings(v1_code)
    s2 = _extract_strings(v2_code)
    removed = [x for x in s1 if x not in s2]
    added = [x for x in s2 if x not in s1]

    # 按语义配对常见替换（盐值 / Header 名称 / 参数拼接片段）
    changed_pairs: list[tuple[str, str]] = []
    for old_s in removed:
        for new_s in added:
            if (old_s.startswith("SALT_") and new_s.startswith("SALT_")) or (
                old_s.startswith("X-Sig-") and new_s.startswith("X-Sig-")
            ):
                changed_pairs.append((old_s, new_s))

    return {
        "removed_literals": removed,
        "added_literals": added,
        "changed_pairs": changed_pairs,
    }


def build_demo_v2_sourcemap(v2_code: str) -> dict[str, Any]:
    """为 site_v2_min.js 构建内存版 Source Map v3（演示线上泄露 .js.map 时的秒级定位）。"""
    orig_ts = "\n".join(
        [
            'import crypto from "crypto";',
            'const SIGN_SALT = "SALT_V2_2026";',
            'const HEADER_NAME = "X-Sig-V2";',
            'const API_VERSION = "2";',
            "export function buildSignedHeaders(page: number, ts: number) {",
            '  const raw = `page=${page}&ts=${ts}&ver=${API_VERSION}&salt=${SIGN_SALT}`;',
            '  return { [HEADER_NAME]: crypto.createHash("sha256").update(raw, "utf8").digest("hex"), "X-Ts": String(ts) };',
            "}",
        ]
    )
    names = ["SIGN_SALT", "HEADER_NAME", "API_VERSION", "buildSignedHeaders"]
    col_salt = v2_code.index('"SALT_V2_2026"')
    col_hdr = v2_code.index('"X-Sig-V2"')
    col_ver = v2_code.index('V="2"')
    col_fn = v2_code.index("function g(")

    return build_sourcemap_v3(
        generated_file="site_v2_min.js",
        source_path="src/api/signer.ts",
        source_content=orig_ts,
        names=names,
        entries=[
            (0, col_salt, 1, 18, 0),
            (0, col_hdr, 2, 20, 1),
            (0, col_ver, 3, 20, 2),
            (0, col_fn, 4, 16, 3),
        ],
    )


if __name__ == "__main__":
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")

    case_dir = Path(__file__).resolve().parent
    v1_text = (case_dir / "site_v1_min.js").read_text(encoding="utf-8").strip()
    v2_text = (case_dir / "site_v2_min.js").read_text(encoding="utf-8").strip()

    smap = build_demo_v2_sourcemap(v2_text)
    hit = lookup_original_position(smap, 1, v2_text.index('"SALT_V2_2026"'))
    diff = diff_minified_js(v1_text, v2_text)
    assert hit is not None and hit["name"] == "SIGN_SALT" and hit["orig_line"] == 2
    assert ("SALT_V1_2025", "SALT_V2_2026") in diff["changed_pairs"]

    print("[L55 sourcemap_vlq.py] Base64-VLQ SourceMap v3 解码 + v1->v2 压缩 Diff 自测 PASS")
    print(f"  VLQ 映射回溯 : line=1,col={hit['gen_col']} -> {hit['source']}:{hit['orig_line']} ({hit['name']})")
    print(f"  改版 Diff    : 变更对={diff['changed_pairs']} | 新增字面量={diff['added_literals']}")
