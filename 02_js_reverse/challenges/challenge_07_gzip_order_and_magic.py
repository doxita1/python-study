"""
闯关 07：二进制响应魔数 `1f 8b`：直接 UTF-8 解码崩盘（先 Gzip 解压再解析 JSON）

【真实接单场景】
  一些接口（或 AES 解密后的二进制响应体）返回 `Content-Type: application/octet-stream`，
  拿到 `resp.content` 一看前两个字节是 `1f 8b`（标准 Gzip 魔数头）。
  新手以为拿到字节直接 `.decode("utf-8")` 就能出 JSON，结果立刻炸 `UnicodeDecodeError: can't decode byte 0x8b`！

【你的任务】
  修复 `buggy_parse()`，先识别魔数头（`1f 8b` Gzip / `78 9c` Zlib）并解压，再按 UTF-8 解析 JSON。
"""

from __future__ import annotations

import gzip
import json
import zlib
from typing import Any, Callable

CHALLENGE_ID = 7
TITLE = "二进制响应魔数 1f 8b：先 Gzip 解压再 UTF-8 解析 JSON"
DIFFICULTY = "入门"
RELATED_LAB = "../cases/L21_gzip_binary_response_lab/README.md"

EXPECTED_OBJ: dict[str, Any] = {
    "code": 200,
    "items": [
        {"id": 101, "name": "高频二进制响应样本A"},
        {"id": 102, "name": "高频二进制响应样本B"},
    ],
}
_EXPECTED_JSON = json.dumps(EXPECTED_OBJ, ensure_ascii=False, separators=(",", ":"))
SAMPLE_GZIP_BYTES = gzip.compress(_EXPECTED_JSON.encode("utf-8"))

EXPECTED_SPEC: dict[str, Any] = {
    "magic_hex": SAMPLE_GZIP_BYTES[:2].hex(),
    "compressed_len": len(SAMPLE_GZIP_BYTES),
    "expected_json": _EXPECTED_JSON,
    "rule": "检测前 2 字节魔数：1f 8b 用 gzip.decompress()，78 9c/78 da 用 zlib.decompress()，解压后再 UTF-8 解码与 json.loads()。",
}

HINT = (
    "看到二进制字节以 `1f 8b` 开头，99% 是 Gzip 压缩流（`78 9c` / `78 da` 则是 Zlib 压缩流）！\n"
    "  修复步骤：\n"
    "    if raw_bytes[:2] == b'\\x1f\\x8b':\n"
    "        raw_bytes = gzip.decompress(raw_bytes)\n"
    "    return json.loads(raw_bytes.decode('utf-8'))"
)


def buggy_parse(raw_bytes: bytes) -> dict[str, Any]:
    """[含典型 Bug 的起手代码] 跳过 Gzip 解压，直接对压缩字节做 UTF-8 解码！"""
    # Bug: raw_bytes 头部是 1f 8b (Gzip)，直接 decode("utf-8") 必抛 UnicodeDecodeError
    return json.loads(raw_bytes.decode("utf-8"))


def fixed_parse(raw_bytes: bytes) -> dict[str, Any]:
    """[参考答案] 根据魔数头先解压 Gzip / Zlib，再 UTF-8 解码解析 JSON。"""
    data = raw_bytes
    if data[:2] == b"\x1f\x8b":
        data = gzip.decompress(data)
    elif data[:2] in (b"\x78\x9c", b"\x78\xda", b"\x78\x01"):
        data = zlib.decompress(data)
    return json.loads(data.decode("utf-8"))


def verify(fn: Callable[..., Any]) -> dict[str, Any]:
    try:
        out = fn(SAMPLE_GZIP_BYTES)
    except Exception as exc:
        return {
            "passed": False,
            "expected": _EXPECTED_JSON,
            "actual": None,
            "diff_label": "gzip_json",
            "error": f"{type(exc).__name__}: {exc}",
            "message": f"二进制响应解析报错 (魔数={SAMPLE_GZIP_BYTES[:2].hex()}): {type(exc).__name__}: {exc}",
        }

    actual_json = json.dumps(out, ensure_ascii=False, separators=(",", ":"))
    passed = out == EXPECTED_OBJ
    return {
        "passed": passed,
        "expected": _EXPECTED_JSON,
        "actual": actual_json,
        "diff_label": "gzip_json",
        "error": None,
        "message": (
            f"识别 1f8b Gzip 并解压还原 {len(out.get('items', []))} 条记录成功！"
            if passed
            else "解压解析结果与预期 JSON 不一致"
        ),
    }


if __name__ == "__main__":
    print(f"=== Challenge {CHALLENGE_ID:02d}: {TITLE} ===")
    print("buggy_parse:", verify(buggy_parse)["message"])
    print("fixed_parse:", verify(fixed_parse)["message"])
