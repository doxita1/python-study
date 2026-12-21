"""
闯关 09：JS 32 位位运算 (`<<`, `^`, `>>>`) 转写 Python 无限精度整数陷阱

【真实接单场景】
  前端 JS 中常见的轻量位运算签名函数（FNV-1a 32-bit 混淆风格）：
    function jsMixHash(str) {
      let h = 0x811c9dc5;
      for (let i = 0; i < str.length; i++) {
        h ^= str.charCodeAt(i);
        h = (h + ((h << 1) + (h << 4) + (h << 7) + (h << 8) + (h << 24))) >>> 0;
      }
      return ((h ^ (h >>> 16)) >>> 0).toString(16).padStart(8, "0");
    }
  新手逐行照搬到 Python，却忘了：**JS 位运算自动按 32 位截断溢出，而 Python 整数是无限精度的**！
  少写 `& 0xFFFFFFFF`，Python 算出的十六进制瞬间膨胀到几百位，和 JS 差了十万八千里！

【你的任务】
  修复 `buggy_hash()`，在每次左移、加法与异或后加上 `& 0xFFFFFFFF` 32 位无符号截断。
"""

from __future__ import annotations

from typing import Any, Callable

CHALLENGE_ID = 9
TITLE = "JS 32 位位运算 (<< / ^ / >>>) 转写 Python 无限精度陷阱"
DIFFICULTY = "进阶"
RELATED_LAB = "../docs/07_现代前端加密新趋势_WebCrypto与GraphQL与高并发工程化.md"

SAMPLE_TEXT = "page=1&ts=1700000000&salt=mix32"

# 该值与上述 JS jsMixHash(SAMPLE_TEXT) 在 Node.js 中运行输出 100% 一致
def _ref_u32(val: int) -> int:
    return val & 0xFFFFFFFF


def _compute_expected(text: str) -> str:
    h = 0x811C9DC5
    for ch in text:
        h ^= ord(ch)
        delta = (
            _ref_u32(h << 1)
            + _ref_u32(h << 4)
            + _ref_u32(h << 7)
            + _ref_u32(h << 8)
            + _ref_u32(h << 24)
        )
        h = _ref_u32(h + delta)
    h = _ref_u32(h ^ (h >> 16))
    return f"{h:08x}"


EXPECTED_HEX = _compute_expected(SAMPLE_TEXT)

EXPECTED_SPEC: dict[str, Any] = {
    "sample_text": SAMPLE_TEXT,
    "expected_hex": EXPECTED_HEX,
    "rule": "Python 中复现 JS 位运算时，所有 <<、+、^、>>> 结果都必须与 0xFFFFFFFF 做按位与截断，保证 32 位无符号语义。",
}

HINT = (
    "JavaScript 的 `<<` / `^` / `>>>` 全部作用在 32 位整数上（自动丢弃高位溢出），而 Python `int` 永不溢出！\n"
    "  定义一个小辅助函数 `u32 = lambda x: x & 0xFFFFFFFF`，把每个 `h << k` 和每轮求和都套上 `u32(...)`，\n"
    "  最后 `f'{u32(h ^ (h >> 16)):08x}'` 即可与浏览器/Node 输出 100% 一致！"
)


def buggy_hash(text: str) -> str:
    """[含典型 Bug 的起手代码] 直接照抄 JS 位运算，未做 32 位掩码截断！"""
    h = 0x811C9DC5
    for ch in text:
        h ^= ord(ch)
        # Bug: Python 整数无限精度，h << 24 后不会截断到 32 位，越滚越大！
        h = h + ((h << 1) + (h << 4) + (h << 7) + (h << 8) + (h << 24))
    h = h ^ (h >> 16)
    return f"{h:08x}"


def fixed_hash(text: str) -> str:
    """[参考答案] 使用 0xFFFFFFFF 掩码严格对齐 JS 32 位无符号位运算语义。"""
    u32 = 0xFFFFFFFF
    h = 0x811C9DC5
    for ch in text:
        h ^= ord(ch)
        delta = (
            ((h << 1) & u32)
            + ((h << 4) & u32)
            + ((h << 7) & u32)
            + ((h << 8) & u32)
            + ((h << 24) & u32)
        )
        h = (h + delta) & u32
    h = (h ^ (h >> 16)) & u32
    return f"{h:08x}"


def verify(fn: Callable[..., Any]) -> dict[str, Any]:
    try:
        actual = str(fn(SAMPLE_TEXT))
    except Exception as exc:
        return {
            "passed": False,
            "expected": EXPECTED_HEX,
            "actual": None,
            "diff_label": "js_int32_hash",
            "error": f"{type(exc).__name__}: {exc}",
            "message": f"函数执行报错: {type(exc).__name__}: {exc}",
        }

    passed = actual == EXPECTED_HEX
    return {
        "passed": passed,
        "expected": EXPECTED_HEX,
        "actual": actual,
        "diff_label": "js_int32_hash",
        "error": None,
        "message": (
            f"32 位无符号位运算与 JS 输出 100% 一致 ({actual})"
            if passed
            else f"结果长度={len(actual)} (预期 8 位 32-bit Hex，整数发生无限精度膨胀！)"
        ),
    }


if __name__ == "__main__":
    print(f"=== Challenge {CHALLENGE_ID:02d}: {TITLE} ===")
    print("buggy_hash:", verify(buggy_hash)["message"])
    print("fixed_hash:", verify(fixed_hash)["message"])
