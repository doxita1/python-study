"""
闯关 21：AWS SigV4 / 腾讯云 TC3 规范请求头大小写与字母排序坑

【真实接单场景】
  云厂商与大厂 API（AWS SigV4 / 腾讯云 TC3 / 阿里云 V3）采用多级派生 HMAC 签名：
    1) `canonical_headers` 必须全部把 Header 名转为 **全小写** 且按 **ASCII 字母升序** 排列；
    2) `signed_headers` 必须是对应全小写有序名用 `;` 连接（如 `content-type;host;x-demo-date`）；
    3) 再执行 `kDate -> kService -> kSigning -> signature` 3 级原始二进制 `.digest()` 派生！
  新手直接按字典原样大小写与插入顺序拼头（`Host`、`X-Demo-Date`、`Content-Type`），签名永远 403！

【你的任务】
  修复 `buggy_sign()`，将 Header 名统一 `.lower()` 并按字母升序排序构造 `canonical_headers` 与 `signed_headers`。
"""

from __future__ import annotations

import hashlib
import hmac
from typing import Any, Callable

CHALLENGE_ID = 21
TITLE = "AWS SigV4 / TC3 规范请求头大小写与字母排序坑"
DIFFICULTY = "进阶"
RELATED_LAB = "../cases/L41_hmac_aws_sigv4_style_lab/README.md"

SECRET_KEY = "TC3_DEMO_SECRET_2026"
DATE_STAMP = "20261221"
SERVICE = "catalog"

# 刻意混用大小写且打乱插入顺序
SAMPLE_HEADERS = {
    "X-Demo-Date": "20261221T080000Z",
    "Host": "api.cloud-demo.example",
    "Content-Type": "application/json",
}
SAMPLE_BODY_SHA256 = hashlib.sha256(b'{"page":1}').hexdigest()


def _hmac_bytes(key: bytes, msg: str) -> bytes:
    return hmac.new(key, msg.encode("utf-8"), hashlib.sha256).digest()


def _derive_sigv4(canonical_headers: str, signed_headers: str, body_sha256: str) -> str:
    canonical_req = f"POST\n/v1/search\n\n{canonical_headers}\n{signed_headers}\n{body_sha256}"
    req_hash = hashlib.sha256(canonical_req.encode("utf-8")).hexdigest()
    string_to_sign = f"DEMO-HMAC-SHA256\n{DATE_STAMP}/{SERVICE}/demo_request\n{req_hash}"
    k_date = _hmac_bytes(f"DEMO{SECRET_KEY}".encode("utf-8"), DATE_STAMP)
    k_service = _hmac_bytes(k_date, SERVICE)
    k_signing = _hmac_bytes(k_service, "demo_request")
    return hmac.new(k_signing, string_to_sign.encode("utf-8"), hashlib.sha256).hexdigest()


_EXPECTED_SIGNED_HEADERS = "content-type;host;x-demo-date"
_EXPECTED_CANONICAL_HEADERS = (
    "content-type:application/json\n"
    "host:api.cloud-demo.example\n"
    "x-demo-date:20261221T080000Z\n"
)
_EXPECTED_SIG = _derive_sigv4(_EXPECTED_CANONICAL_HEADERS, _EXPECTED_SIGNED_HEADERS, SAMPLE_BODY_SHA256)

EXPECTED_SPEC: dict[str, Any] = {
    "expected_signed_headers": _EXPECTED_SIGNED_HEADERS,
    "expected_signature": _EXPECTED_SIG,
    "rule": "CanonicalHeaders 与 SignedHeaders 必须先将所有 Header 键转为全小写再按字母升序排序。",
}

HINT = (
    "SigV4 / TC3 规范串最常见 2 个翻车点：\n"
    "  1. Header 名必须全小写且按字母升序：`items = sorted((k.lower().strip(), v.strip()) for k, v in headers.items())`；\n"
    "  2. `canonical_headers = ''.join(f'{k}:{v}\\n' for k, v in items)`，`signed_headers = ';'.join(k for k, _ in items)`。"
)


def buggy_sign(headers: dict[str, str], body_sha256: str) -> dict[str, str]:
    """[含 2 处典型 Bug 的起手代码] 保留了大写 Header 名且未按字母顺序排序！"""
    # Bug: 未 lower() 且未 sorted()
    canonical_headers = "".join(f"{k}:{v}\n" for k, v in headers.items())
    signed_headers = ";".join(headers.keys())
    return {
        "signed_headers": signed_headers,
        "signature": _derive_sigv4(canonical_headers, signed_headers, body_sha256),
    }


def fixed_sign(headers: dict[str, str], body_sha256: str) -> dict[str, str]:
    """[参考答案] Header 名全小写 + 字母升序排序后计算多级派生 HMAC。"""
    items = sorted((k.lower().strip(), v.strip()) for k, v in headers.items())
    canonical_headers = "".join(f"{k}:{v}\n" for k, v in items)
    signed_headers = ";".join(k for k, _ in items)
    return {
        "signed_headers": signed_headers,
        "signature": _derive_sigv4(canonical_headers, signed_headers, body_sha256),
    }


def verify(fn: Callable[..., Any]) -> dict[str, Any]:
    try:
        out = fn(SAMPLE_HEADERS, SAMPLE_BODY_SHA256)
    except Exception as exc:
        return {
            "passed": False,
            "expected": _EXPECTED_SIG,
            "actual": None,
            "diff_label": "sigv4_signature",
            "error": f"{type(exc).__name__}: {exc}",
            "message": f"函数执行报错: {type(exc).__name__}: {exc}",
        }

    if isinstance(out, dict) and str(out.get("signed_headers", "")) != _EXPECTED_SIGNED_HEADERS:
        return {
            "passed": False,
            "expected": _EXPECTED_SIGNED_HEADERS,
            "actual": str(out.get("signed_headers", "")),
            "diff_label": "signed_headers",
            "error": None,
            "message": "SignedHeaders 存在大写或排序错误（导致下游 SigV4 签名雪崩）",
        }

    actual_sig = str(out.get("signature", "")) if isinstance(out, dict) else str(out)
    passed = actual_sig == _EXPECTED_SIG
    return {
        "passed": passed,
        "expected": _EXPECTED_SIG,
        "actual": actual_sig,
        "diff_label": "sigv4_signature",
        "error": None,
        "message": (
            f"SigV4 多级派生 HMAC 100% 匹配 ({actual_sig[:16]}...)"
            if passed
            else "SigV4 签名与预期不符"
        ),
    }


if __name__ == "__main__":
    print(f"=== Challenge {CHALLENGE_ID:02d}: {TITLE} ===")
    print("buggy_sign:", verify(buggy_sign)["message"])
    print("fixed_sign:", verify(fixed_sign)["message"])
