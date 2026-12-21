"""
闯关 27：OAuth2 PKCE (S256) Base64URL 去填充坑（标准 Base64 `+/=` vs 无填充 Base64URL `-_`）

【真实接单场景】
  现代 SPA / 开放平台登录授权普遍采用 RFC 7636 `OAuth2 + PKCE (code_challenge_method=S256)`。
  新手算出 `SHA-256(code_verifier)` 后直接调用 `base64.b64encode()`，结果带有 `+`/`/` 和末尾 `=` 填充，
  发到 `/oauth/token` 永远返回 `HTTP 400 invalid_grant (code_verifier mismatch)`！

【你的任务】
  修复 `buggy_code_challenge()`，改用 `base64.urlsafe_b64encode(...).rstrip(b"=")` 输出 43 位无填充 Base64URL。
"""

from __future__ import annotations

import base64
import hashlib
from typing import Any, Callable

CHALLENGE_ID = 27
TITLE = "OAuth2 PKCE (S256) Base64URL 坑 (标准 Base64 '+/=' vs 无填充 Base64URL)"
DIFFICULTY = "入门"
RELATED_LAB = "../cases/L51_oauth2_pkce_spa_flow_lab/README.md"

# RFC 7636 Appendix B 标准官方测试向量（标准 Base64 含 '+' 且末尾带 '='）
SAMPLE_VERIFIER = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
EXPECTED_CHALLENGE = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"

EXPECTED_SPEC: dict[str, Any] = {
    "expected_challenge": EXPECTED_CHALLENGE,
    "rule": "RFC 7636 PKCE S256 必须为无 `=` 填充的 URL-Safe Base64（长度固定 43 字符）。",
}

HINT = (
    "32 字节 SHA-256 经标准 Base64 编码后长度为 44 字符（末尾必有 1 个 `=`），且可能出现 `+` 或 `/`；\n"
    "  RFC 7636 PKCE 要求严格 URL-Safe 且去除 `=`：\n"
    "  `base64.urlsafe_b64encode(hashlib.sha256(verifier.encode('ascii')).digest()).rstrip(b'=').decode('ascii')`。"
)


def buggy_code_challenge(code_verifier: str) -> str:
    """[含典型 Bug 的起手代码] 误用标准 base64.b64encode（保留 '+' 与末尾 '=' 填充）！"""
    digest = hashlib.sha256(code_verifier.encode("ascii")).digest()
    return base64.b64encode(digest).decode("ascii")


def fixed_code_challenge(code_verifier: str) -> str:
    """[参考答案] RFC 7636 标准无填充 Base64URL (43 字符)。"""
    digest = hashlib.sha256(code_verifier.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def verify(fn: Callable[..., Any]) -> dict[str, Any]:
    try:
        actual = str(fn(SAMPLE_VERIFIER))
    except Exception as exc:
        return {
            "passed": False,
            "expected": EXPECTED_CHALLENGE,
            "actual": None,
            "diff_label": "pkce_code_challenge",
            "error": f"{type(exc).__name__}: {exc}",
            "message": f"PKCE 计算异常: {type(exc).__name__}: {exc}",
        }

    passed = actual == EXPECTED_CHALLENGE
    return {
        "passed": passed,
        "expected": EXPECTED_CHALLENGE,
        "actual": actual,
        "diff_label": "pkce_code_challenge",
        "error": None,
        "message": (
            f"OAuth2 PKCE S256 (43 位无填充 Base64URL) 100% 匹配 ({actual})"
            if passed
            else f"code_challenge 校验失败（存在 '+/=' 非 URL-Safe 或未去 '=' 填充: len={len(actual)}）"
        ),
    }


if __name__ == "__main__":
    print(f"=== Challenge {CHALLENGE_ID:02d}: {TITLE} ===")
    print("buggy_code_challenge:", verify(buggy_code_challenge)["message"])
    print("fixed_code_challenge:", verify(fixed_code_challenge)["message"])
