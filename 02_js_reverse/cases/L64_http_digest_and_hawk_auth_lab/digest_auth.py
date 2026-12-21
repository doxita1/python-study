"""
L64 — RFC 7616 HTTP Digest Authentication (SHA-256 + qop="auth")

纯 Python 标准库实现（零外部依赖）：
  - parse_www_authenticate(header_value): 解析服务端 401 质询头
  - parse_authorization_digest(header_value): 解析客户端提交的 Authorization: Digest 头
  - build_digest_auth_header(...): 计算 HA1 / HA2 / response 并生成与 Node 版逐字节一致的认证头
"""

from __future__ import annotations

import hashlib
import re
import sys

_PAIR_RE = re.compile(r'([a-zA-Z0-9_-]+)\s*=\s*(?:"((?:\\.|[^"\\])*)"|([^,\s]+))')


def sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _parse_digest_params(header_value: str) -> dict[str, str]:
    if not header_value or not isinstance(header_value, str):
        raise ValueError("Digest 头不能为空")
    trimmed = header_value.strip()
    if not re.match(r"^Digest\s+", trimmed, flags=re.IGNORECASE):
        raise ValueError("不是合法的 Digest 头")
    body = re.sub(r"^Digest\s+", "", trimmed, count=1, flags=re.IGNORECASE)
    params: dict[str, str] = {}
    for match in _PAIR_RE.finditer(body):
        key = match.group(1).lower()
        val = match.group(2).replace('\\"', '"') if match.group(2) is not None else match.group(3)
        params[key] = val
    return params


def parse_www_authenticate(header_value: str) -> dict[str, str]:
    """解析服务端 HTTP 401 返回的 `WWW-Authenticate: Digest ...` 质询头。"""
    return _parse_digest_params(header_value)


def parse_authorization_digest(header_value: str) -> dict[str, str]:
    """解析客户端发送的 `Authorization: Digest ...` 应答头。"""
    return _parse_digest_params(header_value)


def format_nc(nc: int | str) -> str:
    """将请求序号格式化为 RFC 7616 要求的 8 位小写十六进制字符串（如 1 -> '00000001'）。"""
    if isinstance(nc, int):
        if nc < 1:
            raise ValueError("nc 必须是正整数")
        return f"{nc:08x}"
    clean = str(nc).strip().lower()
    if not re.fullmatch(r"[0-9a-f]{1,8}", clean):
        raise ValueError("nc 必须是合法的十六进制计数器")
    return clean.zfill(8)


def build_digest_auth_header(
    username: str,
    password: str,
    method: str,
    uri: str,
    challenge: dict[str, str],
    nc: int | str,
    cnonce: str,
) -> dict[str, str]:
    """按 RFC 7616 构造 SHA-256 + qop=auth 的 Digest 认证头（与 digest_auth.js 100% 逐字节一致）。"""
    realm = challenge["realm"]
    nonce = challenge["nonce"]
    opaque = challenge.get("opaque", "")
    algorithm = challenge.get("algorithm", "SHA-256").upper()
    if algorithm != "SHA-256":
        raise ValueError(f"当前示例仅实现 SHA-256 算法，收到: {algorithm}")

    qop_list = [item.strip() for item in challenge.get("qop", "auth").split(",") if item.strip()]
    qop = "auth" if "auth" in qop_list else qop_list[0]
    if qop != "auth":
        raise ValueError(f"当前示例仅支持 qop=auth，收到: {qop}")

    nc_hex = format_nc(nc)
    upper_method = method.upper()
    ha1 = sha256_hex(f"{username}:{realm}:{password}")
    ha2 = sha256_hex(f"{upper_method}:{uri}")
    response = sha256_hex(f"{ha1}:{nonce}:{nc_hex}:{cnonce}:{qop}:{ha2}")

    parts = [
        f'username="{username}"',
        f'realm="{realm}"',
        f'nonce="{nonce}"',
        f'uri="{uri}"',
        f"algorithm={algorithm}",
        f"qop={qop}",
        f"nc={nc_hex}",
        f'cnonce="{cnonce}"',
        f'response="{response}"',
    ]
    if opaque:
        parts.append(f'opaque="{opaque}"')

    return {
        "header": "Digest " + ", ".join(parts),
        "ha1": ha1,
        "ha2": ha2,
        "response": response,
        "nc": nc_hex,
        "cnonce": cnonce,
    }


def build_digest_from_challenge(
    www_auth_header: str,
    username: str,
    password: str,
    method: str,
    uri: str,
    nc: int | str,
    cnonce: str,
) -> dict[str, str]:
    challenge = parse_www_authenticate(www_auth_header)
    return build_digest_auth_header(
        username=username,
        password=password,
        method=method,
        uri=uri,
        challenge=challenge,
        nc=nc,
        cnonce=cnonce,
    )


if __name__ == "__main__":
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")

    sample = (
        'Digest realm="data-portal", qop="auth", '
        'nonce="a1b2c3d4e5f60718293a4b5c6d7e8f90", '
        'opaque="9988776655443322", algorithm=SHA-256'
    )
    res = build_digest_from_challenge(
        www_auth_header=sample,
        username="analyst_demo",
        password="DigestLab#2026",
        method="GET",
        uri="/api/digest/orders?page=1",
        nc=1,
        cnonce="0a1b2c3d4e5f6071",
    )
    parsed = parse_authorization_digest(res["header"])
    assert parsed["username"] == "analyst_demo"
    assert parsed["nc"] == "00000001"
    assert parsed["response"] == res["response"]
    assert len(res["response"]) == 64

    print("[L64 digest_auth.py] RFC 7616 SHA-256 Digest 编解码自测 PASS")
    print(f"  nc={res['nc']} | response={res['response'][:16]}... (64-hex)")
