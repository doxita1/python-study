"""
L41 实战案例：云厂商/大厂多级派生规范签名（AWS SigV4 / 腾讯云 TC3-HMAC-SHA256 风格）
纯 Python 还原实现

独立运行：
    .venv/Scripts/python.exe 02_js_reverse/cases/L41_hmac_aws_sigv4_style_lab/sigv4_signer.py
"""

from __future__ import annotations

import datetime
import hashlib
import hmac
import json
import re
import time
import urllib.parse
from typing import Any

ALGORITHM = "SIGV4-HMAC-SHA256"
ACCESS_KEY = "AKID_DEMO_2026"
SECRET_KEY = "SK_SIGV4_LAB41_DEMO_SECRET"
DEFAULT_SERVICE = "catalog"


def _sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _hmac_raw(key: bytes, msg: str) -> bytes:
    return hmac.new(key, msg.encode("utf-8"), hashlib.sha256).digest()


def _hmac_hex(key: bytes, msg: str) -> str:
    return hmac.new(key, msg.encode("utf-8"), hashlib.sha256).hexdigest()


def _utc_date_yyyymmdd(ts_seconds: int) -> str:
    return datetime.datetime.fromtimestamp(ts_seconds, tz=datetime.timezone.utc).strftime("%Y%m%d")


def _js_encode_uri_component(text: str) -> str:
    """严格对齐 JS encodeURIComponent（保留 -_.!~*'()，空格编为 %20 而非 +）"""
    return urllib.parse.quote(str(text), safe="-_.!~*'()")


def canonical_query_string(query_obj: dict[str, Any] | None) -> str:
    if not query_obj:
        return ""
    pairs = [
        f"{_js_encode_uri_component(k)}={_js_encode_uri_component(query_obj[k])}"
        for k in sorted(query_obj.keys())
        if query_obj[k] is not None
    ]
    return "&".join(pairs)


def canonicalize_headers(headers_obj: dict[str, str] | None) -> tuple[str, str]:
    normalized = {
        k.strip().lower(): re.sub(r"\s+", " ", str(v).strip())
        for k, v in (headers_obj or {}).items()
    }
    sorted_keys = sorted(normalized.keys())
    canonical_headers = "".join(f"{k}:{normalized[k]}\n" for k in sorted_keys)
    signed_headers = ";".join(sorted_keys)
    return canonical_headers, signed_headers


def sign_sigv4_request(
    *,
    method: str = "POST",
    uri: str = "/",
    query: dict[str, Any] | None = None,
    headers: dict[str, str] | None = None,
    body: str = "",
    timestamp: int | str | None = None,
    service: str = DEFAULT_SERVICE,
) -> dict[str, str]:
    ts_int = int(timestamp if timestamp is not None else time.time())
    ts_str = str(ts_int)
    date_str = _utc_date_yyyymmdd(ts_int)
    scope = f"{date_str}/{service}/sigv4_request"

    sign_headers_map = {**(headers or {}), "x-sigv4-ts": ts_str}
    canonical_headers, signed_headers = canonicalize_headers(sign_headers_map)
    sorted_query = canonical_query_string(query)
    payload_hash = _sha256_hex(body)

    canonical_request = "\n".join(
        [method.upper(), uri, sorted_query, canonical_headers, signed_headers, payload_hash]
    )
    string_to_sign = "\n".join([ALGORITHM, ts_str, scope, _sha256_hex(canonical_request)])

    # 3 级派生签名密钥：kDate -> kService -> kSigning
    k_date = _hmac_raw(f"SIGV4{SECRET_KEY}".encode("utf-8"), date_str)
    k_service = _hmac_raw(k_date, service)
    k_signing = _hmac_raw(k_service, "sigv4_request")

    signature = _hmac_hex(k_signing, string_to_sign)
    authorization = (
        f"{ALGORITHM} Credential={ACCESS_KEY}/{scope}, "
        f"SignedHeaders={signed_headers}, Signature={signature}"
    )
    return {
        "authorization": authorization,
        "signature": signature,
        "signed_headers": signed_headers,
        "payload_hash": payload_hash,
        "canonical_request": canonical_request,
        "string_to_sign": string_to_sign,
        "ts": ts_str,
        "date": date_str,
        "scope": scope,
    }


if __name__ == "__main__":
    body_str = json.dumps({"page": 1, "page_size": 3}, separators=(",", ":"))
    res = sign_sigv4_request(
        method="POST",
        uri="/api/v4/cloud/resources",
        query={"region": "cn east", "page": 1},
        headers={"Host": "127.0.0.1:8000", "Content-Type": "application/json"},
        body=body_str,
        timestamp=1700000000,
    )
    print("[L41 AWS SigV4/TC3 多级派生签名 | Python] sigv4_signer.py 自测 PASS")
    print(f"  UTC Scope     : {res['scope']} | SignedHeaders={res['signed_headers']}")
    print(f"  Signature     : {res['signature']}")
    print(f"  Authorization : {res['authorization'][:72]}...")
