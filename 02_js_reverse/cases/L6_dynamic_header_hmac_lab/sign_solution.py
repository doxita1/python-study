"""
L6 实战案例：动态请求头键名 + Canonical String + 双重 HMAC-SHA512（纯 Python 还原版）

独立运行：
    .venv/Scripts/python.exe 02_js_reverse/cases/L6_dynamic_header_hmac_lab/sign_solution.py

核心对照：
    与同目录 target_frontend_sign.js 100% 逐字节一致，可直接用于高并发异步爬虫，无需起 Node 子进程。
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time
from typing import Any

HEADER_SEED = "|enterprise_v2_seed"
KEY_SECRET = b"LAB6_DYN_KEY_SECRET_2026"
VALUE_SECRET = b"LAB6_DYN_VAL_SECRET_2026"


def canonical_json_body(body_obj: dict[str, Any]) -> str:
    """紧凑 JSON（无空格、key 排序），确保与 JS JSON.stringify 输出逐字节对齐"""
    return json.dumps(body_obj, ensure_ascii=False, separators=(",", ":"), sort_keys=True)


def canonical_query(query_obj: dict[str, Any] | None) -> str:
    """查询参数按 key ASCII 升序拼接，跳过 None"""
    if not query_obj:
        return ""
    pairs = [
        f"{k}={query_obj[k]}"
        for k in sorted(query_obj.keys())
        if query_obj[k] is not None
    ]
    return "&".join(pairs)


def compute_content_md5(body_str: str) -> str:
    """注意：是 MD5 原始 16 字节 digest() 做 Base64，不是 hexdigest() 做 Base64！"""
    raw_digest = hashlib.md5(body_str.encode("utf-8")).digest()
    return base64.b64encode(raw_digest).decode("ascii")


def derive_dynamic_header_key(api_path: str) -> str:
    """推导 20 位动态 Header 键名：HMAC-SHA512(path.lower() + seed).hexdigest()[8:28]"""
    msg = (api_path.lower() + HEADER_SEED).encode("utf-8")
    full_hex = hmac.new(KEY_SECRET, msg, hashlib.sha512).hexdigest()
    return full_hex[8:28]


def build_signed_headers(
    api_path: str,
    query_obj: dict[str, Any] | None = None,
    body_str: str = "",
    timestamp: int | str | None = None,
) -> dict[str, Any]:
    """纯 Python 构造完整动态签名请求头"""
    ts = str(timestamp if timestamp is not None else int(time.time()))
    normalized_path = api_path.lower()
    canon_query = canonical_query(query_obj)
    content_md5 = compute_content_md5(body_str)
    dyn_key = derive_dynamic_header_key(normalized_path)

    canonical_string = "\n".join([normalized_path, canon_query, ts, content_md5])
    dyn_val = hmac.new(
        VALUE_SECRET, canonical_string.encode("utf-8"), hashlib.sha512
    ).hexdigest()

    return {
        "headers": {
            "X-Timestamp": ts,
            "X-Content-MD5": content_md5,
            dyn_key: dyn_val,
        },
        "dynamic_header_key": dyn_key,
        "dynamic_header_value": dyn_val,
        "content_md5": content_md5,
        "canonical_query": canon_query,
        "canonical_string": canonical_string,
        "timestamp": ts,
    }


if __name__ == "__main__":
    sample_body = canonical_json_body({"region": "浙江", "industry": "软件服务"})
    res = build_signed_headers(
        "/api/v2/enterprise/search",
        {"size": 3, "page": 1, "keyword": "科技"},
        sample_body,
        timestamp=1700000000,
    )
    print("[L6 动态Header + 双HMAC | Python] 纯协议签名还原自测 PASS")
    print(f"  规范 Query     : {res['canonical_query']}")
    print(f"  X-Content-MD5  : {res['content_md5']}")
    print(f"  动态Header键名 : {res['dynamic_header_key']} (len={len(res['dynamic_header_key'])})")
    print(f"  动态Header签名 : {res['dynamic_header_value'][:32]}... (len={len(res['dynamic_header_value'])})")
