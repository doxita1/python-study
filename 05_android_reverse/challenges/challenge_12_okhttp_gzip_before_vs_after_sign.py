"""
安卓闯关 AC12：OkHttp `Content-Encoding: gzip` + Protobuf 签名顺序（先签名后压缩 vs 先压缩后签名）陷阱

【真实省流量移动端接口高频坑】
  Android OkHttp 客户端在业务层先把 Protobuf 原始字节流拿去算 `X-Proto-Sign = HMAC-SHA256(proto_bytes + "|" + ts)`，
  然后底层 `GzipRequestInterceptor` 才自动把请求体做 `gzip.compress()` 发送！
  新手在 Charles 里抓到的是带 `1f 8b` 魔数的 Gzip 压缩包，直接拿压缩后的字节去算 HMAC，
  无论怎么试都是 `HTTP 403 proto_sign_mismatch`！

【运行调试】
  .venv/Scripts/python.exe 05_android_reverse/challenges/grade_android_challenges.py --challenge 12 --mode=buggy --show-hint
"""

from __future__ import annotations

import gzip
import hashlib
import hmac
from typing import Any, Callable

CHALLENGE_ID = 12
TITLE = "OkHttp Gzip + Protobuf 签名时机（对原始未压缩字节签名 vs 对 Gzip 字节签名）"
DIFFICULTY = "进阶"
RELATED_LAB = "../cases/A16_android_okhttp_gzip_and_protobuf_wire_lab/README.md"

HMAC_KEY = b"okhttp_gzip_proto_secret_2026"
SAMPLE_PROTO_RAW = b"\x08\x02\x12\x0c\xe6\x9d\xad\xe5\xb7\x9e\xe5\x92\x96\xe5\x95\xa1\x18\x80\x80\x04"
SAMPLE_TS = 1760000888

_EXPECTED_SIGN = hmac.new(HMAC_KEY, SAMPLE_PROTO_RAW + f"|{SAMPLE_TS}".encode("ascii"), hashlib.sha256).hexdigest()

HINT = (
    "排查要点：\n"
    "  1. OkHttp 拦截器链中，业务签名拦截器通常排在 `GzipRequestInterceptor` 之前——\n"
    "     因此签名输入是**未压缩的原始 Protobuf 字节流**，随后才进行 `gzip.compress()` 发包；\n"
    "  2. 此外 Gzip 头部还带 OS 字节与 mtime 时间戳，不同机器压缩结果本身就可能差几个字节，绝不能对 Gzip 流签名；\n"
    "  3. 修复顺序：先对 `proto_raw` 计算 HMAC，再 `gzip.compress(proto_raw)` 作为 HTTP body 发送！"
)


def buggy_build_signed_gzip(proto_raw: bytes, ts: int) -> dict[str, Any]:
    """[含 Bug 起手代码] 先做了 gzip.compress 再对压缩字节算 HMAC，顺序反了！"""
    body_gz = gzip.compress(proto_raw)
    # Bug: 错误地对 Gzip 压缩后的字节计算签名，而不是原始 proto_raw！
    sign = hmac.new(HMAC_KEY, body_gz + f"|{ts}".encode("ascii"), hashlib.sha256).hexdigest()
    return {"sign": sign, "body": body_gz}


def fixed_build_signed_gzip(proto_raw: bytes, ts: int) -> dict[str, Any]:
    """[参考答案] 先对未压缩原始 Protobuf 字节算 HMAC，再压缩请求体。"""
    sign = hmac.new(HMAC_KEY, proto_raw + f"|{ts}".encode("ascii"), hashlib.sha256).hexdigest()
    body_gz = gzip.compress(proto_raw)
    return {"sign": sign, "body": body_gz}


def verify(fn: Callable[[bytes, int], dict[str, Any]]) -> dict[str, Any]:
    try:
        out = fn(SAMPLE_PROTO_RAW, SAMPLE_TS)
        actual_sign = str(out.get("sign", ""))
        body_gz = out.get("body", b"")
        unpacked = gzip.decompress(body_gz)
    except Exception as exc:
        return {
            "passed": False,
            "expected": _EXPECTED_SIGN,
            "actual": None,
            "error": f"{type(exc).__name__}: {exc}",
            "message": f"执行或 Gzip 解压抛出异常: {type(exc).__name__}: {exc}",
        }

    if unpacked != SAMPLE_PROTO_RAW:
        return {
            "passed": False,
            "expected": SAMPLE_PROTO_RAW.hex(),
            "actual": unpacked.hex(),
            "error": None,
            "message": "Gzip 解压后的 Protobuf 原始字节不匹配",
        }
    if actual_sign != _EXPECTED_SIGN:
        return {
            "passed": False,
            "expected": _EXPECTED_SIGN,
            "actual": actual_sign,
            "error": None,
            "message": "HMAC-SHA256 签名不匹配（错误地对 Gzip 压缩后字节而非原始 Protobuf 字节签名）",
        }
    return {
        "passed": True,
        "expected": _EXPECTED_SIGN,
        "actual": actual_sign,
        "error": None,
        "message": f"先签名原始 Protobuf 再 Gzip 压缩 100% 对齐 ({actual_sign[:16]}...)",
    }
