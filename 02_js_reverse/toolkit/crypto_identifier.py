"""
小白加密密文 / 签名一键指纹识别工具（crypto_identifier.py）

功能：
  输入在 F12 Network 中抓到的任意一段未知密文、Token、Sign 或公钥字符串，
  在 1 秒内判断其编码形态、解码字节长度、Top-3 最可能算法、对应本仓库对照脚本与 AI 提示词模板。

用法示例：
  .venv/Scripts/python.exe 02_js_reverse/toolkit/crypto_identifier.py --sample "e10adc3949ba59abbe56e057f20f883e"
  .venv/Scripts/python.exe 02_js_reverse/toolkit/crypto_identifier.py --file sample.txt
  .venv/Scripts/python.exe 02_js_reverse/toolkit/crypto_identifier.py --self-test

Python 导入调用：
  from toolkit.crypto_identifier import identify_sample
  report = identify_sample("e10adc3949ba59abbe56e057f20f883e")
"""

from __future__ import annotations

import argparse
import base64
import json
import re
import sys
import urllib.parse
from pathlib import Path
from typing import Any

HEX_RE = re.compile(r"^[0-9a-fA-F]+$")
B64_STD_RE = re.compile(r"^[A-Za-z0-9+/]+={0,2}$")
B64_URL_RE = re.compile(r"^[A-Za-z0-9_-]+={0,2}$")
URL_PCT_RE = re.compile(r"%[0-9a-fA-F]{2}")
JWT_RE = re.compile(r"^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*$")

# 标准 SPKI RSA 公钥 DER 头部 Base64 特征（1024-bit / 2048-bit / 通用）
RSA_SPKI_PREFIXES = (
    "MIGfMA0GCSqGSIb3DQEBAQUAA4",  # RSA-1024 SPKI
    "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A",  # RSA-2048 SPKI
    "MIICIjANBgkqhkiG9w0BAQEFAAOCAg8A",  # RSA-4096 SPKI
)


def _cand(name: str, confidence: str, score: float, reason: str) -> dict[str, Any]:
    return {
        "name": name,
        "confidence": confidence,
        "score": round(score, 2),
        "reason": reason,
    }


def _try_b64_decode(text: str) -> tuple[bytes | None, str]:
    """尝试按标准 Base64 或 URL-Safe Base64 解码，返回 (bytes, encoding_label)。"""
    cleaned = "".join(text.split())
    if len(cleaned) < 4:
        return None, ""

    is_std = bool(B64_STD_RE.match(cleaned))
    is_url = bool(B64_URL_RE.match(cleaned))
    if not (is_std or is_url):
        return None, ""

    pad_needed = (-len(cleaned)) % 4
    if pad_needed == 3:
        return None, ""
    padded = cleaned + ("=" * pad_needed)

    try:
        if "-" in cleaned or "_" in cleaned:
            raw = base64.urlsafe_b64decode(padded.encode("ascii"))
            label = "URL-Safe Base64" + (" (无=填充)" if pad_needed else "")
        else:
            raw = base64.b64decode(padded.encode("ascii"), validate=True)
            label = "标准 Base64" + (" (无=填充)" if pad_needed else "")
        return raw, label
    except Exception:
        return None, ""


def _is_printable_utf8(raw: bytes) -> tuple[bool, str]:
    try:
        decoded = raw.decode("utf-8")
    except UnicodeDecodeError:
        return False, ""
    if not decoded:
        return False, ""
    control_count = sum(1 for ch in decoded if ord(ch) < 32 and ch not in "\r\n\t")
    if control_count > 0:
        return False, ""
    return True, decoded


def _safe_preview(text: str, limit: int = 80) -> str:
    single = text.replace("\r", "\\r").replace("\n", "\\n")
    return single if len(single) <= limit else f"{single[:limit]}...(共{len(text)}字符)"


def identify_sample(text: str) -> dict[str, Any]:
    """
    分析一段密文/签名/Token 样本，返回结构化诊断报告。

    返回字段：
      - raw_length: 原始字符长度
      - detected_encoding: 识别到的外层编码类型
      - decoded_byte_length: 解码后的字节长度（未解码时为 None）
      - decoded_preview: 可读明文/头部安全预览（二进制密文为 None）
      - candidates: Top-3 最可能算法列表 [{name, confidence, score, reason}]
      - recommended_algorithm_script: 建议对照运行的 `02_js_reverse/algorithms/` 脚本
      - recommended_prompt_template: 建议使用的 `03_prompts/02_JS逆向专项AI提示词库.md` 模板
      - next_steps: 给小白的 2~3 条可执行下一步建议
    """
    raw = text.strip()
    if not raw:
        raise ValueError("输入样本不能为空字符串。")

    raw_len = len(raw)
    candidates: list[dict[str, Any]] = []
    detected_encoding = "未知 / 自定义文本"
    decoded_byte_len: int | None = None
    decoded_preview: str | None = None
    algo_script = "02_js_reverse/algorithms/01_encoding_base64_url.py"
    prompt_tpl = "模板 3（加密算法识别与魔数诊断）"
    next_steps: list[str] = []

    # 1. RSA 公钥（PEM 块或 SPKI 裸 Base64）
    if (
        "-----BEGIN PUBLIC KEY-----" in raw
        or "-----BEGIN RSA PUBLIC KEY-----" in raw
        or any(raw.startswith(p) for p in RSA_SPKI_PREFIXES)
    ):
        detected_encoding = "PEM / SPKI Base64 公钥"
        b64_body = "".join(
            line.strip()
            for line in raw.splitlines()
            if line.strip() and not line.strip().startswith("-----")
        )
        raw_bytes, _ = _try_b64_decode(b64_body)
        decoded_byte_len = len(raw_bytes) if raw_bytes is not None else None
        candidates = [
            _cand("RSA 公钥（X.509 SPKI / PKCS#1）", "高", 0.98, "命中标准 RSA 公钥 PEM 标头或 DER Base64 前缀（MIGfMA0/MIIBIjAN）"),
            _cand("前端 JSEncrypt / node-forge 加密公钥", "高", 0.90, "常用于登录密码或敏感参数 RSAES-PKCS1-v1_5 / 分段加密"),
            _cand("动态接口下发公钥（两步加密）", "中", 0.65, "若每次刷新变化，需先请求公钥接口再加密业务参数（见 L7 案例）"),
        ]
        algo_script = "02_js_reverse/algorithms/04_asymmetric_rsa.py"
        prompt_tpl = "模板 3（算法识别）+ 模板 4（标准算法纯 Python 还原）"
        next_steps = [
            "确认加密方式是 PKCS#1 v1.5（JSEncrypt 默认）还是 RSA-OAEP。",
            "若待加密 JSON 超过 key_bytes - 11（如 1024 位上限 117 字节），检查是否使用分段 encryptLong（参考 cases/L7_rsa_long_and_hybrid_lab）。",
        ]

    # 2. JWT 三段式 Token
    elif JWT_RE.match(raw):
        parts = raw.split(".")
        hdr_bytes, _ = _try_b64_decode(parts[0])
        hdr_ok, hdr_str = _is_printable_utf8(hdr_bytes) if hdr_bytes else (False, "")
        hdr_json = None
        if hdr_ok:
            try:
                parsed = json.loads(hdr_str)
                if isinstance(parsed, dict) and ("alg" in parsed or "typ" in parsed):
                    hdr_json = parsed
            except json.JSONDecodeError:
                hdr_json = None

        if hdr_json is not None:
            detected_encoding = "JWT（三段 URL-Safe Base64）"
            decoded_byte_len = len(raw.encode("ascii"))
            alg = hdr_json.get("alg", "unknown")
            typ = hdr_json.get("typ", "JWT")
            decoded_preview = f"header: alg={alg}, typ={typ}"
            candidates = [
                _cand(f"JWT (JSON Web Token, alg={alg})", "高", 0.99, "标准三段式点分结构，Header 解码后含合法 alg/typ 字段"),
                _cand("HMAC-SHA256 / RSA 签名令牌", "高", 0.85, f"签名段采用 {alg}，通常由服务端签发，前端仅透传在 Authorization Header"),
                _cand("Base64URL 编码负载", "中", 0.60, "第 2 段 Payload 可直接 Base64URL 解码查看过期时间 exp 与业务字段"),
            ]
            algo_script = "02_js_reverse/algorithms/01_encoding_base64_url.py"
            prompt_tpl = "模板 1（抓包分析与加密参数定位）+ 模板 3（算法识别）"
            next_steps = [
                "先确认 JWT 是服务端登录接口返回的（直接复用即可，无需逆向签名），还是前端自行生成的。",
                "查看 Payload 的 exp 字段判断有效期，避免把服务端下发 Token 误当成前端加密参数去逆向。",
            ]

    # 3. URL 百分号编码（先提示，并尝试 unquote 后给出内层线索）
    if not candidates and URL_PCT_RE.search(raw):
        unquoted = urllib.parse.unquote(raw)
        detected_encoding = "URL 百分号编码 (Percent-Encoding)"
        decoded_byte_len = len(unquoted.encode("utf-8"))
        decoded_preview = _safe_preview(unquoted)
        inner_hint = "解码后为明文文本/参数"
        if unquoted != raw:
            b64_bytes, b64_lbl = _try_b64_decode(unquoted)
            if b64_bytes is not None and not HEX_RE.match(unquoted):
                inner_hint = f"解码后疑似 {b64_lbl}（{len(b64_bytes)} 字节），建议对解码结果再识别一次"
        candidates = [
            _cand("URL 编码 (encodeURIComponent / quote)", "高", 0.96, f"包含 %XX 百分号转义序列；{inner_hint}"),
            _cand("URL 编码包裹的 Base64 密文", "中", 0.72, "Base64 中的 + / = 在 Query 参数中常被转义为 %2B %2F %3D"),
            _cand("表单 Form-URLEncoded 参数串", "中", 0.55, "注意 JS encodeURIComponent 与 Python urllib.parse.quote safe 参数差异"),
        ]
        algo_script = "02_js_reverse/algorithms/01_encoding_base64_url.py"
        prompt_tpl = "模板 10（联调排错 Diff 提示词）"
        next_steps = [
            "先用 urllib.parse.unquote 解开外层 URL 编码，再把内层字符串重新喂给 crypto_identifier.py。",
            "若与浏览器结果差在特殊字符编码，Python 请使用 urllib.parse.quote(s, safe=\"-_.!~*'()\") 对齐 JS encodeURIComponent。",
        ]

    # 4. 纯十六进制 Hex（优先于 Base64 判断，避免纯 hex 字符被误判为 Base64）
    if not candidates and len(raw) >= 8 and len(raw) % 2 == 0 and HEX_RE.match(raw):
        raw_bytes = bytes.fromhex(raw)
        byte_len = len(raw_bytes)
        detected_encoding = f"Hex 十六进制 ({raw_len} 字符 = {byte_len} 字节)"
        decoded_byte_len = byte_len

        printable_ok, decoded_str = _is_printable_utf8(raw_bytes)
        if printable_ok and byte_len >= 8:
            decoded_preview = _safe_preview(decoded_str)
            candidates = [
                _cand("Hex 编码的明文 / JSON 字符串", "高", 0.95, "解码后为可读 UTF-8 文本，未经过二进制加密"),
                _cand("前端自定义 Hex 序列化参数", "中", 0.60, "可用 bytes.fromhex(s).decode('utf-8') 直接还原"),
                _cand("二次编码（外层 Hex + 内层 Base64/JSON）", "低", 0.35, "若解码文本仍像密文，可再做一次识别"),
            ]
            algo_script = "02_js_reverse/algorithms/01_encoding_base64_url.py"
            prompt_tpl = "模板 3（加密算法识别与魔数诊断）"
        elif raw.lower().startswith("04") and byte_len == 65:
            candidates = [
                _cand("国密 SM2 / ECC 未压缩公钥 (04 + X + Y)", "高", 0.96, "固定 130 位 Hex（65 字节）且以 04 开头，是标准 SM2 未压缩公钥格式"),
                _cand("sm-crypto 公钥入参", "高", 0.88, "sm-crypto 直接接受 04 开头 130 位公钥，gmssl 需去掉头部 04（128 位）"),
                _cand("椭圆曲线点坐标", "中", 0.50, "前 32 字节为 X 坐标，后 32 字节为 Y 坐标"),
            ]
            algo_script = "02_js_reverse/algorithms/05_guomi_sm2_sm3_sm4.py"
            prompt_tpl = "模板 3（算法识别）+ 模板 4（标准算法纯 Python 还原）"
        elif raw.lower().startswith("04") and byte_len >= 98:
            candidates = [
                _cand("国密 SM2 非对称密文（带 04 前缀 C1C3C2）", "高", 0.95, f"以 04 开头且总长 {byte_len} 字节（>= 1+64+32+1），高度符合 SM2 C1C3C2 密文结构"),
                _cand("国密 SM2 密文（旧版 C1C2C3 模式）", "中", 0.70, "如 gmssl mode=1 解密失败，切换 mode=0 (C1C2C3) 并检查是否需剥离 04"),
                _cand("长 Hex 二进制密文 / 自定义协议", "低", 0.35, "在源码中搜索 sm2 / doEncrypt / cipherMode 即可一锤定音"),
            ]
            algo_script = "02_js_reverse/algorithms/05_guomi_sm2_sm3_sm4.py"
            prompt_tpl = "模板 3（算法识别）+ 模板 4（标准算法纯 Python 还原）"
        elif raw_len == 32:
            candidates = [
                _cand("MD5（32 位小写/大写 Hex 摘要）", "高", 0.93, "32 位十六进制（16 字节）是最典型的 MD5 输出特征"),
                _cand("HMAC-MD5（带密钥 32 位摘要）", "中", 0.72, "同样输出 32 位 Hex，需去源码看是否带 secret key"),
                _cand("AES-128 / SM4 单块密文（16 字节对齐）", "中", 0.55, "明文长度 <= 15 字节时，AES/SM4 加密输出恰好也是 16 字节（32 位 Hex）"),
            ]
            algo_script = "02_js_reverse/algorithms/02_hash_md5_sha_hmac.py"
            prompt_tpl = "模板 3（算法识别与魔数诊断）+ 模板 4（标准算法纯 Python 还原）"
        elif raw_len == 16:
            candidates = [
                _cand("MD5 16 位截断摘要（md5[8:24]）", "高", 0.85, "16 位 Hex 常见于标准 32 位 MD5 取中间 16 位"),
                _cand("DES / 3DES 单块密文（8 字节对齐）", "中", 0.65, "DES 分组长度固定为 8 字节（16 位 Hex）"),
                _cand("64 位自定义哈希 / 十六进制随机数", "低", 0.40, "在源码中确认是否由时间/CRC64/MurmurHash 生成"),
            ]
            algo_script = "02_js_reverse/algorithms/02_hash_md5_sha_hmac.py"
            prompt_tpl = "模板 3（算法识别与魔数诊断）"
        elif raw_len == 40:
            candidates = [
                _cand("SHA-1（40 位 Hex 摘要）", "高", 0.94, "40 位十六进制（20 字节）是 SHA-1 最核心指纹（参考 L1 spa2）"),
                _cand("HMAC-SHA1（带密钥 40 位摘要）", "中", 0.74, "同样为 40 位 Hex，需查看前端是否传入 key"),
                _cand("RIPEMD-160 / 自定义 20 字节摘要", "低", 0.30, "小众哈希算法，需在源码中核对初始化常量"),
            ]
            algo_script = "02_js_reverse/algorithms/02_hash_md5_sha_hmac.py"
            prompt_tpl = "模板 3（算法识别与魔数诊断）+ 模板 4（标准算法纯 Python 还原）"
        elif raw_len == 64:
            candidates = [
                _cand("SHA-256 / HMAC-SHA256（64 位 Hex 摘要）", "高", 0.91, "64 位十六进制（32 字节）最高频对应 SHA-256 或 HMAC-SHA256"),
                _cand("国密 SM3 哈希（64 位 Hex，政务/金融高频）", "高", 0.84, "SM3 同样输出 64 位 Hex；源码中搜索 0x7380166f 或 sm3 即可区分"),
                _cand("AES / SM4 2 块密文（32 字节对齐）", "中", 0.52, "若密文长度随输入明文增长按 32 位 Hex 跳变，则为对称分组加密而非哈希"),
            ]
            algo_script = "02_js_reverse/algorithms/02_hash_md5_sha_hmac.py"
            prompt_tpl = "模板 3（算法识别与魔数诊断）+ 模板 4（标准算法纯 Python 还原）"
        elif raw_len == 128:
            candidates = [
                _cand("SHA-512 / HMAC-SHA512（128 位 Hex 摘要）", "高", 0.92, "128 位十六进制（64 字节）最常见于 SHA-512 / HMAC-SHA512（参考 L6 案例）"),
                _cand("AES / SM4 4 块密文（64 字节对齐）", "中", 0.52, "改变输入长度看输出是否随之变化即可区分哈希与对称加密"),
                _cand("SM2 裸签名 (r || s, 64 字节)", "低", 0.40, "国密 SM2 原始签名固定为 64 字节（128 位 Hex）"),
            ]
            algo_script = "02_js_reverse/algorithms/02_hash_md5_sha_hmac.py"
            prompt_tpl = "模板 3（算法识别与魔数诊断）+ 模板 4（标准算法纯 Python 还原）"
        elif byte_len in (128, 256):
            bits = byte_len * 8
            candidates = [
                _cand(f"RSA-{bits} 密文（Hex 输出，{byte_len} 字节）", "高", 0.90, f"恰好等于 {bits} 位 RSA 单块模长，常见于前端 RSAUtils / Barrett.js"),
                _cand("AES / SM4 长密文（Hex，16 字节对齐）", "中", 0.62, "连续发 2 次相同明文：若密文不变多为 AES/SM4，若每次都变多为 RSA"),
                _cand("国密 SM2 无 04 前缀密文", "中", 0.45, "若密文长度 = 明文字节数 + 96 且每次变化，重点排查 SM2"),
            ]
            algo_script = "02_js_reverse/algorithms/04_asymmetric_rsa.py"
            prompt_tpl = "模板 3（算法识别）+ 模板 4（标准算法纯 Python 还原）"
        elif byte_len % 16 == 0:
            candidates = [
                _cand("AES (CBC/ECB) 或国密 SM4 密文（Hex，16 字节块对齐）", "高", 0.87, f"总长 {byte_len} 字节为 16 的整数倍，符合 128-bit 分组密码 PKCS7 填充特征"),
                _cand("DES / 3DES 密文（Hex，8 字节块对齐）", "中", 0.58, "16 的倍数天然也是 8 的倍数，需结合源码密钥长度（8B/16B/24B）确认"),
                _cand("自定义二进制 Hex 密文", "低", 0.35, "若找不到标准库特征，可用 node_runner 直接封装调用原 JS"),
            ]
            algo_script = "02_js_reverse/algorithms/03_symmetric_aes_des.py"
            prompt_tpl = "模板 3（算法识别）+ 模板 4（标准算法纯 Python 还原）"
        elif byte_len % 8 == 0:
            candidates = [
                _cand("DES / 3DES 密文（Hex，8 字节块对齐）", "高", 0.89, f"总长 {byte_len} 字节为 8 的倍数但非 16 的倍数，强烈指向 64-bit 分组算法 DES / 3DES"),
                _cand("Blowfish / RC2 等 8 字节分组算法", "中", 0.45, "较少见，可在源码中搜索 CryptoJS.DES / TripleDES 排除"),
                _cand("自定义二进制协议 Hex", "低", 0.30, "建议下 XHR 断点回溯调用栈确认加密函数"),
            ]
            algo_script = "02_js_reverse/algorithms/03_symmetric_aes_des.py"
            prompt_tpl = "模板 3（算法识别）+ 模板 4（标准算法纯 Python 还原）"
        else:
            candidates = [
                _cand("国密 SM2（无 04 前缀 C1C3C2）或流密码 Hex", "中", 0.72 if byte_len >= 97 else 0.55, f"非 8/16 字节对齐（{byte_len} 字节），常见于 SM2、AES-CTR/GCM 或 RC4 流密码"),
                _cand("带盐/带 IV 拼接的 Hex 密文", "中", 0.50, "部分站点会把 16 字节随机 IV 拼在密文头部或尾部"),
                _cand("自定义混淆编码 Hex", "低", 0.35, "建议先抓 2 组不同长度明文对照输出长度增量"),
            ]
            algo_script = "02_js_reverse/algorithms/05_guomi_sm2_sm3_sm4.py"
            prompt_tpl = "模板 3（算法识别）+ 模板 5（魔改 JS 扣代码封装）"

    # 5. Base64 / URL-Safe Base64
    if not candidates:
        b64_bytes, b64_label = _try_b64_decode(raw)
        if b64_bytes is not None:
            byte_len = len(b64_bytes)
            detected_encoding = f"{b64_label} ({raw_len} 字符 -> {byte_len} 字节)"
            decoded_byte_len = byte_len

            if b64_bytes.startswith(b"Salted__"):
                candidates = [
                    _cand("CryptoJS AES/DES 默认 Passphrase 加密（含 Salted__ 头）", "高", 0.98, "解码前 8 字节为 OpenSSL 特征头 'Salted__'，属于直接传字符串密钥（未用 Utf8.parse）的 CryptoJS 密文"),
                    _cand("OpenSSL EVP_BytesToKey 派生 AES-256-CBC", "高", 0.90, "紧跟 Salted__ 后的 8 字节为随机盐，每次加密结果都不同"),
                    _cand("自定义带头部标识密文", "低", 0.25, "确认源码中 CryptoJS.AES.encrypt 的第 2 个参数是否为普通字符串"),
                ]
                algo_script = "02_js_reverse/algorithms/03_symmetric_aes_des.py"
                prompt_tpl = "模板 3（算法识别）+ 模板 4（标准算法纯 Python 还原）"
            else:
                printable_ok, decoded_str = _is_printable_utf8(b64_bytes)
                json_obj = None
                if printable_ok:
                    try:
                        parsed = json.loads(decoded_str)
                        if isinstance(parsed, (dict, list)):
                            json_obj = parsed
                    except json.JSONDecodeError:
                        json_obj = None

                if json_obj is not None:
                    if isinstance(json_obj, dict):
                        keys_preview = ", ".join(list(json_obj.keys())[:8])
                        decoded_preview = f"JSON Object keys=[{keys_preview}]"
                    else:
                        decoded_preview = f"JSON Array len={len(json_obj)}"
                    candidates = [
                        _cand("Base64 编码的 JSON 明文", "高", 0.97, f"直接 Base64 解码即合法 JSON（{decoded_preview}），未做密码学加密"),
                        _cand("明文 JSON + 内层嵌套加密字段", "中", 0.70, "检查 JSON 内部是否有 sign / data / token 字段做二层加密"),
                        _cand("URL-Safe Base64 序列化参数", "中", 0.55, "可直接用 Python base64.b64decode 还原"),
                    ]
                    algo_script = "02_js_reverse/algorithms/01_encoding_base64_url.py"
                    prompt_tpl = "模板 1（抓包分析）+ 模板 3（算法识别）"
                elif printable_ok:
                    decoded_preview = _safe_preview(decoded_str)
                    candidates = [
                        _cand("Base64 编码的明文字符串（常见拼接 Token）", "高", 0.91, f"解码为可读 UTF-8 文本：{decoded_preview}（参考 L1 spa2 Token）"),
                        _cand("Base64 包裹的 Hex 哈希/时间戳拼接", "中", 0.72, "例如 Base64(sha1 + ',' + ts)，可直接检查分隔符与内层摘要长度"),
                        _cand("简单编码伪装（非强加密）", "中", 0.50, "无须复杂解密库，用标准库 base64 即可还原"),
                    ]
                    algo_script = "02_js_reverse/algorithms/01_encoding_base64_url.py"
                    prompt_tpl = "模板 3（算法识别）+ 模板 4（纯 Python 还原）"
                elif byte_len in (128, 256, 384, 512):
                    bits = byte_len * 8 if byte_len in (128, 256) else 1024
                    candidates = [
                        _cand(f"RSA-{bits} 密文（Base64，{byte_len} 字节）", "高", 0.91, f"解码字节数为 {byte_len}（128 的整数倍），高度匹配 JSEncrypt / node-forge 单块或分段密文"),
                        _cand("RSA encryptLong 分段密文", "中", 0.74, "若明文较长，多块 128B/256B 原始密文拼接后再 Base64（参考 L7 案例）"),
                        _cand("AES / SM4 长响应密文（16 字节对齐）", "中", 0.58, "同一请求重复加密若结果不变则偏向 AES/SM4，每次变化则偏向 RSA"),
                    ]
                    algo_script = "02_js_reverse/algorithms/04_asymmetric_rsa.py"
                    prompt_tpl = "模板 3（算法识别）+ 模板 4（标准算法纯 Python 还原）"
                elif byte_len % 16 == 0 and byte_len >= 16:
                    candidates = [
                        _cand("AES (CBC/ECB) 或国密 SM4 密文（Base64，16 字节块对齐）", "高", 0.89, f"Base64 解码后为 {byte_len} 字节不可读二进制，且严格 16 字节对齐（典型 CryptoJS.AES / SM4）"),
                        _cand("SHA-256 / MD5 的 Base64 摘要", "中", 0.65 if byte_len in (16, 32) else 0.35, "16 字节可能是 MD5-Base64，32 字节可能是 SHA256/HMAC-SHA256-Base64"),
                        _cand("DES / 3DES 密文（8 字节对齐）", "低", 0.45, "在源码中确认密钥长度：16/24/32B 为 AES，16B 国密为 SM4，8B 为 DES"),
                    ]
                    algo_script = "02_js_reverse/algorithms/03_symmetric_aes_des.py"
                    prompt_tpl = "模板 3（算法识别）+ 模板 4（标准算法纯 Python 还原）"
                elif byte_len % 8 == 0 and byte_len >= 8:
                    candidates = [
                        _cand("DES / 3DES 密文（Base64，8 字节块对齐）", "高", 0.87, f"解码后为 {byte_len} 字节二进制（8 的倍数非 16 的倍数），高度符合 DES / TripleDES"),
                        _cand("自定义 8 字节分组密码", "中", 0.48, "检查源码中是否引入 CryptoJS.DES / CryptoJS.TripleDES"),
                        _cand("Base64 编码二进制载荷", "低", 0.35, "也可能是定长结构体或压缩帧"),
                    ]
                    algo_script = "02_js_reverse/algorithms/03_symmetric_aes_des.py"
                    prompt_tpl = "模板 3（算法识别）+ 模板 4（标准算法纯 Python 还原）"
                elif byte_len == 20:
                    candidates = [
                        _cand("SHA-1 / HMAC-SHA1 的 Base64 摘要（20 字节）", "高", 0.86, "固定 20 字节二进制摘要做 Base64 编码后为 28 字符"),
                        _cand("自定义 20 字节签名", "中", 0.50, "检查源码调用的是 SHA1 还是 HmacSHA1"),
                        _cand("流密码短密文", "低", 0.30, "修改明文长度观察输出是否随之变长"),
                    ]
                    algo_script = "02_js_reverse/algorithms/02_hash_md5_sha_hmac.py"
                    prompt_tpl = "模板 3（算法识别）+ 模板 4（标准算法纯 Python 还原）"
                else:
                    candidates = [
                        _cand("Base64 编码的二进制数据 / SM2 / AES-GCM / 压缩流", "中", 0.72, f"解码为 {byte_len} 字节非对齐二进制（常见于 AES-GCM 带 16B Tag、Gzip/Zlib 压缩或 SM2）"),
                        _cand("魔改码表 Base64 或自定义加密", "中", 0.55, "如在源码中看到长度 64 的乱序字符表，优先排查魔改 Base64"),
                        _cand("Protobuf / WASM 二进制输出", "低", 0.40, "配合 DevTools btoa Hook（toolkit/hook_snippets.js）定位生成点"),
                    ]
                    algo_script = "02_js_reverse/algorithms/01_encoding_base64_url.py"
                    prompt_tpl = "模板 2（Hook 定位）+ 模板 3（算法识别）"

    # 6. 兜底分支（魔改编码 / 分隔符拼接 / 自定义 Token）
    if not candidates:
        candidates = [
            _cand("魔改码表 Base64 或自定义分段签名", "中", 0.68, f"长度 {raw_len}，不符合标准 Hex/Base64/JWT 格式，常含自定义分隔符或非标准字符表"),
            _cand("前端自定义位运算 / WASM 生成参数", "中", 0.55, "例如带版本号前缀（v1.xxx）或数字编码参数（参考 L4 / L5 案例）"),
            _cand("业务明文组合字段", "低", 0.35, "建议在 F12 全局搜索该参数名，直接看赋值位置"),
        ]
        algo_script = "02_js_reverse/algorithms/01_encoding_base64_url.py"
        prompt_tpl = "模板 1（抓包定位）+ 模板 5（魔改 JS 扣代码封装）"

    if not next_steps:
        next_steps = [
            f"在 F12 抓 2 次不同参数请求对比长度变化：长度恒定偏向哈希/签名，随明文增长偏向 AES/DES/SM4/RSA。",
            f"参考对照脚本 `{algo_script}` 验证算法，并用 `03_prompts/02_JS逆向专项AI提示词库.md` 的「{prompt_tpl}」辅助定位源码。",
            "本地算出的结果若和浏览器不一致，立刻用 `toolkit/diff_debugger.py` 3 分钟定位首分歧！",
        ]

    return {
        "raw_length": raw_len,
        "detected_encoding": detected_encoding,
        "decoded_byte_length": decoded_byte_len,
        "decoded_preview": decoded_preview,
        "candidates": candidates[:3],
        "recommended_algorithm_script": algo_script,
        "recommended_prompt_template": prompt_tpl,
        "next_steps": next_steps,
    }


def format_report(report: dict[str, Any]) -> str:
    lines = [
        "=" * 74,
        "Crypto Identifier — 密文 / 签名指纹一键诊断报告",
        "=" * 74,
        f"原始长度    : {report['raw_length']} 字符",
        f"外层编码    : {report['detected_encoding']}",
    ]
    if report["decoded_byte_length"] is not None:
        lines.append(f"解码字节数  : {report['decoded_byte_length']} bytes")
    if report["decoded_preview"]:
        lines.append(f"解码预览    : {report['decoded_preview']}")

    lines.append("\n[Top-3 最可能算法推断]")
    for idx, c in enumerate(report["candidates"], 1):
        lines.append(f"  {idx}. {c['name']}  [置信度: {c['confidence']} ({c['score']:.2f})]")
        lines.append(f"     依据: {c['reason']}")

    lines.append("\n[下一步快速动作]")
    lines.append(f"  对照算法脚本 : {report['recommended_algorithm_script']}")
    lines.append(f"  配套 AI 模板 : 03_prompts/02_JS逆向专项AI提示词库.md -> {report['recommended_prompt_template']}")
    for step in report["next_steps"]:
        lines.append(f"  - {step}")
    lines.append("=" * 74)
    return "\n".join(lines)


def run_self_test() -> None:
    """内置 12 类常见样本自动化断言测试。"""
    import hashlib

    # 构造干净、可复现的测试向量
    jwt_hdr = base64.urlsafe_b64encode(b'{"alg":"HS256","typ":"JWT"}').decode().rstrip("=")
    jwt_pay = base64.urlsafe_b64encode(b'{"sub":"demo","exp":1900000000}').decode().rstrip("=")
    jwt_sig = base64.urlsafe_b64encode(b"\x11" * 32).decode().rstrip("=")

    b64_json = base64.b64encode(b'{"page":1,"course":"js_reverse"}').decode()
    b64_aes_32b = base64.b64encode(bytes(range(1, 33))).decode()  # 32B 非UTF8二进制 -> 16B 对齐
    hex_des_24b = bytes(range(128, 152)).hex()  # 24B (8的倍数非16的倍数) -> DES/3DES
    rsa_pem_pub = (
        "-----BEGIN PUBLIC KEY-----\n"
        "MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQC4eh8e+Bt7UyVAozh9d/OJaUCx\n"
        "-----END PUBLIC KEY-----"
    )
    rsa_128b_b64 = base64.b64encode(bytes((i * 37 + 13) % 256 for i in range(128))).decode()
    sm2_04_hex = "04" + ("ab" * 64) + ("cd" * 32) + ("ef" * 16)  # 1 + 64 + 32 + 16 = 113 bytes

    cases: list[tuple[str, str, str]] = [
        ("MD5-32-Hex", hashlib.md5(b"demo").hexdigest(), "MD5"),
        ("MD5-16-Hex", hashlib.md5(b"demo").hexdigest()[8:24], "MD5"),
        ("SHA1-40-Hex", hashlib.sha1(b"demo").hexdigest(), "SHA-1"),
        ("SHA256-64-Hex", hashlib.sha256(b"demo").hexdigest(), "SHA-256"),
        ("SHA512-128-Hex", hashlib.sha512(b"demo").hexdigest(), "SHA-512"),
        ("JWT-3-Segment", f"{jwt_hdr}.{jwt_pay}.{jwt_sig}", "JWT"),
        ("Base64-JSON", b64_json, "JSON"),
        ("Base64-AES-16B", b64_aes_32b, "AES"),
        ("Hex-DES-8B", hex_des_24b, "DES"),
        ("RSA-PEM-Public", rsa_pem_pub, "RSA 公钥"),
        ("RSA-128B-Cipher", rsa_128b_b64, "RSA-1024"),
        ("SM2-04-C1C3C2", sm2_04_hex, "SM2"),
        ("URL-Encoded", urllib.parse.quote("爬虫逆向+/=", safe=""), "URL"),
    ]

    print("=" * 72)
    print("crypto_identifier.py — 13 类常见密文/签名指纹内置自测")
    print("=" * 72)
    for name, sample, expected_keyword in cases:
        res = identify_sample(sample)
        top1 = res["candidates"][0]["name"]
        assert expected_keyword in top1, (
            f"自测失败 [{name}]: 期望 Top1 含 {expected_keyword!r}，实际为 {top1!r}"
        )
        print(f"  [PASS] {name:<16} -> Top1: {top1}")
    print("=" * 72)
    print(f"全部 {len(cases)}/{len(cases)} 项密文指纹识别自测通过！")


def main() -> None:
    parser = argparse.ArgumentParser(description="小白加密密文/签名一键指纹识别工具")
    parser.add_argument("--sample", "-s", help="待识别的密文/Token/签名字符串")
    parser.add_argument("--file", "-f", help="从文本文件读取样本内容")
    parser.add_argument("--json", action="store_true", help="以 JSON 格式输出诊断结果")
    parser.add_argument("--self-test", action="store_true", help="运行内置 13 类样本自动化自测")
    args = parser.parse_args()

    if args.self_test:
        run_self_test()
        return

    sample_text = args.sample
    if args.file:
        sample_text = Path(args.file).read_text(encoding="utf-8")

    if not sample_text:
        parser.print_help()
        print("\n快速体验: python 02_js_reverse/toolkit/crypto_identifier.py --self-test")
        return

    report = identify_sample(sample_text)
    if args.json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        print(format_report(report))


if __name__ == "__main__":
    main()
