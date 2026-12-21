"""
1 秒盲测解密神器 CLI（cipher_trial.py）

解决小白最高频痛点：
  在 Chrome F12 里已经找到了疑似密文 + 疑似 Key / IV，但不知道究竟是：
    - AES-ECB / CBC / CFB-128 / OFB / CTR / GCM？
    - DES-ECB / CBC、国密 SM4-ECB / CBC、还是非标 RC4 / XXTEA？
    - 密钥与 IV 是 UTF-8 还是 Hex 还是 Base64？
    - 填充是 PKCS7 还是 ZeroPadding 还是无填充？
    - 解密后里面是不是还包了一层 Gzip (`1f 8b`) 或 Zlib (`78 9c`)？
  不用手猜 20 种组合！运行本工具 1 秒穷举全部合法组合，命中即打印精确配方 + 可直接复制的 Python 解密代码！

用法示例：
  .venv/Scripts/python.exe 02_js_reverse/toolkit/cipher_trial.py --cipher "<b64_or_hex>" --key "1234567890abcdef" --iv "fedcba0987654321"
  .venv/Scripts/python.exe 02_js_reverse/toolkit/cipher_trial.py --cipher "<b64>" --key "<key>" --iv "<iv12>" --aad "<aad>" --json
  .venv/Scripts/python.exe 02_js_reverse/toolkit/cipher_trial.py --self-test

Python 导入调用：
  from toolkit.cipher_trial import trial_decrypt, format_trial_report
  matches = trial_decrypt(cipher_text, key_text, iv_text=iv_text, aad_text=aad_text)
"""

from __future__ import annotations

import argparse
import base64
import gzip
import json
import re
import struct
import sys
import zlib
from typing import Any

from Crypto.Cipher import AES, DES
from Crypto.Util.Padding import pad, unpad
from gmssl import sm4

HEX_RE = re.compile(r"^[0-9a-fA-F]+$")
B64_RE = re.compile(r"^[A-Za-z0-9+/_-]+={0,2}$")
CJK_RE = re.compile(r"[\u4e00-\u9fff]")

XXTEA_DELTA = 0x9E3779B9


# ---------------------------------------------------------------------------
# 纯 Python RC4 & XXTEA（零额外依赖）
# ---------------------------------------------------------------------------


def _rc4_crypt(data: bytes, key: bytes) -> bytes:
    if not key:
        raise ValueError("RC4 key 不能为空")
    s = list(range(256))
    j = 0
    klen = len(key)
    for i in range(256):
        j = (j + s[i] + key[i % klen]) & 0xFF
        s[i], s[j] = s[j], s[i]

    out = bytearray(len(data))
    i = j = 0
    for idx, byte in enumerate(data):
        i = (i + 1) & 0xFF
        j = (j + s[i]) & 0xFF
        s[i], s[j] = s[j], s[i]
        out[idx] = byte ^ s[(s[i] + s[j]) & 0xFF]
    return bytes(out)


def _xxtea_to_uint32_list(data: bytes, include_length: bool) -> list[int]:
    n = len(data)
    padded_len = ((n + 3) // 4) * 4
    padded = data + b"\x00" * (padded_len - n)
    v = list(struct.unpack(f"<{padded_len // 4}I", padded)) if padded_len else []
    if include_length:
        v.append(n)
    return v


def _xxtea_to_bytes(v: list[int], include_length: bool) -> bytes:
    if not v:
        return b""
    n = len(v) << 2
    if include_length:
        m = v[-1]
        n -= 4
        if m < n - 3 or m > n:
            raise ValueError("XXTEA 长度字段校验失败")
        raw = struct.pack(f"<{len(v) - 1}I", *(x & 0xFFFFFFFF for x in v[:-1]))
        return raw[:m]
    return struct.pack(f"<{len(v)}I", *(x & 0xFFFFFFFF for x in v))


def _xxtea_mx(z: int, y: int, s: int, k: list[int], p: int, e: int) -> int:
    return ((((z >> 5) ^ (y << 2)) + ((y >> 3) ^ (z << 4))) ^ ((s ^ y) + (k[(p & 3) ^ e] ^ z))) & 0xFFFFFFFF


def _xxtea_encrypt(plain: bytes, key: bytes) -> bytes:
    if not plain:
        return b""
    k_bytes = key[:16].ljust(16, b"\x00")
    k = list(struct.unpack("<4I", k_bytes))
    v = _xxtea_to_uint32_list(plain, include_length=True)
    n = len(v) - 1
    if n < 1:
        v.append(0)
        n = 1
    z = v[n]
    q = 6 + 52 // (n + 1)
    s = 0
    while q > 0:
        q -= 1
        s = (s + XXTEA_DELTA) & 0xFFFFFFFF
        e = (s >> 2) & 3
        for p in range(n):
            y = v[p + 1]
            v[p] = (v[p] + _xxtea_mx(z, y, s, k, p, e)) & 0xFFFFFFFF
            z = v[p]
        y = v[0]
        v[n] = (v[n] + _xxtea_mx(z, y, s, k, n, e)) & 0xFFFFFFFF
        z = v[n]
    return _xxtea_to_bytes(v, include_length=False)


def _xxtea_decrypt(cipher: bytes, key: bytes) -> bytes:
    if len(cipher) < 8 or len(cipher) % 4 != 0:
        raise ValueError("XXTEA 密文长度必须是 >=8 且为 4 的倍数")
    k_bytes = key[:16].ljust(16, b"\x00")
    k = list(struct.unpack("<4I", k_bytes))
    v = _xxtea_to_uint32_list(cipher, include_length=False)
    n = len(v) - 1
    if n < 1:
        raise ValueError("XXTEA 分块数量不足")
    y = v[0]
    q = 6 + 52 // (n + 1)
    s = (q * XXTEA_DELTA) & 0xFFFFFFFF
    while s != 0:
        e = (s >> 2) & 3
        for p in range(n, 0, -1):
            z = v[p - 1]
            v[p] = (v[p] - _xxtea_mx(z, y, s, k, p, e)) & 0xFFFFFFFF
            y = v[p]
        z = v[n]
        v[0] = (v[0] - _xxtea_mx(z, y, s, k, 0, e)) & 0xFFFFFFFF
        y = v[0]
        s = (s - XXTEA_DELTA) & 0xFFFFFFFF
    return _xxtea_to_bytes(v, include_length=True)


# ---------------------------------------------------------------------------
# 编码解析与候选生成
# ---------------------------------------------------------------------------


def _decode_cipher_candidates(text: str) -> list[tuple[str, bytes]]:
    """自动识别密文编码（Hex / 标准 Base64 / URL-Safe Base64），按解码后字节去重。"""
    cleaned = "".join(text.split())
    if not cleaned:
        raise ValueError("密文不能为空。")

    out: list[tuple[str, bytes]] = []
    seen: set[bytes] = set()

    def _add(label: str, raw: bytes) -> None:
        if raw and raw not in seen:
            seen.add(raw)
            out.append((label, raw))

    if len(cleaned) % 2 == 0 and HEX_RE.match(cleaned):
        try:
            _add("hex", bytes.fromhex(cleaned))
        except ValueError:
            pass

    if B64_RE.match(cleaned) and len(cleaned) >= 4:
        pad_len = (-len(cleaned)) % 4
        if pad_len != 3:
            padded = cleaned + ("=" * pad_len)
            if "-" in cleaned or "_" in cleaned:
                try:
                    _add("base64url", base64.urlsafe_b64decode(padded.encode("ascii")))
                except Exception:
                    pass
            else:
                try:
                    _add("base64", base64.b64decode(padded.encode("ascii"), validate=True))
                except Exception:
                    pass
    return out


def _decode_material_candidates(text: str) -> list[tuple[str, bytes]]:
    """自动枚举 Key / IV 的可能字节表示（UTF-8 / Hex / Base64）。"""
    out: list[tuple[str, bytes]] = []
    seen: set[bytes] = set()

    def _add(label: str, raw: bytes) -> None:
        if raw and raw not in seen:
            seen.add(raw)
            out.append((label, raw))

    _add("utf8", text.encode("utf-8"))

    stripped = text.strip()
    if len(stripped) >= 16 and len(stripped) % 2 == 0 and HEX_RE.match(stripped):
        try:
            _add("hex", bytes.fromhex(stripped))
        except ValueError:
            pass

    if len(stripped) >= 12 and B64_RE.match(stripped):
        pad_len = (-len(stripped)) % 4
        if pad_len != 3:
            padded = stripped + ("=" * pad_len)
            try:
                raw = (
                    base64.urlsafe_b64decode(padded.encode("ascii"))
                    if ("-" in stripped or "_" in stripped)
                    else base64.b64decode(padded.encode("ascii"), validate=True)
                )
                if len(raw) in (8, 12, 16, 24, 32):
                    _add("base64", raw)
            except Exception:
                pass

    return out


def _try_unwrap_compression(raw: bytes) -> tuple[bytes, str]:
    """检测 Gzip (1f 8b) 或 Zlib (78 01/9c/da) 魔数并自动解压。"""
    if len(raw) >= 10 and raw[:2] == b"\x1f\x8b":
        try:
            return gzip.decompress(raw), "gzip"
        except Exception:
            pass
    if len(raw) >= 6 and raw[:2] in (b"\x78\x01", b"\x78\x9c", b"\x78\xda"):
        try:
            return zlib.decompress(raw), "zlib"
        except Exception:
            pass
    return raw, "none"


def _score_plaintext(raw: bytes, padding: str, compression: str, authenticated: bool) -> tuple[float, str, bool] | None:
    """对解密结果打分；拒绝含非法控制字符或不可解码 UTF-8 的乱码。"""
    if not raw:
        return None
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None

    # 拒绝包含非法控制字符（\x00..\x08, \x0b, \x0c, \x0e..\x1f, \x7f）
    for ch in text:
        code = ord(ch)
        if (code < 32 and ch not in "\r\n\t") or code == 127:
            return None

    score = 0.0
    is_json = False
    stripped = text.strip()
    if stripped and stripped[0] in "{[" and stripped[-1] in "}]":
        try:
            parsed = json.loads(stripped)
            if isinstance(parsed, (dict, list)):
                is_json = True
                score += 65.0
        except json.JSONDecodeError:
            pass

    if authenticated:
        score += 30.0
    if compression in ("gzip", "zlib"):
        score += 25.0
    if padding == "PKCS7":
        score += 14.0
    elif padding == "ZeroPadding":
        score += 10.0

    printable_ok = all(ch.isprintable() or ch in "\r\n\t" for ch in text)
    if not printable_ok:
        return None

    if len(text) >= 4:
        score += 12.0
    if CJK_RE.search(text):
        score += 8.0
    ascii_word_chars = sum(1 for c in text if c.isalnum() or c in " _-:,.\"'{}[]/?=&")
    if len(text) > 0 and (ascii_word_chars / len(text)) >= 0.75:
        score += 8.0

    # 流密码/无填充模式下如果没有 JSON、认证标签或解压校验，提高门槛避免偶然短乱码误报
    if not is_json and not authenticated and compression == "none" and padding == "None" and score < 24.0:
        return None
    if score < 20.0:
        return None

    return round(score, 1), text, is_json


def _build_python_snippet(
    algorithm: str,
    padding: str,
    compression: str,
    cipher_enc: str,
    key_enc: str,
    iv_enc: str | None,
    used_aad: bool,
) -> str:
    """为命中的配方生成 5~10 行可直接复制到项目里的 Python 解密代码。"""
    c_expr = (
        "bytes.fromhex(cipher_text)"
        if cipher_enc == "hex"
        else ("base64.urlsafe_b64decode(cipher_text + '=' * (-len(cipher_text) % 4))" if cipher_enc == "base64url" else "base64.b64decode(cipher_text)")
    )
    k_expr = "bytes.fromhex(key_str)" if key_enc == "hex" else ("base64.b64decode(key_str)" if key_enc == "base64" else "key_str.encode('utf-8')")
    iv_expr = (
        "bytes.fromhex(iv_str)"
        if iv_enc == "hex"
        else ("base64.b64decode(iv_str)" if iv_enc == "base64" else "iv_str.encode('utf-8')")
    )

    lines: list[str] = ["import base64"]
    if compression == "gzip":
        lines.append("import gzip")
    elif compression == "zlib":
        lines.append("import zlib")

    if algorithm.startswith("AES-"):
        lines.append("from Crypto.Cipher import AES")
        if padding == "PKCS7":
            lines.append("from Crypto.Util.Padding import unpad")
        lines.append(f"raw, key = {c_expr}, {k_expr}")
        if iv_enc:
            lines.append(f"iv = {iv_expr}")
        if algorithm.endswith("-ECB"):
            lines.append("plain = AES.new(key, AES.MODE_ECB).decrypt(raw)")
        elif algorithm.endswith("-CBC"):
            lines.append("plain = AES.new(key, AES.MODE_CBC, iv=iv).decrypt(raw)")
        elif algorithm.endswith("-CFB-128"):
            lines.append("plain = AES.new(key, AES.MODE_CFB, iv=iv, segment_size=128).decrypt(raw)")
        elif algorithm.endswith("-OFB"):
            lines.append("plain = AES.new(key, AES.MODE_OFB, iv=iv).decrypt(raw)")
        elif algorithm.endswith("-CTR"):
            lines.append("plain = AES.new(key, AES.MODE_CTR, nonce=b'', initial_value=iv).decrypt(raw)")
        elif algorithm.endswith("-GCM"):
            lines.append("cipher = AES.new(key, AES.MODE_GCM, nonce=iv)")
            if used_aad:
                lines.append("cipher.update(aad_str.encode('utf-8'))")
            lines.append("plain = cipher.decrypt_and_verify(raw[:-16], raw[-16:])")
        if padding == "PKCS7":
            lines.append("plain = unpad(plain, 16)")
        elif padding == "ZeroPadding":
            lines.append(r"plain = plain.rstrip(b'\x00')")
    elif algorithm.startswith("DES-"):
        lines.append("from Crypto.Cipher import DES")
        if padding == "PKCS7":
            lines.append("from Crypto.Util.Padding import unpad")
        lines.append(f"raw, key = {c_expr}, {k_expr}")
        if algorithm.endswith("-ECB"):
            lines.append("plain = DES.new(key, DES.MODE_ECB).decrypt(raw)")
        else:
            lines.append(f"iv = {iv_expr}")
            lines.append("plain = DES.new(key, DES.MODE_CBC, iv=iv).decrypt(raw)")
        if padding == "PKCS7":
            lines.append("plain = unpad(plain, 8)")
        elif padding == "ZeroPadding":
            lines.append(r"plain = plain.rstrip(b'\x00')")
    elif algorithm.startswith("SM4-"):
        lines.append("from gmssl import sm4")
        lines.append(f"raw, key = {c_expr}, {k_expr}")
        lines.append("c = sm4.CryptSM4(); c.set_key(key, sm4.SM4_DECRYPT)")
        if algorithm.endswith("-ECB"):
            lines.append("plain = c.crypt_ecb(raw)")
        else:
            lines.append(f"iv = {iv_expr}")
            lines.append("plain = c.crypt_cbc(iv, raw)")
    elif algorithm == "RC4":
        lines.append(f"raw, key = {c_expr}, {k_expr}")
        lines.append("# 复用 02_js_reverse/toolkit/cipher_trial.py 或 cases/L49 中的 RC4 KSA/PRGA 函数")
        lines.append("plain = rc4_crypt(raw, key)")
    elif algorithm == "XXTEA":
        lines.append(f"raw, key = {c_expr}, {k_expr}")
        lines.append("# 复用 02_js_reverse/toolkit/cipher_trial.py 或 cases/L49 中的 XXTEA (0x9E3779B9) 函数")
        lines.append("plain = xxtea_decrypt(raw, key)")

    if compression == "gzip":
        lines.append("plain = gzip.decompress(plain)")
    elif compression == "zlib":
        lines.append("plain = zlib.decompress(plain)")
    lines.append("text = plain.decode('utf-8')")
    return "\n".join(lines)


def trial_decrypt(
    cipher_text: str,
    key_text: str,
    iv_text: str | None = None,
    aad_text: str | None = None,
) -> list[dict[str, Any]]:
    """
    1 秒自动盲测全部合法对称/国密/流密码/非标密码 × 编码 × 填充 × 压缩组合，
    返回按置信度降序排列的命中配方列表。
    """
    cipher_cands = _decode_cipher_candidates(cipher_text)
    if not cipher_cands:
        raise ValueError("无法将密文解析为 Hex 或 Base64/Base64URL，请检查输入是否完整。")
    key_cands = _decode_material_candidates(key_text)
    iv_cands = _decode_material_candidates(iv_text) if iv_text else []
    aad_bytes = aad_text.encode("utf-8") if aad_text is not None else None

    results: list[dict[str, Any]] = []
    seen_recipe: set[tuple[str, str, str, str]] = set()

    def _record(
        algorithm: str,
        padding: str,
        plain_raw: bytes,
        cipher_enc: str,
        key_enc: str,
        iv_enc: str | None,
        authenticated: bool = False,
        used_aad: bool = False,
    ) -> None:
        final_bytes, comp = _try_unwrap_compression(plain_raw)
        scored = _score_plaintext(final_bytes, padding=padding, compression=comp, authenticated=authenticated)
        if not scored:
            return
        score, text, is_json = scored
        dedup_key = (algorithm, padding, comp, text)
        if dedup_key in seen_recipe:
            return
        seen_recipe.add(dedup_key)
        results.append(
            {
                "score": score,
                "algorithm": algorithm,
                "padding": padding,
                "compression": comp,
                "cipher_encoding": cipher_enc,
                "key_encoding": key_enc,
                "iv_encoding": iv_enc or "-",
                "used_aad": used_aad,
                "is_json": is_json,
                "plaintext": text,
                "python_snippet": _build_python_snippet(
                    algorithm=algorithm,
                    padding=padding,
                    compression=comp,
                    cipher_enc=cipher_enc,
                    key_enc=key_enc,
                    iv_enc=iv_enc,
                    used_aad=used_aad,
                ),
            }
        )

    def _try_block_unpad(
        algorithm: str,
        decrypted: bytes,
        block_size: int,
        cipher_enc: str,
        key_enc: str,
        iv_enc: str | None,
    ) -> None:
        # 1. PKCS7
        pkcs7_ok = False
        try:
            u = unpad(decrypted, block_size)
            _record(algorithm, "PKCS7", u, cipher_enc, key_enc, iv_enc)
            pkcs7_ok = True
        except Exception:
            pass
        # 2. ZeroPadding（存在尾部 \x00 时严格尝试）
        if decrypted.endswith(b"\x00"):
            z = decrypted.rstrip(b"\x00")
            if z:
                _record(algorithm, "ZeroPadding", z, cipher_enc, key_enc, iv_enc)
        # 3. NoPadding（仅当未命中 PKCS7 且无尾部 0 时尝试整块对齐明文）
        if not pkcs7_ok and not decrypted.endswith(b"\x00"):
            _record(algorithm, "None", decrypted, cipher_enc, key_enc, iv_enc)

    for c_enc, c_bytes in cipher_cands:
        for k_enc, k_bytes in key_cands:
            klen = len(k_bytes)

            # 1. AES 系列 (128/192/256)
            if klen in (16, 24, 32):
                bits = klen * 8
                # 1a. AES-ECB
                if len(c_bytes) % 16 == 0:
                    try:
                        dec = AES.new(k_bytes, AES.MODE_ECB).decrypt(c_bytes)
                        _try_block_unpad(f"AES-{bits}-ECB", dec, 16, c_enc, k_enc, None)
                    except Exception:
                        pass

                for iv_enc, iv_bytes in iv_cands:
                    # 1b. AES-CBC / CFB-128 / OFB / CTR (16B IV)
                    if len(iv_bytes) == 16:
                        if len(c_bytes) % 16 == 0:
                            try:
                                dec = AES.new(k_bytes, AES.MODE_CBC, iv=iv_bytes).decrypt(c_bytes)
                                _try_block_unpad(f"AES-{bits}-CBC", dec, 16, c_enc, k_enc, iv_enc)
                            except Exception:
                                pass
                        try:
                            dec = AES.new(k_bytes, AES.MODE_CFB, iv=iv_bytes, segment_size=128).decrypt(c_bytes)
                            _record(f"AES-{bits}-CFB-128", "None", dec, c_enc, k_enc, iv_enc)
                        except Exception:
                            pass
                        try:
                            dec = AES.new(k_bytes, AES.MODE_OFB, iv=iv_bytes).decrypt(c_bytes)
                            _record(f"AES-{bits}-OFB", "None", dec, c_enc, k_enc, iv_enc)
                        except Exception:
                            pass
                        try:
                            dec = AES.new(k_bytes, AES.MODE_CTR, nonce=b"", initial_value=iv_bytes).decrypt(c_bytes)
                            _record(f"AES-{bits}-CTR", "None", dec, c_enc, k_enc, iv_enc)
                        except Exception:
                            pass
                    elif len(iv_bytes) in (8, 12):
                        try:
                            dec = AES.new(k_bytes, AES.MODE_CTR, nonce=iv_bytes).decrypt(c_bytes)
                            _record(f"AES-{bits}-CTR", "None", dec, c_enc, k_enc, iv_enc)
                        except Exception:
                            pass

                    # 1c. AES-GCM (12B / 16B Nonce, 尾部 16B AuthTag)
                    if len(iv_bytes) in (12, 16) and len(c_bytes) > 16:
                        ct_part, tag_part = c_bytes[:-16], c_bytes[-16:]
                        aad_trials = [(aad_bytes, True)] if aad_bytes is not None else [(None, False)]
                        for aad_val, used_aad in aad_trials:
                            try:
                                c = AES.new(k_bytes, AES.MODE_GCM, nonce=iv_bytes)
                                if aad_val is not None:
                                    c.update(aad_val)
                                dec = c.decrypt_and_verify(ct_part, tag_part)
                                _record(
                                    f"AES-{bits}-GCM",
                                    "None",
                                    dec,
                                    c_enc,
                                    k_enc,
                                    iv_enc,
                                    authenticated=True,
                                    used_aad=used_aad,
                                )
                            except Exception:
                                pass

            # 2. DES 系列 (8B Key)
            if klen == 8 and len(c_bytes) % 8 == 0:
                try:
                    dec = DES.new(k_bytes, DES.MODE_ECB).decrypt(c_bytes)
                    _try_block_unpad("DES-ECB", dec, 8, c_enc, k_enc, None)
                except Exception:
                    pass
                for iv_enc, iv_bytes in iv_cands:
                    if len(iv_bytes) == 8:
                        try:
                            dec = DES.new(k_bytes, DES.MODE_CBC, iv=iv_bytes).decrypt(c_bytes)
                            _try_block_unpad("DES-CBC", dec, 8, c_enc, k_enc, iv_enc)
                        except Exception:
                            pass

            # 3. 国密 SM4 系列 (16B Key, gmssl 默认自动校验 PKCS7)
            if klen == 16 and len(c_bytes) % 16 == 0:
                try:
                    c_ecb = sm4.CryptSM4()
                    c_ecb.set_key(k_bytes, sm4.SM4_DECRYPT)
                    dec = c_ecb.crypt_ecb(c_bytes)
                    if dec:
                        _record("SM4-ECB", "PKCS7", dec, c_enc, k_enc, None)
                except Exception:
                    pass
                for iv_enc, iv_bytes in iv_cands:
                    if len(iv_bytes) == 16:
                        try:
                            c_cbc = sm4.CryptSM4()
                            c_cbc.set_key(k_bytes, sm4.SM4_DECRYPT)
                            dec = c_cbc.crypt_cbc(iv_bytes, c_bytes)
                            if dec:
                                _record("SM4-CBC", "PKCS7", dec, c_enc, k_enc, iv_enc)
                        except Exception:
                            pass

            # 4. RC4（流密码，不依赖 IV）
            try:
                dec = _rc4_crypt(c_bytes, k_bytes)
                _record("RC4", "None", dec, c_enc, k_enc, None)
            except Exception:
                pass

            # 5. XXTEA（0x9E3779B9，密文为 >=8 且 4 的倍数）
            if len(c_bytes) >= 8 and len(c_bytes) % 4 == 0:
                try:
                    dec = _xxtea_decrypt(c_bytes, k_bytes)
                    _record("XXTEA", "None", dec, c_enc, k_enc, None)
                except Exception:
                    pass

    results.sort(key=lambda item: (-item["score"], item["algorithm"]))
    for rank, item in enumerate(results, start=1):
        item["rank"] = rank
    return results


def format_trial_report(matches: list[dict[str, Any]]) -> str:
    """格式化盲测结果与可直接复制的 Python 解密代码。"""
    if not matches:
        return (
            "未命中可解码为 JSON / 可读 UTF-8 明文的配方。\n"
            "排查建议：1) 检查 Key/IV 是否由动态接口派生或截断；2) 检查密文是否为非对称 RSA/SM2 或自定义魔改码表。"
        )

    lines = [
        "=" * 78,
        f"cipher_trial.py — 1 秒盲测解密命中报告（共命中 {len(matches)} 个候选配方）",
        "=" * 78,
    ]
    for m in matches[:3]:
        preview = m["plaintext"] if len(m["plaintext"]) <= 96 else f"{m['plaintext'][:93]}..."
        lines.extend(
            [
                f"[Top {m['rank']}] 配方: {m['algorithm']} | Padding={m['padding']} | 压缩={m['compression']} | 得分={m['score']}",
                f"        编码: cipher={m['cipher_encoding']} | key={m['key_encoding']} | iv={m['iv_encoding']} | AAD={m['used_aad']}",
                f"        明文: {preview}",
                "        可直接复制的 Python 解密代码:",
                "        ```python",
                *[f"        {ln}" for ln in m["python_snippet"].splitlines()],
                "        ```",
            ]
        )
    lines.append("=" * 78)
    return "\n".join(lines)


def run_self_test() -> None:
    """生成并盲测破解 8 种经典加密配方，断言全部 8/8 Top-1 精准命中！"""
    key16_str = "trial_key_16byte"
    key16 = key16_str.encode("utf-8")
    iv16_str = "trial_iv_16bytes"
    iv16 = iv16_str.encode("utf-8")
    key32_str = "trial_aes256_gcm_secret_key_32by"
    key32 = key32_str.encode("utf-8")
    iv12_str = "gcm_nonce_12"
    iv12 = iv12_str.encode("utf-8")
    aad_str = "eyJhbGciOiJkaXIiLCJlbmMiOiJBMjU2R0NNIn0"

    # 1. AES-128-CBC + PKCS7
    p1 = '{"case":1,"mode":"AES-CBC-PKCS7","msg":"盲测解密通过"}'
    c1 = base64.b64encode(AES.new(key16, AES.MODE_CBC, iv=iv16).encrypt(pad(p1.encode("utf-8"), 16))).decode("ascii")

    # 2. AES-128-CBC + ZeroPadding (确保长度非 16 倍数，尾部有 \x00)
    p2 = '{"case":2,"msg":"ZeroPadding测试"}'
    p2_b = p2.encode("utf-8")
    zpad_len = (16 - (len(p2_b) % 16)) % 16 or 16
    c2 = base64.b64encode(AES.new(key16, AES.MODE_CBC, iv=iv16).encrypt(p2_b + b"\x00" * zpad_len)).decode("ascii")

    # 3. AES-128-CFB-128 (使用 Hex 形式传入 Key 与 IV)
    p3 = '{"case":3,"mode":"AES-CFB-128","msg":"分段128对齐"}'
    c3 = AES.new(key16, AES.MODE_CFB, iv=iv16, segment_size=128).encrypt(p3.encode("utf-8")).hex()

    # 4. AES-256-GCM + AAD
    p4 = '{"case":4,"mode":"AES-GCM","msg":"带AAD认证加密通过"}'
    g4 = AES.new(key32, AES.MODE_GCM, nonce=iv12)
    g4.update(aad_str.encode("utf-8"))
    ct4, tag4 = g4.encrypt_and_digest(p4.encode("utf-8"))
    c4 = base64.b64encode(ct4 + tag4).decode("ascii")

    # 5. AES-128-CBC + PKCS7 + 内层 Gzip (1f 8b)
    p5 = '{"case":5,"mode":"AES+Gzip","msg":"嵌套Gzip自动解包通过","rows":[101,102,103]}'
    gz5 = gzip.compress(p5.encode("utf-8"))
    c5 = base64.b64encode(AES.new(key16, AES.MODE_CBC, iv=iv16).encrypt(pad(gz5, 16))).decode("ascii")

    # 6. 国密 SM4-CBC + PKCS7
    p6 = '{"case":6,"mode":"SM4-CBC","msg":"国密SM4盲测通过"}'
    sm4_enc = sm4.CryptSM4()
    sm4_enc.set_key(key16, sm4.SM4_ENCRYPT)
    c6 = base64.b64encode(sm4_enc.crypt_cbc(iv16, p6.encode("utf-8"))).decode("ascii")

    # 7. RC4
    p7 = '{"case":7,"mode":"RC4","msg":"RC4流密码盲测通过"}'
    c7 = _rc4_crypt(p7.encode("utf-8"), b"rc4_trial_key").hex()

    # 8. XXTEA (0x9E3779B9)
    p8 = '{"case":8,"mode":"XXTEA","msg":"XXTEA非标密码通过"}'
    c8 = base64.b64encode(_xxtea_encrypt(p8.encode("utf-8"), b"xxtea_secret_16b")).decode("ascii")

    vectors = [
        ("AES-128-CBC + PKCS7", c1, key16_str, iv16_str, None, "AES-128-CBC", "PKCS7", "none", p1),
        ("AES-128-CBC + ZeroPadding", c2, key16_str, iv16_str, None, "AES-128-CBC", "ZeroPadding", "none", p2),
        ("AES-128-CFB-128 (Hex Key/IV)", c3, key16.hex(), iv16.hex(), None, "AES-128-CFB-128", "None", "none", p3),
        ("AES-256-GCM + AAD", c4, key32_str, iv12_str, aad_str, "AES-256-GCM", "None", "none", p4),
        ("AES-128-CBC + 内层 Gzip", c5, key16_str, iv16_str, None, "AES-128-CBC", "PKCS7", "gzip", p5),
        ("国密 SM4-CBC + PKCS7", c6, key16_str, iv16_str, None, "SM4-CBC", "PKCS7", "none", p6),
        ("非标流密码 RC4", c7, "rc4_trial_key", None, None, "RC4", "None", "none", p7),
        ("非标分组 XXTEA", c8, "xxtea_secret_16b", None, None, "XXTEA", "None", "none", p8),
    ]

    print("=" * 78)
    print("cipher_trial.py — 8 大常见密文配方 1 秒盲测解密内置自测")
    print("=" * 78)
    for label, ct, k, iv, aad, exp_algo, exp_pad, exp_comp, exp_plain in vectors:
        matches = trial_decrypt(ct, k, iv_text=iv, aad_text=aad)
        assert matches, f"[{label}] 未找到任何命中配方！"
        top = matches[0]
        assert top["algorithm"] == exp_algo, f"[{label}] 预期 {exp_algo}，实际 {top['algorithm']}"
        assert top["padding"] == exp_pad, f"[{label}] 预期 padding={exp_pad}，实际 {top['padding']}"
        assert top["compression"] == exp_comp, f"[{label}] 预期 comp={exp_comp}，实际 {top['compression']}"
        assert top["plaintext"] == exp_plain, f"[{label}] 明文还原不一致: {top['plaintext']!r}"
        assert top["python_snippet"].strip(), f"[{label}] 未生成 Python 代码片段"
        print(
            f"  [PASS] {label:<28} -> Top-1={top['algorithm']} | pad={top['padding']} | comp={top['compression']} | score={top['score']}"
        )

    print("=" * 78)
    print("cipher_trial.py 全部 8/8 种密文盲测配方精准命中通过！")


def main() -> None:
    parser = argparse.ArgumentParser(description="1 秒盲测解密神器 CLI（AES 6模式 / DES / SM4 / RC4 / XXTEA + 自动解压）")
    parser.add_argument("--cipher", help="待测密文（支持 Base64 / Base64URL / Hex）")
    parser.add_argument("--key", help="疑似密钥（自动尝试 UTF-8 / Hex / Base64）")
    parser.add_argument("--iv", default=None, help="可选疑似 IV / Nonce（自动尝试 UTF-8 / Hex / Base64）")
    parser.add_argument("--aad", default=None, help="可选 AES-GCM AAD 附加认证数据（UTF-8）")
    parser.add_argument("--json", action="store_true", help="输出结构化 JSON 结果")
    parser.add_argument("--self-test", action="store_true", help="运行 8 种加密配方盲测内置自测")
    args = parser.parse_args()

    if args.self_test:
        run_self_test()
        return

    if not args.cipher or not args.key:
        parser.print_help()
        print("\n快速体验内置自测:")
        print("  .venv/Scripts/python.exe 02_js_reverse/toolkit/cipher_trial.py --self-test")
        return

    matches = trial_decrypt(args.cipher, args.key, iv_text=args.iv, aad_text=args.aad)
    if args.json:
        print(json.dumps(matches, ensure_ascii=False, indent=2))
    else:
        print(format_trial_report(matches))


if __name__ == "__main__":
    main()
