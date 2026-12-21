"""
零真机 100% 离线安卓 & iOS 逆向仿真演练工作台服务端（8 关交互版：android_sim_server.py）

零外部 CDN、零真实手机依赖，启动后在 Chrome 打开 `http://127.0.0.1:8766` 即可交互演练 8 大核心逆向场景：
  - Drill 1 (`/api/drill1/apk-triage`, `/verify-sign`) : 实时合成 APK/DEX/ELF64 体检 + MD5 签名校验
  - Drill 2 (`/api/drill2/smali-step`)                 : Smali 寄存器单步仿真 + Java 有符号 byte[] (-128..127) 陷阱
  - Drill 3 (`/api/drill3/algo-helper`)                : Frida「算法助手」日志仿真 + AES-128-CBC + Base64.NO_WRAP 排坑
  - Drill 4 (`/api/drill4/native-so`)                  : ARM64 Native SO `x0..x3` 寄存器 + Hexdump + 小端序 `<I` 校验
  - Drill 5 (`/api/drill5/unidbg-patch`)               : Unidbg `AbstractJni` 补环境逐个消错（勾选 3 回调解锁签名）
  - Drill 6 (`/rpc/sign`, `/api/drill6/rpc-console`)   : Android OkHttp vs iOS `CCHmac` 本地 Frida RPC 联调控制台
  - Drill 7 (`/api/drill7/flutter-grpc`)               : Flutter `jsonEncode` 紧凑 UTF-8 + Mobile gRPC 5 字节帧头检验
  - Drill 8 (`/api/drill8/swift-keychain`)             : iOS Swift CryptoKit `SealedBox.combined` (`nonce12||ct||tag16`) 切片校验

用法示例：
  # 1. 启动本地安卓逆向仿真工作台（默认 http://127.0.0.1:8766）
  .venv/Scripts/python.exe 05_android_reverse/playground/android_sim_server.py
  .venv/Scripts/python.exe 05_android_reverse/playground/android_sim_server.py --port 8766

  # 2. 全自动端到端自测（临时端口校验静态资源 200 / 0 外链 CDN / 8 关错误拦截 400|403 / 8 关合法通关 200）
  .venv/Scripts/python.exe 05_android_reverse/playground/android_sim_server.py --self-test
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import json
import struct
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad

PLAYGROUND_DIR = Path(__file__).resolve().parent
STATIC_DIR = PLAYGROUND_DIR / "static"
MODULE_ROOT = PLAYGROUND_DIR.parent
if str(MODULE_ROOT) not in sys.path:
    sys.path.insert(0, str(MODULE_ROOT))

from toolkit.apk_inspector import build_synthetic_apk, inspect_apk  # noqa: E402

STATIC_FILES = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/index.html": ("index.html", "text/html; charset=utf-8"),
    "/static/sim_app.js": ("sim_app.js", "application/javascript; charset=utf-8"),
}

DRILL3_AES_KEY = b"android_sim_key!"  # 16 bytes
DRILL3_AES_IV = b"android_sim_iv!!"  # 16 bytes
DRILL5_REQUIRED_CALLBACKS = ["getPackageName", "getSignatures", "currentTimeMillis"]
DRILL6_RPC_SECRET = b"mobile_rpc_shared_key_2026"
DRILL7_FLUTTER_SECRET = b"flutter_grpc_sim_key_2026"
DRILL8_SWIFT_KEY = hashlib.sha256(b"ios_swift_cryptokit_hkdf_2026").digest()
DRILL8_SWIFT_NONCE = b"swiftNonce12"  # 12 bytes
DRILL8_SWIFT_AAD = b"ios.cryptokit.v1"


def calc_drill1_md5(page: str, ts: str) -> str:
    return hashlib.md5(f"page={page}&ts={ts}&salt=android_sim_salt_1".encode("utf-8")).hexdigest()


def simulate_smali_steps(text: str) -> dict[str, Any]:
    """模拟 Dalvik Smali `aget-byte` 逐字节累加，同时返回 Java 有符号与错误无符号轨迹。"""
    raw = text.encode("utf-8")
    signed_sum = 0
    unsigned_sum = 0
    steps: list[dict[str, Any]] = []
    for idx, b in enumerate(raw):
        sb = b if b < 128 else b - 256
        signed_sum += sb
        unsigned_sum += b
        if idx < 12:
            steps.append(
                {
                    "step": idx,
                    "ins": f"aget-byte v0, p0, v{idx}",
                    "hex_byte": f"0x{b:02x}",
                    "java_signed_v0": sb,
                    "python_unsigned": b,
                    "v1_signed_sum": signed_sum,
                    "v1_unsigned_sum": unsigned_sum,
                }
            )
    return {
        "utf8_len": len(raw),
        "signed_sum": signed_sum,
        "unsigned_sum": unsigned_sum,
        "steps": steps,
    }


def encrypt_drill3_aes(plaintext: str, wrap_lines: bool = False) -> str:
    ct = AES.new(DRILL3_AES_KEY, AES.MODE_CBC, iv=DRILL3_AES_IV).encrypt(pad(plaintext.encode("utf-8"), 16))
    if wrap_lines:
        return base64.encodebytes(ct).decode("ascii")
    return base64.b64encode(ct).decode("ascii")


def calc_drill4_native_u32(uid: str, ts: str) -> tuple[int, str, str, str]:
    raw = f"so4|{uid}|{ts}|arm64_salt".encode("utf-8")
    acc = 0x13572468
    for i, b in enumerate(raw):
        acc = (((acc * 31) & 0xFFFFFFFF) ^ ((b + i * 17) & 0xFFFFFFFF)) & 0xFFFFFFFF
    le_hex = struct.pack("<I", acc).hex()
    be_hex = struct.pack(">I", acc).hex()
    # 16 字节可读 hexdump 预览
    sample = raw[:16]
    hex_part = " ".join(f"{b:02x}" for b in sample)
    asc_part = "".join(chr(b) if 32 <= b < 127 else "." for b in sample)
    hexdump_line = f"0x7b4a001000: {hex_part:<47}  |{asc_part}|"
    return acc, le_hex, be_hex, hexdump_line


def calc_drill6_rpc_sign(platform: str, page: str, ts: str) -> dict[str, str]:
    raw = f"mobile_rpc|page={page}|ts={ts}"
    digest = hmac.new(DRILL6_RPC_SECRET, raw.encode("utf-8"), hashlib.sha256).digest()
    hex_sig = digest.hex()
    b64_sig = base64.b64encode(digest).decode("ascii")
    return {
        "platform": platform,
        "canonical": raw,
        "android_okhttp_hex": hex_sig,
        "ios_cchmac_base64": b64_sig,
        "token": hex_sig if platform == "android" else b64_sig,
    }


class AndroidSimHandler(BaseHTTPRequestHandler):
    """零真机 6 关离线安卓逆向仿真工作台处理器。"""

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        if getattr(self.server, "quiet_logs", False):
            return
        super().log_message(format, *args)

    def _send_bytes(self, status: int, content_type: str, body: bytes) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _send_json(self, status: int, data: Any) -> None:
        self._send_bytes(status, "application/json; charset=utf-8", json.dumps(data, ensure_ascii=False).encode("utf-8"))

    def _read_json(self) -> dict[str, Any]:
        length = int(self.headers.get("Content-Length", "0") or "0")
        if length <= 0:
            return {}
        try:
            obj = json.loads(self.rfile.read(length).decode("utf-8", errors="replace"))
            return obj if isinstance(obj, dict) else {}
        except json.JSONDecodeError:
            return {}

    def do_GET(self) -> None:  # noqa: N802
        parsed = urllib.parse.urlsplit(self.path)
        path = parsed.path
        query = dict(urllib.parse.parse_qsl(parsed.query, keep_blank_values=True))

        if path in STATIC_FILES:
            fname, ctype = STATIC_FILES[path]
            fpath = STATIC_DIR / fname
            if not fpath.exists():
                self._send_json(404, {"error": f"missing_static:{fname}"})
                return
            self._send_bytes(200, ctype, fpath.read_bytes())
            return

        if path == "/api/health":
            self._send_json(200, {"ok": True, "drills": 8, "mode": "offline_android_simulator"})
            return

        # Drill 1a: 实时合成 APK 静态体检（在临时目录构造并销毁，仓库 0 残留）
        if path == "/api/drill1/apk-triage":
            with tempfile.TemporaryDirectory(prefix="android_sim_apk_") as td:
                apk_path = build_synthetic_apk(Path(td) / "demo_shop_v1.apk")
                report = inspect_apk(apk_path)
            self._send_json(200, {"drill": 1, "triage": report})
            return

        # Drill 1b: JADX 静态 MD5 签名校验
        if path == "/api/drill1/verify-sign":
            page = query.get("page", "1")
            ts = query.get("ts", "")
            got = self.headers.get("X-App-Md5", "")
            expected = calc_drill1_md5(page, ts)
            if not ts or got != expected:
                self._send_json(403, {"error": "invalid_drill1_md5", "hint": "md5(page=<p>&ts=<ts>&salt=android_sim_salt_1)"})
                return
            self._send_json(
                200,
                {
                    "drill": 1,
                    "verified": True,
                    "page": page,
                    "items": [
                        {"sku": f"AP-{page}01", "title": "JADX 静态定位实战样本"},
                        {"sku": f"AP-{page}02", "title": "TreeMap 参数排序样本"},
                        {"sku": f"AP-{page}03", "title": "ARM64 SO 符号体检样本"},
                    ],
                },
            )
            return

        # Drill 6b: Android / iOS Frida RPC 控制台验签接口
        if path == "/api/drill6/rpc-console":
            platform = query.get("platform", "android").lower()
            page = query.get("page", "1")
            ts = query.get("ts", "")
            got = self.headers.get("X-Mobile-Rpc-Sign", "")
            if platform not in ("android", "ios"):
                self._send_json(400, {"error": "invalid_platform"})
                return
            exp = calc_drill6_rpc_sign(platform, page, ts)
            if not ts or got != exp["token"]:
                self._send_json(403, {"error": "invalid_mobile_rpc_sign", "platform": platform})
                return
            self._send_json(
                200,
                {
                    "drill": 6,
                    "verified": True,
                    "platform": platform,
                    "parityNote": "Android OkHttp Hex 与 iOS CCHmac Base64 底层 32 字节摘要 100% 相同！",
                    "comparison": exp,
                    "items": [
                        {"id": f"RPC-{platform.upper()}-1", "name": f"{platform} 主动调用 RPC 验签通过样本 #1"},
                        {"id": f"RPC-{platform.upper()}-2", "name": f"{platform} 主动调用 RPC 验签通过样本 #2"},
                    ],
                },
            )
            return

        self._send_json(404, {"error": "not_found", "path": path})

    def do_POST(self) -> None:  # noqa: N802
        path = urllib.parse.urlsplit(self.path).path
        body = self._read_json()

        # Drill 2: Smali 寄存器单步仿真 + Java 有符号 byte[] 校验
        if path == "/api/drill2/smali-step":
            text = str(body.get("text", "安卓逆向"))
            mode = str(body.get("mode", "signed"))
            sim = simulate_smali_steps(text)
            submitted = body.get("checksum")
            if submitted is None:
                submitted = sim["signed_sum"] if mode == "signed" else sim["unsigned_sum"]

            if int(submitted) != sim["signed_sum"]:
                self._send_json(
                    403,
                    {
                        "drill": 2,
                        "error": "java_signed_byte_mismatch",
                        "expected_signed_sum": sim["signed_sum"],
                        "received_checksum": int(submitted),
                        "diff": int(submitted) - sim["signed_sum"],
                        "trace": sim["steps"],
                        "tip": "Dalvik `aget-byte` 读出的是有符号 -128..127！UTF-8 中文首字节 >=0x80 在 Java 中是负数。",
                    },
                )
                return

            self._send_json(
                200,
                {
                    "drill": 2,
                    "verified": True,
                    "text": text,
                    "signed_sum": sim["signed_sum"],
                    "unsigned_sum_trap": sim["unsigned_sum"],
                    "trace": sim["steps"],
                },
            )
            return

        # Drill 3: Frida 算法助手日志仿真 + AES-128-CBC + Base64.NO_WRAP 校验
        if path == "/api/drill3/algo-helper":
            cipher_b64 = body.get("cipher_b64")
            if cipher_b64 is None:
                plaintext = str(body.get("plaintext", '{"page":1,"keyword":"安卓算法助手实测样本_超过76字符测试换行陷阱_2026"}'))
                wrap_lines = str(body.get("base64_mode", "NO_WRAP")).upper() != "NO_WRAP"
                cipher_b64 = encrypt_drill3_aes(plaintext, wrap_lines=wrap_lines)
            cipher_str = str(cipher_b64)

            if "\n" in cipher_str or "\r" in cipher_str:
                self._send_json(
                    400,
                    {
                        "drill": 3,
                        "error": "base64_contains_newline",
                        "message": "检测到 Base64 含 \\n 换行（踩中 Android Base64.DEFAULT / Python encodebytes 坑，请改用 Base64.NO_WRAP）！",
                        "cipher_preview": repr(cipher_str[:90]),
                    },
                )
                return

            try:
                raw_ct = base64.b64decode(cipher_str, validate=True)
                dec = unpad(AES.new(DRILL3_AES_KEY, AES.MODE_CBC, iv=DRILL3_AES_IV).decrypt(raw_ct), 16).decode("utf-8")
            except Exception as exc:
                self._send_json(403, {"drill": 3, "error": "aes_decrypt_failed", "detail": str(exc)})
                return

            frida_logs = [
                f"[SecretKeySpec.$init] algo=AES | len=16 | utf8={DRILL3_AES_KEY.decode()} | hex={DRILL3_AES_KEY.hex()}",
                f"[IvParameterSpec.$init] len=16 | utf8={DRILL3_AES_IV.decode()} | hex={DRILL3_AES_IV.hex()}",
                "[Cipher.getInstance] transform=AES/CBC/PKCS5Padding | Base64Flag=NO_WRAP(2)",
                f"[Cipher.doFinal] out_b64_len={len(cipher_str)} | plain={dec}",
                "    at com.demo.app.CryptoHelper.encryptPayload(CryptoHelper.java:42)",
                "    at com.demo.app.AuthInterceptor.intercept(AuthInterceptor.java:68)",
            ]
            self._send_json(200, {"drill": 3, "verified": True, "cipher_b64": cipher_str, "decrypted": dec, "frida_logs": frida_logs})
            return

        # Drill 4: ARM64 Native SO 寄存器 + Hexdump + 小端序 <I 校验
        if path == "/api/drill4/native-so":
            uid = str(body.get("uid", "u_arm64"))
            ts = str(body.get("ts", "1700000000"))
            endian = str(body.get("endian", "little")).lower()
            acc, le_hex, be_hex, hexdump_line = calc_drill4_native_u32(uid, ts)
            packed_hex = str(body.get("packed_hex") or (le_hex if endian == "little" else be_hex)).lower()

            registers = {
                "x0": "0x7b4a000010 (JNIEnv*)",
                "x1": "0x7b4a000080 (jclass com.demo.NativeSign)",
                "x2": f"0x7b4a001000 (jstring uid={uid!r})",
                "x3": f"{ts} (jlong ts)",
                "return_x0": f"0x{acc:08x}",
            }
            jni_meta = {
                "so_name": "libdemosign.so",
                "abi": "arm64-v8a (EM_AARCH64=183)",
                "jni_onload_offset": "0x1040",
                "register_natives": "nativeMix(Ljava/lang/String;J)Ljava/lang/String; ==> libdemosign.so + 0x1140",
                "hexdump": hexdump_line,
            }

            if packed_hex != le_hex:
                self._send_json(
                    403,
                    {
                        "drill": 4,
                        "error": "arm64_endian_mismatch",
                        "expected_little_endian": le_hex,
                        "received_hex": packed_hex,
                        "registers": registers,
                        "jni_meta": jni_meta,
                        "tip": "ARM64 默认小端序！Python 请用 struct.pack('<I', val) 而非大端序 '>I'。",
                    },
                )
                return

            self._send_json(
                200,
                {
                    "drill": 4,
                    "verified": True,
                    "u32_hex": f"0x{acc:08x}",
                    "packed_little_endian": le_hex,
                    "big_endian_trap": be_hex,
                    "registers": registers,
                    "jni_meta": jni_meta,
                },
            )
            return

        # Drill 5: Unidbg AbstractJni 补环境逐个消错仿真
        if path == "/api/drill5/unidbg-patch":
            patched = set(str(x) for x in (body.get("patched") or []))
            page = str(body.get("page", "1"))
            missing = [cb for cb in DRILL5_REQUIRED_CALLBACKS if cb not in patched]
            if missing:
                first_miss = missing[0]
                sig_hints = {
                    "getPackageName": "android/content/Context->getPackageName()Ljava/lang/String;",
                    "getSignatures": "android/content/pm/PackageInfo->signatures:[Landroid/content/pm/Signature;",
                    "currentTimeMillis": "java/lang/System->currentTimeMillis()J",
                }
                self._send_json(
                    403,
                    {
                        "drill": 5,
                        "error": "unidbg_missing_jni_env",
                        "missing_callbacks": missing,
                        "stacktrace": (
                            f"java.lang.UnsupportedOperationException: {sig_hints[first_miss]}\n"
                            "    at com.github.unidbg.linux.android.dvm.AbstractJni.callObjectMethodV(AbstractJni.java:416)\n"
                            f"    提示：请在 AbstractJni 中补齐 `{first_miss}` 回调后重新运行！"
                        ),
                    },
                )
                return

            unidbg_sign = hashlib.sha256(f"unidbg5|com.demo.shopapp|page={page}|ok".encode("utf-8")).hexdigest()[:32]
            self._send_json(
                200,
                {
                    "drill": 5,
                    "verified": True,
                    "patched": DRILL5_REQUIRED_CALLBACKS,
                    "unidbg_logs": [
                        "[Unidbg] AndroidEmulatorBuilder.for64Bit() initialized (Dynarmic)",
                        "[Unidbg] Loaded libdemosign.so -> JNI_OnLoad OK",
                        "[AbstractJni] getPackageName() -> com.demo.shopapp",
                        "[AbstractJni] getSignatures() -> 308202... (mock cert)",
                        "[AbstractJni] currentTimeMillis() -> 1700000000000",
                    ],
                    "x_unidbg_sign": unidbg_sign,
                },
            )
            return

        # Drill 6a: 本地模拟 Frida RPC 签名接口
        if path == "/rpc/sign":
            platform = str(body.get("platform", "android")).lower()
            page = str(body.get("page", "1"))
            ts = str(body.get("ts") or int(time.time()))
            if platform not in ("android", "ios"):
                self._send_json(400, {"ok": False, "error": "unsupported_platform"})
                return
            self._send_json(200, {"ok": True, "ts": ts, **calc_drill6_rpc_sign(platform, page, ts)})
            return

        # Drill 7: Flutter jsonEncode 紧凑 UTF-8 + Mobile gRPC 5 字节帧头检验
        if path == "/api/drill7/flutter-grpc":
            keyword = str(body.get("keyword", "旗舰耳机"))
            json_mode = str(body.get("json_mode", "dart_compact_utf8"))
            strip_grpc_prefix = bool(body.get("strip_grpc_prefix", True))

            payload_obj = {"keyword": keyword, "page": 1}
            dart_json = json.dumps(payload_obj, ensure_ascii=False, separators=(",", ":"))
            py_default_json = json.dumps(payload_obj)
            expected_sig = hmac.new(DRILL7_FLUTTER_SECRET, dart_json.encode("utf-8"), hashlib.sha256).hexdigest()
            client_json = dart_json if json_mode == "dart_compact_utf8" else py_default_json
            client_sig = hmac.new(DRILL7_FLUTTER_SECRET, client_json.encode("utf-8"), hashlib.sha256).hexdigest()

            if client_sig != expected_sig:
                self._send_json(
                    403,
                    {
                        "drill": 7,
                        "error": "flutter_json_sig_mismatch",
                        "dart_canonical_json": dart_json,
                        "your_python_json": client_json,
                        "expected_hmac": expected_sig,
                        "your_hmac": client_sig,
                        "tip": 'Flutter Dart jsonEncode 默认不转义中文且无空格！Python 必须使用 json.dumps(obj, ensure_ascii=False, separators=(",", ":"))。',
                    },
                )
                return

            # 构造真实的 Mobile gRPC 5 字节帧头 ([flags 1B=0x00][len 4B BE >I]) + 极简 Protobuf Wire (field 1 string) + 0x80 Trailer
            msg_utf8 = f"gRPC-Item:{keyword}".encode("utf-8")
            proto_wire = bytes([0x0A, len(msg_utf8)]) + msg_utf8
            grpc_header = struct.pack(">BI", 0x00, len(proto_wire))
            trailer_text = b"grpc-status: 0\r\n"
            trailer_frame = struct.pack(">BI", 0x80, len(trailer_text)) + trailer_text
            full_frame = grpc_header + proto_wire + trailer_frame

            if not strip_grpc_prefix:
                self._send_json(
                    403,
                    {
                        "drill": 7,
                        "error": "grpc_5byte_prefix_not_stripped",
                        "raw_frame_hex": full_frame.hex(),
                        "first_5_bytes_hex": grpc_header.hex(),
                        "protobuf_decode_error": "WireTag 0x00 invalid (field_number=0)! 你直接把 gRPC 5 字节帧头喂给了 Protobuf 解析器。",
                        "tip": '先执行 `flags, length = struct.unpack(">BI", raw[:5])` 剥离 5 字节头，再解析 `raw[5:5+length]`！',
                    },
                )
                return

            flags, body_len = struct.unpack(">BI", full_frame[:5])
            body_slice = full_frame[5 : 5 + body_len]
            decoded_str = body_slice[2 : 2 + body_slice[1]].decode("utf-8")
            tr_flags, tr_len = struct.unpack(">BI", full_frame[5 + body_len : 10 + body_len])
            tr_str = full_frame[10 + body_len : 10 + body_len + tr_len].decode("ascii").strip()

            self._send_json(
                200,
                {
                    "drill": 7,
                    "verified": True,
                    "dart_canonical_json": dart_json,
                    "x_flutter_hmac": expected_sig,
                    "grpc_frame": {
                        "header_5b_hex": grpc_header.hex(),
                        "flags": f"0x{flags:02x} (Data Frame, uncompressed)",
                        "payload_len": body_len,
                        "proto_wire_hex": body_slice.hex(),
                        "decoded_field_1": decoded_str,
                        "trailer_flags": f"0x{tr_flags:02x}",
                        "trailer": tr_str,
                    },
                },
            )
            return

        # Drill 8: iOS Swift CryptoKit AES.GCM.SealedBox.combined (nonce12 || ct || tag16) 切片验证
        if path == "/api/drill8/swift-keychain":
            slice_mode = str(body.get("slice_mode", "combined_exact"))
            plain_obj = {
                "device": "iPhone16,2",
                "keychain_service": "com.demo.ios.session",
                "status": "Swift CryptoKit AES-256-GCM 验证通过",
            }
            plain_bytes = json.dumps(plain_obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
            enc = AES.new(DRILL8_SWIFT_KEY, AES.MODE_GCM, nonce=DRILL8_SWIFT_NONCE)
            enc.update(DRILL8_SWIFT_AAD)
            ct, tag = enc.encrypt_and_digest(plain_bytes)
            combined = DRILL8_SWIFT_NONCE + ct + tag
            combined_b64 = base64.b64encode(combined).decode("ascii")

            if slice_mode == "wrong_order_bug":
                wrong_nonce = combined[-12:]
                wrong_ct = combined[:-28]
                wrong_tag = combined[-28:-12]
                try:
                    dec_bad = AES.new(DRILL8_SWIFT_KEY, AES.MODE_GCM, nonce=wrong_nonce)
                    dec_bad.update(DRILL8_SWIFT_AAD)
                    dec_bad.decrypt_and_verify(wrong_ct, wrong_tag)
                except ValueError as exc:
                    self._send_json(
                        403,
                        {
                            "drill": 8,
                            "error": "swift_sealedbox_slice_mismatch",
                            "crypto_exception": str(exc),
                            "combined_total_bytes": len(combined),
                            "wrong_slice_used": "ct[:-28] + tag[-28:-12] + nonce[-12:]",
                            "correct_swift_layout": "nonce = raw[:12] | ciphertext = raw[12:-16] | tag = raw[-16:]",
                            "tip": "Apple Swift CryptoKit `SealedBox.combined` 严格按 `nonce(12B) || ciphertext || tag(16B)` 拼接！",
                        },
                    )
                    return

            if slice_mode == "tampered_tag_bug":
                bad_tag = bytes(tag[:-1]) + bytes([tag[-1] ^ 0x01])
                try:
                    dec_t = AES.new(DRILL8_SWIFT_KEY, AES.MODE_GCM, nonce=DRILL8_SWIFT_NONCE)
                    dec_t.update(DRILL8_SWIFT_AAD)
                    dec_t.decrypt_and_verify(ct, bad_tag)
                except ValueError as exc:
                    self._send_json(
                        403,
                        {
                            "drill": 8,
                            "error": "swift_gcm_auth_tag_invalid",
                            "crypto_exception": str(exc),
                            "authentic_tag_16b_hex": tag.hex(),
                            "tampered_tag_16b_hex": bad_tag.hex(),
                            "tip": "AES-GCM 带 16 字节 AuthTag 完整性校验，任意 1 bit 被改动或 AAD 不一致都会触发 MAC check failed！",
                        },
                    )
                    return

            raw = base64.b64decode(combined_b64)
            n12, c_body, t16 = raw[:12], raw[12:-16], raw[-16:]
            dec = AES.new(DRILL8_SWIFT_KEY, AES.MODE_GCM, nonce=n12)
            dec.update(DRILL8_SWIFT_AAD)
            decrypted = json.loads(dec.decrypt_and_verify(c_body, t16).decode("utf-8"))

            self._send_json(
                200,
                {
                    "drill": 8,
                    "verified": True,
                    "combined_b64": combined_b64,
                    "layout_breakdown": {
                        "total_bytes": len(raw),
                        "nonce_0_12_hex": n12.hex(),
                        "ciphertext_12_to_minus16_len": len(c_body),
                        "tag_last_16_hex": t16.hex(),
                        "aad": DRILL8_SWIFT_AAD.decode("ascii"),
                    },
                    "decrypted_plaintext": decrypted,
                },
            )
            return

        self._send_json(404, {"error": "not_found", "path": path})


def _http_call(
    opener: urllib.request.OpenerDirector,
    method: str,
    url: str,
    headers: dict[str, str] | None = None,
    json_body: dict[str, Any] | None = None,
) -> tuple[int, str]:
    hdrs = dict(headers or {})
    data: bytes | None = None
    if json_body is not None:
        data = json.dumps(json_body, ensure_ascii=False).encode("utf-8")
        hdrs.setdefault("Content-Type", "application/json")
    elif method == "POST":
        data = b"{}"
    req = urllib.request.Request(url, method=method, headers=hdrs, data=data)
    try:
        with opener.open(req, timeout=10) as resp:
            return resp.status, resp.read().decode("utf-8")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", errors="replace")


def run_self_test() -> None:
    """自动化端到端自测：静态资源 200 + 0 外链 CDN + 8 关错误拦截 (400/403) + 8 关合法通关 (200)。"""
    server = ThreadingHTTPServer(("127.0.0.1", 0), AndroidSimHandler)
    server.quiet_logs = True  # type: ignore[attr-defined]
    port = server.server_address[1]
    base = f"http://127.0.0.1:{port}"
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()

    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        print("=" * 78)
        print("android_sim_server.py — 零真机 8 关离线安卓逆向仿真工作台自测")
        print("=" * 78)

        # 0. 静态页面与零外链 CDN 校验
        for asset in ("/", "/static/sim_app.js", "/api/health"):
            code, body = _http_call(opener, "GET", base + asset)
            assert code == 200 and len(body) > 10, f"资源 {asset} 返回 {code}"
            if asset == "/":
                assert "https://" not in body and "http://" not in body, "static/index.html 存在外部 CDN 链接！"
            if asset == "/api/health":
                assert json.loads(body)["drills"] == 8
        print("  [PASS] 静态页面与 sim_app.js -> HTTP 200 | 外部 CDN 链接数 = 0 (100% 离线)")

        # 1. Drill 1: APK 体检 + MD5 验签
        c1_t, b1_t = _http_call(opener, "GET", f"{base}/api/drill1/apk-triage")
        assert c1_t == 200 and json.loads(b1_t)["triage"]["dex_count"] == 1
        c1_bad, _ = _http_call(opener, "GET", f"{base}/api/drill1/verify-sign?page=1&ts=1700000000")
        assert c1_bad == 403
        sig1 = calc_drill1_md5("1", "1700000000")
        c1_ok, b1_ok = _http_call(opener, "GET", f"{base}/api/drill1/verify-sign?page=1&ts=1700000000", {"X-App-Md5": sig1})
        assert c1_ok == 200 and json.loads(b1_ok)["verified"] is True
        print("  [PASS] Drill 1 (APK 体检 + MD5 签名)      : 未签名 403 | 体检+验签 200")

        # 2. Drill 2: Smali 有符号 byte[] 单步仿真
        c2_bad, _ = _http_call(opener, "POST", f"{base}/api/drill2/smali-step", json_body={"text": "安卓逆向", "mode": "unsigned_bug"})
        assert c2_bad == 403
        c2_ok, b2_ok = _http_call(opener, "POST", f"{base}/api/drill2/smali-step", json_body={"text": "安卓逆向", "mode": "signed"})
        assert c2_ok == 200 and json.loads(b2_ok)["verified"] is True
        print("  [PASS] Drill 2 (Smali 寄存器+有符号 byte) : 无符号坑 403 | Java 有符号 200")

        # 3. Drill 3: Frida 算法助手 + AES-CBC + Base64.NO_WRAP
        c3_bad, _ = _http_call(opener, "POST", f"{base}/api/drill3/algo-helper", json_body={"base64_mode": "DEFAULT_WRAP"})
        assert c3_bad == 400
        c3_ok, b3_ok = _http_call(opener, "POST", f"{base}/api/drill3/algo-helper", json_body={"base64_mode": "NO_WRAP"})
        assert c3_ok == 200 and len(json.loads(b3_ok)["frida_logs"]) >= 5
        print("  [PASS] Drill 3 (Frida 算法助手+NO_WRAP)   : 含换行 400   | AES 解密+日志 200")

        # 4. Drill 4: ARM64 Native SO 寄存器 + 小端序校验
        c4_bad, _ = _http_call(opener, "POST", f"{base}/api/drill4/native-so", json_body={"uid": "u_arm64", "ts": "1700000000", "endian": "big"})
        assert c4_bad == 403
        c4_ok, b4_ok = _http_call(opener, "POST", f"{base}/api/drill4/native-so", json_body={"uid": "u_arm64", "ts": "1700000000", "endian": "little"})
        assert c4_ok == 200 and json.loads(b4_ok)["verified"] is True
        print("  [PASS] Drill 4 (ARM64 SO+Hexdump+小端序)  : 大端坑 403   | 小端校验 200")

        # 5. Drill 5: Unidbg AbstractJni 补环境消错
        c5_bad, b5_bad = _http_call(opener, "POST", f"{base}/api/drill5/unidbg-patch", json_body={"patched": ["getPackageName"]})
        assert c5_bad == 403 and "getSignatures" in b5_bad
        c5_ok, b5_ok = _http_call(opener, "POST", f"{base}/api/drill5/unidbg-patch", json_body={"patched": DRILL5_REQUIRED_CALLBACKS})
        assert c5_ok == 200 and json.loads(b5_ok)["verified"] is True
        print("  [PASS] Drill 5 (Unidbg AbstractJni 补环境): 缺回调 403   | 3 回调补全 200")

        # 6. Drill 6: Android & iOS Frida RPC 控制台
        c6_bad, _ = _http_call(opener, "GET", f"{base}/api/drill6/rpc-console?platform=ios&page=1&ts=1700000000")
        assert c6_bad == 403
        for plat in ("android", "ios"):
            c_rpc, b_rpc = _http_call(opener, "POST", f"{base}/rpc/sign", json_body={"platform": plat, "page": "1", "ts": "1700000000"})
            assert c_rpc == 200
            tok = json.loads(b_rpc)["token"]
            c6_ok, b6_ok = _http_call(
                opener,
                "GET",
                f"{base}/api/drill6/rpc-console?platform={plat}&page=1&ts=1700000000",
                {"X-Mobile-Rpc-Sign": tok},
            )
            assert c6_ok == 200 and json.loads(b6_ok)["verified"] is True
        print("  [PASS] Drill 6 (Android/iOS RPC 控制台)   : 未签名 403   | 双端 RPC 验签 200")

        # 7. Drill 7: Flutter jsonEncode + Mobile gRPC 5 字节帧头
        c7_bad1, _ = _http_call(
            opener,
            "POST",
            f"{base}/api/drill7/flutter-grpc",
            json_body={"keyword": "旗舰耳机", "json_mode": "python_default_bug", "strip_grpc_prefix": True},
        )
        assert c7_bad1 == 403
        c7_bad2, _ = _http_call(
            opener,
            "POST",
            f"{base}/api/drill7/flutter-grpc",
            json_body={"keyword": "旗舰耳机", "json_mode": "dart_compact_utf8", "strip_grpc_prefix": False},
        )
        assert c7_bad2 == 403
        c7_ok, b7_ok = _http_call(
            opener,
            "POST",
            f"{base}/api/drill7/flutter-grpc",
            json_body={"keyword": "旗舰耳机", "json_mode": "dart_compact_utf8", "strip_grpc_prefix": True},
        )
        assert c7_ok == 200 and json.loads(b7_ok)["verified"] is True
        print("  [PASS] Drill 7 (Flutter JSON + gRPC 帧头) : 转义/未剥头 403 | 紧凑+剥头 200")

        # 8. Drill 8: iOS Swift CryptoKit SealedBox.combined (nonce12||ct||tag16)
        c8_bad1, _ = _http_call(
            opener,
            "POST",
            f"{base}/api/drill8/swift-keychain",
            json_body={"slice_mode": "wrong_order_bug"},
        )
        assert c8_bad1 == 403
        c8_bad2, _ = _http_call(
            opener,
            "POST",
            f"{base}/api/drill8/swift-keychain",
            json_body={"slice_mode": "tampered_tag_bug"},
        )
        assert c8_bad2 == 403
        c8_ok, b8_ok = _http_call(
            opener,
            "POST",
            f"{base}/api/drill8/swift-keychain",
            json_body={"slice_mode": "combined_exact"},
        )
        assert c8_ok == 200 and json.loads(b8_ok)["verified"] is True
        print("  [PASS] Drill 8 (Swift CryptoKit GCM 切片) : 错切/改Tag 403  | 精确切片 200")

        print("=" * 78)
        print("离线安卓逆向仿真工作台 8/8 演练关卡全部自测通过！")
    finally:
        server.shutdown()
        server.server_close()


def main() -> None:
    parser = argparse.ArgumentParser(description="零真机 100% 离线安卓 & iOS 逆向仿真演练工作台（8 关版）")
    parser.add_argument("--host", default="127.0.0.1", help="监听地址（默认 127.0.0.1，仅限本机访问）")
    parser.add_argument("--port", type=int, default=8766, help="监听端口（默认 8766，避免与 02_js_reverse 8765 冲突）")
    parser.add_argument("--self-test", action="store_true", help="运行临时端口全自动 8 关自测后退出")
    args = parser.parse_args()

    if args.self_test:
        run_self_test()
        return

    server = ThreadingHTTPServer((args.host, args.port), AndroidSimHandler)
    print("=" * 76)
    print(f"零真机离线安卓逆向仿真工作台（8 关）已启动: http://{args.host}:{args.port}")
    print("请在浏览器打开上述地址，无需手机即可交互演练 APK/Smali/Frida/SO/Unidbg/RPC/Flutter/Swift（Ctrl+C 退出）。")
    print("=" * 76)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n已收到退出信号，正在关闭安卓仿真工作台...")
    finally:
        server.shutdown()
        server.server_close()


if __name__ == "__main__":
    main()
