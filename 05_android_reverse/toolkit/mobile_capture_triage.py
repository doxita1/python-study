"""
Charles / Reqable App 抓包一键体检、协议识别与敏感设备指纹 100% 脱敏工具（mobile_capture_triage.py）

零额外第三方依赖（100% Python 标准库），支持 3 种抓包入口：
  1. `--curl "..."`      ：直接粘贴 Charles / Reqable / Chrome 导出的 cURL 命令；
  2. `--har <file.har>`  ：直接解析 Charles / Reqable 导出的 `.har` 抓包文件（自动滤除图片/静态资源/埋点）；
  3. `--file <req.txt>`  ：自动识别 HAR JSON、cURL 文本或原始 HTTP 报文（`POST /api/... HTTP/1.1`）。

核心能力：
  - 客户端技术栈识别：自动识别 `OkHttp` / `Dalvik` / `iOS CFNetwork` / `Flutter Dart` / `ReactNative` / `Unity`；
  - 移动协议特征体检：自动检出 `Protobuf` / `gRPC-Web` / `Gzip` / `Base64.NO_WRAP` / 国密 SM / `AES-GCM` / JWT+Nonce；
  - 100% 强制脱敏：自动遮蔽全部 `Cookie`、`Authorization`、`Token`、`IMEI`、`OAID`、`Android-Id`、`IDFA`、`password`；
  - 一键生成 AI 交接卡：可直接复制喂给 `03_prompts/19_*` 模板 G1 或 `03_prompts/14_*` 加速逆向！

用法示例：
  .venv/Scripts/python.exe 05_android_reverse/toolkit/mobile_capture_triage.py --self-test
  .venv/Scripts/python.exe 05_android_reverse/toolkit/mobile_capture_triage.py --har app_session.har
  .venv/Scripts/python.exe 05_android_reverse/toolkit/mobile_capture_triage.py --curl "curl 'https://api.example.com/v1/feed?page=1' -H 'User-Agent: okhttp/4.12.0' -H 'X-App-Sign: deadbeef'"
"""

from __future__ import annotations

import argparse
import base64
import json
import re
import shlex
import sys
import tempfile
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlparse

# 静态资源后缀与常见无关埋点路径（抓包体检时自动滤除，聚焦核心业务 API）
STATIC_EXTS = {
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".webp",
    ".svg",
    ".ico",
    ".bmp",
    ".css",
    ".js",
    ".map",
    ".woff",
    ".woff2",
    ".ttf",
    ".otf",
    ".mp4",
    ".mp3",
    ".m3u8",
    ".ts",
    ".avif",
}

NOISE_PATH_KEYWORDS = (
    "/beacon",
    "/telemetry",
    "/metrics",
    "/log/report",
    "/report/log",
    "/stat/event",
    "/umeng",
    "/sensorsdata",
    "/crashreport",
    "/favicon.ico",
)

# 必须 100% 遮蔽的移动端凭证、账号与设备指纹字段名（不区分大小写）
SENSITIVE_FIELD_TAGS: list[tuple[tuple[str, ...], str]] = [
    (("cookie", "set-cookie"), "COOKIE"),
    (("authorization", "proxy-authorization"), "AUTH"),
    (("imei", "meid"), "IMEI"),
    (("oaid",), "OAID"),
    (("idfa", "idfv"), "IDFA"),
    (("android-id", "android_id", "androidid", "udid", "device-id", "device_id", "deviceid"), "DEVICE_ID"),
    (("token", "x-device-token", "access_token", "refresh_token", "session", "sid", "ticket"), "TOKEN"),
    (("password", "passwd", "pwd", "secret", "passcode"), "SECRET"),
    (("phone", "mobile", "iccid", "imsi", "mac"), "PII"),
]

# 疑似签名 / 动态校验参数与 Header 关键词
SIGNATURE_KEYWORDS = (
    "sign",
    "sig",
    "signature",
    "x-app-sign",
    "x-device-sign",
    "x-sm3-sign",
    "x-grpc-app-sign",
    "x-mobile-rpc-sign",
    "x-rn-sign",
    "x-gorgon",
    "x-khronos",
    "x-nonce",
    "nonce",
    "x-ts",
    "timestamp",
    "checksum",
    "hmac",
    "digest",
)

B64_SINGLE_LINE_RE = re.compile(r"^[A-Za-z0-9+/=_-]{16,}$")
JWT_RE = re.compile(r"^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$")
BEARER_INLINE_RE = re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]+")
KEY_VAL_SENSITIVE_RE = re.compile(
    r"(?i)\b(imei|oaid|idfa|idfv|android[_-]?id|cookie|authorization|token|access_token|refresh_token|password|passwd|sessionid)\s*([:=])\s*([^\s;&,\"'\}]+)"
)


def _match_sensitive_tag(key: str) -> str | None:
    low = key.strip().lower()
    if not low:
        return None
    for names, tag in SENSITIVE_FIELD_TAGS:
        for name in names:
            if low == name or name in low:
                return tag
    return None


def _shape_hint(val: str) -> str:
    """仅返回结构长度/类型提示，绝不回显原始凭证或设备号的任何字符。"""
    s = str(val)
    if JWT_RE.match(s):
        return f"jwt,len={len(s)}"
    if re.fullmatch(r"[0-9a-fA-F]{16,}", s):
        return f"hex,len={len(s)}"
    if "\n" in s or "\r" in s:
        return f"multiline,len={len(s)}"
    return f"len={len(s)}"


def mask_sensitive_value(key: str, value: Any) -> tuple[Any, bool]:
    """若字段属于移动端敏感凭证或设备指纹，则 100% 替换为脱敏占位符。"""
    tag = _match_sensitive_tag(key)
    if tag is not None:
        return f"<REDACTED_{tag}:{_shape_hint(str(value))}>", True
    if isinstance(value, str):
        scrubbed, changed = scrub_inline_secrets(value)
        return scrubbed, changed
    return value, False


def scrub_inline_secrets(text: str) -> tuple[str, bool]:
    """对自由文本/URL/报文中的内联 Bearer 与敏感键值对执行二次兜底脱敏。"""
    changed = False

    def _bearer_sub(_m: re.Match[str]) -> str:
        nonlocal changed
        changed = True
        return "Bearer <REDACTED_AUTH>"

    out = BEARER_INLINE_RE.sub(_bearer_sub, text)

    def _kv_sub(m: re.Match[str]) -> str:
        nonlocal changed
        k, sep, v = m.group(1), m.group(2), m.group(3)
        if v.startswith("<REDACTED_"):
            return m.group(0)
        changed = True
        tag = _match_sensitive_tag(k) or "SECRET"
        return f"{k}{sep}<REDACTED_{tag}:len={len(v)}>"

    out = KEY_VAL_SENSITIVE_RE.sub(_kv_sub, out)
    return out, changed


def _sanitize_mapping(items: dict[str, Any]) -> tuple[dict[str, Any], list[str]]:
    clean: dict[str, Any] = {}
    masked_keys: list[str] = []
    for k, v in items.items():
        if isinstance(v, dict):
            sub_clean, sub_masked = _sanitize_mapping(v)
            clean[k] = sub_clean
            masked_keys.extend(f"{k}.{mk}" for mk in sub_masked)
        elif isinstance(v, list):
            tag = _match_sensitive_tag(k)
            if tag is not None:
                clean[k] = f"<REDACTED_{tag}:list_len={len(v)}>"
                masked_keys.append(k)
            else:
                new_list = []
                for elem in v:
                    if isinstance(elem, dict):
                        sc, sm = _sanitize_mapping(elem)
                        new_list.append(sc)
                        masked_keys.extend(sm)
                    elif isinstance(elem, str):
                        se, ch = scrub_inline_secrets(elem)
                        new_list.append(se)
                        if ch:
                            masked_keys.append(k)
                    else:
                        new_list.append(elem)
                clean[k] = new_list
        else:
            mv, was_masked = mask_sensitive_value(k, v)
            clean[k] = mv
            if was_masked:
                masked_keys.append(k)
    return clean, sorted(set(masked_keys))


def _sanitize_url(raw_url: str) -> tuple[str, dict[str, str], list[str]]:
    parsed = urlparse(raw_url)
    raw_pairs = parse_qsl(parsed.query, keep_blank_values=True)
    clean_params: dict[str, str] = {}
    masked: list[str] = []
    encoded_pairs: list[str] = []
    for k, v in raw_pairs:
        mv, was_masked = mask_sensitive_value(k, v)
        clean_params[k] = str(mv)
        if was_masked:
            masked.append(f"query:{k}")
        encoded_pairs.append(f"{k}={mv}")
    base = f"{parsed.scheme}://{parsed.netloc}{parsed.path}" if parsed.scheme else parsed.path
    clean_url = f"{base}?{'&'.join(encoded_pairs)}" if encoded_pairs else base
    clean_url, extra = scrub_inline_secrets(clean_url)
    if extra:
        masked.append("url_inline")
    return clean_url, clean_params, sorted(set(masked))


def _sanitize_body(raw_body: str, content_type: str) -> tuple[str, list[str], dict[str, Any]]:
    if not raw_body:
        return "", [], {}
    ct = content_type.lower()
    masked: list[str] = []
    body_params: dict[str, Any] = {}

    if "json" in ct or raw_body.lstrip().startswith(("{", "[")):
        try:
            obj = json.loads(raw_body)
            if isinstance(obj, dict):
                clean_obj, masked = _sanitize_mapping(obj)
                body_params = clean_obj
                return json.dumps(clean_obj, ensure_ascii=False), [f"body:{m}" for m in masked], body_params
        except json.JSONDecodeError:
            pass

    if "x-www-form-urlencoded" in ct or ("=" in raw_body and "&" in raw_body and "\n" not in raw_body):
        pairs = parse_qsl(raw_body, keep_blank_values=True)
        if pairs:
            clean_form: dict[str, str] = {}
            out_parts: list[str] = []
            for k, v in pairs:
                mv, was_masked = mask_sensitive_value(k, v)
                clean_form[k] = str(mv)
                if was_masked:
                    masked.append(f"form:{k}")
                out_parts.append(f"{k}={mv}")
            return "&".join(out_parts), sorted(set(masked)), clean_form

    scrubbed, changed = scrub_inline_secrets(raw_body)
    if changed:
        masked.append("body_inline")
    preview = scrubbed if len(scrubbed) <= 180 else scrubbed[:180] + f"...(len={len(scrubbed)})"
    return preview, sorted(set(masked)), body_params


def _is_noise_request(url: str, mime_type: str = "") -> tuple[bool, str]:
    parsed = urlparse(url)
    path_low = parsed.path.lower()
    for ext in STATIC_EXTS:
        if path_low.endswith(ext):
            return True, f"static_ext({ext})"
    for kw in NOISE_PATH_KEYWORDS:
        if kw in path_low:
            return True, f"telemetry({kw})"
    mime_low = mime_type.lower()
    if any(mime_low.startswith(p) for p in ("image/", "font/", "audio/", "video/", "text/css")):
        return True, f"static_mime({mime_low})"
    return False, ""


def _detect_client_stack(headers: dict[str, str]) -> list[str]:
    low_map = {k.lower(): str(v) for k, v in headers.items()}
    ua = low_map.get("user-agent", "")
    ua_low = ua.lower()
    stacks: list[str] = []

    if "okhttp" in ua_low or any("okhttp" in k for k in low_map):
        stacks.append("Android OkHttp")
    if "dalvik/" in ua_low or "android" in ua_low:
        stacks.append("Android Dalvik/JVM")
    if "cfnetwork" in ua_low or "darwin/" in ua_low or "ios" in ua_low:
        stacks.append("iOS CFNetwork/Darwin")
    if "dart/" in ua_low or "flutter" in ua_low or "x-flutter" in low_map:
        stacks.append("Flutter (Dart/Dio)")
    if "reactnative" in ua_low or "hermes" in ua_low or "x-rn-sign" in low_map:
        stacks.append("React Native")
    if "unityplayer" in ua_low or "x-unity-version" in low_map:
        stacks.append("Unity Client")

    return stacks or ["Unknown/Generic HTTP Client"]


def _detect_protocol_traits(
    headers: dict[str, str],
    query_params: dict[str, str],
    body_text: str,
    response_mime: str = "",
) -> tuple[list[str], list[str]]:
    low_hdr = {k.lower(): str(v) for k, v in headers.items()}
    ct = (low_hdr.get("content-type", "") + " " + response_mime).lower()
    traits: list[str] = []
    suspect_signs: list[str] = []

    if "grpc-web" in ct or "application/grpc" in ct or any("grpc" in k for k in low_hdr):
        traits.append("Mobile gRPC / gRPC-Web (5 字节帧头 + Trailer)")
    if "protobuf" in ct or "x-protobuf" in ct:
        traits.append("Protobuf 二进制 Wire 编码")
    if "gzip" in low_hdr.get("content-encoding", "").lower() or "gzip" in low_hdr.get("accept-encoding", "").lower():
        traits.append("Gzip 压缩传输 (注意压缩与加签先后顺序)")

    for k, v in headers.items():
        kl = k.lower()
        if any(sk in kl for sk in SIGNATURE_KEYWORDS):
            suspect_signs.append(f"header:{k}")
        if not str(v).startswith("<REDACTED_") and B64_SINGLE_LINE_RE.match(str(v).strip()):
            if "\n" not in str(v) and any(tag in kl for tag in ("sign", "cipher", "payload", "box", "data", "enc")):
                if "Base64.NO_WRAP 单行密文/签名" not in traits:
                    traits.append("Base64.NO_WRAP 单行密文/签名")
        if any(gm in kl for gm in ("sm2", "sm3", "sm4")):
            if "国密算法特征 (SM2/SM3/SM4)" not in traits:
                traits.append("国密算法特征 (SM2/SM3/SM4)")
        if any(sw in kl for sw in ("swift", "cryptokit", "sealedbox", "gcm")):
            if "AES-GCM / Swift CryptoKit 密文盒" not in traits:
                traits.append("AES-GCM / Swift CryptoKit 密文盒")

    for k in query_params:
        kl = k.lower()
        if any(sk in kl for sk in SIGNATURE_KEYWORDS):
            suspect_signs.append(f"query:{k}")

    if "x-nonce" in low_hdr or "nonce" in query_params or "authorization" in low_hdr:
        traits.append("认证/防重放链路 (JWT / CookieJar / Nonce)")

    if body_text and B64_SINGLE_LINE_RE.match(body_text.strip()) and "\n" not in body_text:
        if "Base64.NO_WRAP 单行密文/签名" not in traits:
            traits.append("Base64.NO_WRAP 单行密文/签名")

    return sorted(set(traits)), sorted(set(suspect_signs))


def _recommend_resources(stacks: list[str], traits: list[str], suspect_signs: list[str]) -> dict[str, list[str]]:
    labs: list[str] = []
    prompts: list[str] = [
        "03_prompts/19_安卓与iOS全栈30关毕业提示词总典_抓包体检与跨平台与SDK.md (模板 G1: 抓包体检转逆向方案)",
    ]
    joined = " ".join(stacks + traits + suspect_signs).lower()

    if "flutter" in joined or "dart" in joined:
        labs.append("05_android_reverse/cases/A21_android_flutter_dart_and_native_http_lab/")
        prompts.append("03_prompts/18_安卓与iOS进阶专题_Flutter_MultiDex_Swift与仿真台提示词.md (模板 M2: Flutter/Dio)")
    if "grpc" in joined:
        labs.append("05_android_reverse/cases/A22_android_grpc_and_http2_mobile_api_lab/")
        prompts.append("03_prompts/18_安卓与iOS进阶专题_Flutter_MultiDex_Swift与仿真台提示词.md (模板 M3: gRPC 5字节帧头)")
    if "protobuf" in joined or "gzip" in joined:
        labs.append("05_android_reverse/cases/A16_android_okhttp_gzip_and_protobuf_wire_lab/")
    if "ios" in joined or "cfnetwork" in joined or "swift" in joined:
        labs.append("05_android_reverse/cases/A14_ios_frida_objc_rpc_and_swift_sign_lab/")
        labs.append("05_android_reverse/cases/A26_ios_swift_crypto_and_ecdh_keychain_lab/")
        prompts.append("03_prompts/18_安卓与iOS进阶专题_Flutter_MultiDex_Swift与仿真台提示词.md (模板 M6: Swift CryptoKit)")
    if "react native" in joined or "x-rn-sign" in joined:
        labs.append("05_android_reverse/cases/A27_android_react_native_hermes_and_jsbundle_lab/")
        prompts.append("03_prompts/19_安卓与iOS全栈30关毕业提示词总典_抓包体检与跨平台与SDK.md (模板 G2: RN/Hermes)")
    if "unity" in joined:
        labs.append("05_android_reverse/cases/A28_android_unity_il2cpp_metadata_study_lab/")
        prompts.append("03_prompts/19_安卓与iOS全栈30关毕业提示词总典_抓包体检与跨平台与SDK.md (模板 G3: Unity 公开协议)")
    if "国密" in joined or "sm3" in joined or "sm4" in joined or "sm2" in joined:
        labs.append("05_android_reverse/cases/A9_android_guomi_sm2_sm4_gov_app_lab/")
    if "okhttp" in joined:
        labs.append("05_android_reverse/cases/A2_java_hmac_okhttp_interceptor_lab/")
    if "nonce" in joined or "jwt" in joined or "防重放" in joined:
        labs.append("05_android_reverse/cases/A29_android_retrofit_okhttp_cookie_and_refresh_lab/")
        prompts.append("03_prompts/19_安卓与iOS全栈30关毕业提示词总典_抓包体检与跨平台与SDK.md (模板 G4: CookieJar/JWT/Nonce)")
    if not labs:
        labs.append("05_android_reverse/cases/A1_apk_triage_and_jadx_static_lab/")
        prompts.append("03_prompts/14_安卓逆向专项AI提示词库.md (模板 T1–T3)")

    # 去重并保序
    return {
        "labs": list(dict.fromkeys(labs)),
        "prompts": list(dict.fromkeys(prompts)),
    }


def _parse_curl(curl_text: str) -> list[dict[str, Any]]:
    normalized = re.sub(r"\\\r?\n", " ", curl_text.strip())
    normalized = re.sub(r"\^\r?\n", " ", normalized)
    tokens = shlex.split(normalized)
    if tokens and tokens[0].lower() in ("curl", "curl.exe"):
        tokens = tokens[1:]

    method = ""
    url = ""
    headers: dict[str, str] = {}
    body_parts: list[str] = []
    i = 0
    while i < len(tokens):
        tok = tokens[i]
        if tok in ("-X", "--request") and i + 1 < len(tokens):
            method = tokens[i + 1].upper()
            i += 2
        elif tok in ("-H", "--header") and i + 1 < len(tokens):
            raw_h = tokens[i + 1]
            if ":" in raw_h:
                k, v = raw_h.split(":", 1)
                headers[k.strip()] = v.strip()
            i += 2
        elif tok in ("-b", "--cookie") and i + 1 < len(tokens):
            headers["Cookie"] = tokens[i + 1]
            i += 2
        elif tok in ("-A", "--user-agent") and i + 1 < len(tokens):
            headers["User-Agent"] = tokens[i + 1]
            i += 2
        elif tok in ("-d", "--data", "--data-raw", "--data-binary", "--data-urlencode") and i + 1 < len(tokens):
            body_parts.append(tokens[i + 1])
            i += 2
        elif tok.startswith(("http://", "https://")) and not url:
            url = tok
            i += 1
        else:
            i += 1

    body = "&".join(body_parts)
    if not method:
        method = "POST" if body else "GET"
    return [{"method": method, "url": url, "headers": headers, "body": body, "status": 0, "response_mime": ""}]


def _parse_raw_http(raw_text: str) -> list[dict[str, Any]]:
    text = raw_text.replace("\r\n", "\n").strip()
    head_part, _, body_part = text.partition("\n\n")
    lines = [ln for ln in head_part.splitlines() if ln.strip()]
    if not lines:
        return []
    first_parts = lines[0].split()
    method = first_parts[0].upper() if first_parts else "GET"
    target = first_parts[1] if len(first_parts) >= 2 else "/"
    headers: dict[str, str] = {}
    for ln in lines[1:]:
        if ":" in ln:
            k, v = ln.split(":", 1)
            headers[k.strip()] = v.strip()
    host = headers.get("Host") or headers.get("host") or "api.example.com"
    url = target if target.startswith(("http://", "https://")) else f"https://{host}{target}"
    return [{"method": method, "url": url, "headers": headers, "body": body_part, "status": 0, "response_mime": ""}]


def _parse_har(har_obj: dict[str, Any]) -> list[dict[str, Any]]:
    entries = (har_obj.get("log") or {}).get("entries") or []
    records: list[dict[str, Any]] = []
    for entry in entries:
        req = entry.get("request") or {}
        resp = entry.get("response") or {}
        headers: dict[str, str] = {}
        for h in req.get("headers") or []:
            name = str(h.get("name", "")).strip()
            if name:
                headers[name] = str(h.get("value", ""))
        post_data = req.get("postData") or {}
        body = str(post_data.get("text") or "")
        if not body and post_data.get("params"):
            body = "&".join(f"{p.get('name', '')}={p.get('value', '')}" for p in post_data["params"])
        content_mime = str((resp.get("content") or {}).get("mimeType") or "")
        records.append(
            {
                "method": str(req.get("method", "GET")).upper(),
                "url": str(req.get("url", "")),
                "headers": headers,
                "body": body,
                "status": int(resp.get("status", 0) or 0),
                "response_mime": content_mime,
            }
        )
    return records


def analyze_mobile_capture(source: str | dict[str, Any], source_type: str = "auto") -> dict[str, Any]:
    """
    分析 Charles / Reqable 导出的 HAR、cURL 或原始 HTTP 抓包文本，返回 100% 脱敏后的结构化体检报告。
    """
    detected_type = source_type
    raw_records: list[dict[str, Any]] = []

    if isinstance(source, dict):
        detected_type = "har"
        raw_records = _parse_har(source)
    else:
        text = source.strip()
        if source_type == "auto":
            if text.startswith("{"):
                detected_type = "har"
            elif text.lower().startswith("curl"):
                detected_type = "curl"
            else:
                detected_type = "http"
        if detected_type == "har":
            raw_records = _parse_har(json.loads(text))
        elif detected_type == "curl":
            raw_records = _parse_curl(text)
        else:
            raw_records = _parse_raw_http(text)

    kept_apis: list[dict[str, Any]] = []
    filtered_noise: list[dict[str, str]] = []
    all_stacks: list[str] = []
    all_traits: list[str] = []
    all_signs: list[str] = []
    total_masked_fields = 0

    for rec in raw_records:
        url = rec.get("url", "")
        is_noise, reason = _is_noise_request(url, rec.get("response_mime", ""))
        if is_noise:
            safe_url, _, _ = _sanitize_url(url)
            filtered_noise.append({"url": safe_url, "reason": reason})
            continue

        raw_headers: dict[str, str] = rec.get("headers") or {}
        clean_headers, masked_hdr = _sanitize_mapping(raw_headers)
        clean_url, clean_query, masked_url = _sanitize_url(url)
        ct = next((str(v) for k, v in raw_headers.items() if k.lower() == "content-type"), "")
        clean_body, masked_body, _ = _sanitize_body(str(rec.get("body") or ""), ct)

        stacks = _detect_client_stack(raw_headers)
        traits, signs = _detect_protocol_traits(clean_headers, clean_query, clean_body, rec.get("response_mime", ""))
        masked_list = sorted(set(masked_hdr + masked_url + masked_body))
        total_masked_fields += len(masked_list)

        all_stacks.extend(stacks)
        all_traits.extend(traits)
        all_signs.extend(signs)

        kept_apis.append(
            {
                "method": rec.get("method", "GET"),
                "url": clean_url,
                "status": rec.get("status", 0),
                "client_stacks": stacks,
                "protocol_traits": traits,
                "suspect_sign_fields": signs,
                "masked_fields": masked_list,
                "sanitized_headers": clean_headers,
                "sanitized_query": clean_query,
                "sanitized_body_preview": clean_body,
            }
        )

    uniq_stacks = list(dict.fromkeys(all_stacks))
    uniq_traits = list(dict.fromkeys(all_traits))
    uniq_signs = list(dict.fromkeys(all_signs))
    recs = _recommend_resources(uniq_stacks, uniq_traits, uniq_signs)

    return {
        "source_type": detected_type,
        "total_entries": len(raw_records),
        "business_api_count": len(kept_apis),
        "filtered_noise_count": len(filtered_noise),
        "total_masked_fields": total_masked_fields,
        "detected_client_stacks": uniq_stacks,
        "detected_protocol_traits": uniq_traits,
        "suspect_signature_fields": uniq_signs,
        "business_apis": kept_apis,
        "filtered_noise": filtered_noise,
        "recommended_labs": recs["labs"],
        "recommended_prompts": recs["prompts"],
    }


def format_mobile_handoff(report: dict[str, Any]) -> str:
    """将脱敏体检报告格式化为可直接复制给 AI（03_prompts/19_* 模板 G1）的移动端逆向交接卡。"""
    lines = [
        "==============================================================================",
        "Android / iOS 抓包脱敏体检与 AI 逆向交接卡（mobile_capture_triage.py）",
        "==============================================================================",
        f"输入类型        : {report['source_type']}",
        f"抓包条目汇总    : 总计 {report['total_entries']} 条 | 核心业务 API {report['business_api_count']} 条 | 已自动滤除静态/埋点 {report['filtered_noise_count']} 条",
        f"隐私与凭证脱敏  : 共强制遮蔽 {report['total_masked_fields']} 处敏感字段（Cookie/Auth/IMEI/OAID/IDFA/Token 等已 100% 清除）",
        f"识别客户端栈    : {', '.join(report['detected_client_stacks']) or '未识别'}",
        f"移动协议特征    : {', '.join(report['detected_protocol_traits']) or '常规 HTTP/JSON'}",
        f"疑似签名/防重放 : {', '.join(report['suspect_signature_fields']) or '暂未发现明显签名参数（建议优先检查公开接口！）'}",
        "------------------------------------------------------------------------------",
        "[脱敏后的核心业务 API 快照]",
    ]
    for idx, api in enumerate(report["business_apis"], 1):
        lines.append(f"  #{idx} [{api['method']}] {api['url']} (stacks={', '.join(api['client_stacks'])})")
        if api["suspect_sign_fields"]:
            lines.append(f"      疑似签名位: {', '.join(api['suspect_sign_fields'])}")
        if api["protocol_traits"]:
            lines.append(f"      协议特征  : {', '.join(api['protocol_traits'])}")
        if api["masked_fields"]:
            lines.append(f"      已脱敏字段: {', '.join(api['masked_fields'])}")
        if api["sanitized_body_preview"]:
            lines.append(f"      请求体摘要: {api['sanitized_body_preview']}")

    lines.append("------------------------------------------------------------------------------")
    lines.append("[推荐对标本地离线实验（先跑通本地案例再动目标 App）]")
    for lab in report["recommended_labs"]:
        lines.append(f"  - {lab}")
    lines.append("[推荐直接套用的 AI 提示词手册]")
    for pr in report["recommended_prompts"]:
        lines.append(f"  - {pr}")
    lines.append("==============================================================================")
    return "\n".join(lines)


def run_self_test() -> None:
    """端到端自测：校验移动 cURL 与合成 8 条目 Charles/Reqable HAR，严格断言 0 原始敏感信息泄露！"""
    print("=" * 78)
    print("mobile_capture_triage.py — Charles/Reqable App 抓包体检与脱敏自测")
    print("=" * 78)

    # 故意构造一批「合成敏感标记」，测试结束前逐一断言绝不出现在输出 JSON 或交接卡中
    fake_secrets = [
        "861234567890123",  # IMEI
        "oaid-dead-beef-9988-7766",  # OAID
        "IDFA-1122-3344-5566-AABB",  # IDFA
        "session_secret_cookie_9999",  # Cookie
        "eyJhbGciOiJIUzI1NiJ9.eyJ1aWQiOjQyfQ.REAL_SIG_SECRET",  # Bearer JWT
        "android_id_aabbccdd11223344",  # Android-Id
        "dev_tok_xyz_secret_7788",  # X-Device-Token
    ]

    # 1. 移动端 OkHttp cURL 体检与脱敏
    sample_curl = (
        "curl 'https://api.shop-demo.example/v2/goods?page=1&oaid=oaid-dead-beef-9988-7766' "
        "-H 'User-Agent: okhttp/4.12.0 Dalvik/2.1.0 (Linux; U; Android 14)' "
        "-H 'Cookie: sid=session_secret_cookie_9999; theme=dark' "
        "-H 'Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJ1aWQiOjQyfQ.REAL_SIG_SECRET' "
        "-H 'X-Device-IMEI: 861234567890123' "
        "-H 'X-Android-Id: android_id_aabbccdd11223344' "
        "-H 'X-Device-Token: dev_tok_xyz_secret_7788' "
        "-H 'X-App-Sign: 8f9e7d6c5b4a3210fedcba9876543210' "
        "-H 'X-Nonce: n_2026_001' "
        "-H 'Content-Type: application/json' "
        "--data-raw '{\"keyword\":\"耳机\",\"imei\":\"861234567890123\"}'"
    )
    rep_curl = analyze_mobile_capture(sample_curl, source_type="curl")
    card_curl = format_mobile_handoff(rep_curl)
    json_curl = json.dumps(rep_curl, ensure_ascii=False)
    assert rep_curl["business_api_count"] == 1
    assert "Android OkHttp" in rep_curl["detected_client_stacks"]
    assert "header:X-App-Sign" in rep_curl["suspect_signature_fields"]
    for sec in fake_secrets:
        assert sec not in json_curl and sec not in card_curl, f"cURL 脱敏失败，泄露敏感值: {sec}"
    print(
        f"  [PASS] Mobile cURL 体检   -> stacks={rep_curl['detected_client_stacks']} | "
        f"masked={rep_curl['total_masked_fields']} | 0 原始凭证/IMEI/OAID 泄露"
    )

    # 2. 合成 8 条目 Charles/Reqable HAR（静态图/CSS/埋点 + iOS CFNetwork + Flutter Dart + Protobuf/Gzip + gRPC）
    sample_b64 = base64.b64encode(b"android_no_wrap_cipher_demo_2026").decode("ascii")
    har_doc = {
        "log": {
            "version": "1.2",
            "creator": {"name": "Reqable-Mock", "version": "2.0"},
            "entries": [
                # 1-4: 静态资源与埋点噪音（必须自动滤除）
                {"request": {"method": "GET", "url": "https://cdn.example.com/banner.webp", "headers": []}, "response": {"status": 200, "content": {"mimeType": "image/webp"}}},
                {"request": {"method": "GET", "url": "https://cdn.example.com/app.css", "headers": []}, "response": {"status": 200, "content": {"mimeType": "text/css"}}},
                {"request": {"method": "POST", "url": "https://log.example.com/telemetry/report", "headers": []}, "response": {"status": 204, "content": {"mimeType": "application/json"}}},
                {"request": {"method": "GET", "url": "https://cdn.example.com/fonts/main.woff2", "headers": []}, "response": {"status": 200, "content": {"mimeType": "font/woff2"}}},
                # 5: iOS CFNetwork + IDFA + Swift CryptoKit
                {
                    "request": {
                        "method": "POST",
                        "url": "https://api.ios-demo.example/v1/profile?idfa=IDFA-1122-3344-5566-AABB",
                        "headers": [
                            {"name": "User-Agent", "value": "ShopApp/5.1 CFNetwork/1498.700.2 Darwin/23.6.0"},
                            {"name": "X-Swift-Box", "value": sample_b64},
                            {"name": "Cookie", "value": "auth=session_secret_cookie_9999"},
                        ],
                        "postData": {"mimeType": "application/json", "text": "{\"idfa\":\"IDFA-1122-3344-5566-AABB\"}"},
                    },
                    "response": {"status": 200, "content": {"mimeType": "application/json"}},
                },
                # 6: Flutter Dart + gRPC-Web
                {
                    "request": {
                        "method": "POST",
                        "url": "https://grpc.flutter-demo.example/mobile.v1.FeedService/List",
                        "headers": [
                            {"name": "User-Agent", "value": "Dart/3.5 (dart:io)"},
                            {"name": "Content-Type", "value": "application/grpc-web+proto"},
                            {"name": "X-Grpc-App-Sign", "value": "0123456789abcdef0123456789abcdef"},
                        ],
                        "postData": {"mimeType": "application/grpc-web+proto", "text": sample_b64},
                    },
                    "response": {"status": 200, "content": {"mimeType": "application/grpc-web+proto"}},
                },
                # 7: Android OkHttp + Protobuf + Gzip
                {
                    "request": {
                        "method": "POST",
                        "url": "https://api.android-demo.example/v3/feed",
                        "headers": [
                            {"name": "User-Agent", "value": "okhttp/4.12.0"},
                            {"name": "Content-Type", "value": "application/x-protobuf"},
                            {"name": "Content-Encoding", "value": "gzip"},
                            {"name": "X-Sm3-Sign", "value": "abcdef0123456789abcdef0123456789"},
                            {"name": "Authorization", "value": "Bearer eyJhbGciOiJIUzI1NiJ9.eyJ1aWQiOjQyfQ.REAL_SIG_SECRET"},
                        ],
                    },
                    "response": {"status": 200, "content": {"mimeType": "application/x-protobuf"}},
                },
                # 8: React Native 客户端
                {
                    "request": {
                        "method": "GET",
                        "url": "https://api.rn-demo.example/v1/items?page=1&sign=abc123456789",
                        "headers": [
                            {"name": "User-Agent", "value": "ReactNative/0.74 Hermes Android"},
                            {"name": "X-Rn-Sign", "value": "fedcba9876543210fedcba9876543210"},
                            {"name": "X-Device-OAID", "value": "oaid-dead-beef-9988-7766"},
                        ],
                    },
                    "response": {"status": 200, "content": {"mimeType": "application/json"}},
                },
            ],
        }
    }

    with tempfile.TemporaryDirectory() as tmp:
        har_path = Path(tmp) / "charles_mobile_session.har"
        har_path.write_text(json.dumps(har_doc, ensure_ascii=False), encoding="utf-8")
        rep_har = analyze_mobile_capture(har_path.read_text(encoding="utf-8"), source_type="har")

    card_har = format_mobile_handoff(rep_har)
    json_har = json.dumps(rep_har, ensure_ascii=False)
    assert rep_har["total_entries"] == 8
    assert rep_har["filtered_noise_count"] == 4, f"噪音过滤数量不符: {rep_har['filtered_noise_count']}"
    assert rep_har["business_api_count"] == 4, f"核心业务 API 数量不符: {rep_har['business_api_count']}"
    for expect_stack in ("iOS CFNetwork/Darwin", "Flutter (Dart/Dio)", "Android OkHttp", "React Native"):
        assert expect_stack in rep_har["detected_client_stacks"], f"未识别客户端栈: {expect_stack}"
    for sec in fake_secrets:
        assert sec not in json_har and sec not in card_har, f"HAR 脱敏失败，泄露敏感值: {sec}"
    assert "03_prompts/19_" in card_har
    print(
        f"  [PASS] 8 条目 HAR 体检    -> 滤除噪音 4 条 / 保留核心 API 4 条 | "
        f"识别 4 类端栈 | masked={rep_har['total_masked_fields']} | 0 敏感泄露"
    )
    print("=" * 78)
    print("mobile_capture_triage.py 全部自测通过！（0 原始 IMEI/OAID/IDFA/Cookie/Bearer 泄露）")


def main() -> None:
    parser = argparse.ArgumentParser(description="Charles / Reqable App 抓包体检与敏感设备号 100% 脱敏 CLI")
    parser.add_argument("--curl", help="直接传入 Charles/Reqable 复制的 cURL 命令字符串")
    parser.add_argument("--har", help="传入 Charles/Reqable 导出的 .har 文件路径")
    parser.add_argument("--file", help="传入抓包文本文件（自动识别 HAR JSON / cURL / 原始 HTTP 报文）")
    parser.add_argument("--json", action="store_true", help="输出 100% 脱敏后的结构化 JSON 报告")
    parser.add_argument("--self-test", action="store_true", help="运行内置移动 cURL + 8 条目 HAR 自测与脱敏断言")
    args = parser.parse_args()

    if args.self_test:
        run_self_test()
        return

    report: dict[str, Any]
    if args.curl:
        report = analyze_mobile_capture(args.curl, source_type="curl")
    elif args.har:
        p = Path(args.har)
        if not p.exists():
            print(f"[错误] 找不到 HAR 文件: {p}", file=sys.stderr)
            sys.exit(2)
        report = analyze_mobile_capture(p.read_text(encoding="utf-8"), source_type="har")
    elif args.file:
        p = Path(args.file)
        if not p.exists():
            print(f"[错误] 找不到输入文件: {p}", file=sys.stderr)
            sys.exit(2)
        report = analyze_mobile_capture(p.read_text(encoding="utf-8"), source_type="auto")
    else:
        parser.print_help()
        return

    if args.json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        print(format_mobile_handoff(report))


if __name__ == "__main__":
    main()
