"""
Chrome 整站抓包一键分析器：HAR 过滤 + 100% 凭证脱敏 + 加密指纹体检 + 链路追踪（har_analyzer.py）

适用场景（10 秒从 100 条杂乱抓包里筛出真正需要逆向的 3~5 条核心接口）：
  1. 在 Chrome DevTools -> Network 右键任意请求 -> Save all as HAR with content -> 保存为临时 `site.har`；
  2. 运行本工具：
       .venv/Scripts/python.exe 02_js_reverse/toolkit/har_analyzer.py --har site.har
  3. 自动过滤图片/CSS/字体/埋点噪音、100% 脱敏 Cookie/Bearer/ApiKey/Password、
     自动识别 HttpOnly Cookie 分诊、串联 `/init -> /list` 多步依赖链、探测 `.js.map` SourceMap 线索，
     并调用 `toolkit/crypto_identifier.py` 扫描所有疑似加密字段与密文响应，输出可直接贴给 AI 的脱敏报告！

其他用法：
  .venv/Scripts/python.exe 02_js_reverse/toolkit/har_analyzer.py --har site.har --json
  .venv/Scripts/python.exe 02_js_reverse/toolkit/har_analyzer.py --har site.har --include-static
  .venv/Scripts/python.exe 02_js_reverse/toolkit/har_analyzer.py --self-test

Python 导入调用：
  from toolkit.har_analyzer import analyze_har, format_har_report
  report = analyze_har(har_dict)
  print(format_har_report(report))
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import tempfile
import urllib.parse
from pathlib import Path
from typing import Any

MODULE_ROOT = Path(__file__).resolve().parent.parent
if str(MODULE_ROOT) not in sys.path:
    sys.path.insert(0, str(MODULE_ROOT))

from toolkit.crypto_identifier import identify_sample  # noqa: E402

# ---------------------------------------------------------------------------
# 过滤规则与安全脱敏规则
# ---------------------------------------------------------------------------

STATIC_EXTENSIONS = {
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".svg",
    ".webp",
    ".avif",
    ".bmp",
    ".ico",
    ".css",
    ".less",
    ".scss",
    ".woff",
    ".woff2",
    ".ttf",
    ".otf",
    ".eot",
    ".mp4",
    ".webm",
    ".mp3",
    ".wav",
    ".ogg",
    ".pdf",
    ".map",
}

JS_EXTENSIONS = {".js", ".mjs", ".cjs"}

ANALYTICS_HOST_KEYWORDS = (
    "google-analytics",
    "googletagmanager",
    "hm.baidu.com",
    "cnzz.com",
    "sentry.io",
    "doubleclick.net",
    "mixpanel.com",
    "amplitude.com",
    "clarity.ms",
    "hotjar.com",
    "datadoghq.com",
)

ANALYTICS_PATH_RE = re.compile(
    r"(^|/)(collect|beacon|telemetry|track|tracking|metrics|analytics|pixel|report-log|__webpack_hmr)(/|$|\.)",
    re.IGNORECASE,
)

SOURCEMAP_COMMENT_RE = re.compile(r"//[#@]\s*sourceMappingURL=([^\s'\"`]+)")

# 浏览器样板请求头（不做加密指纹噪音提示）
BOILERPLATE_HEADERS = {
    "accept",
    "accept-encoding",
    "accept-language",
    "cache-control",
    "connection",
    "content-length",
    "content-type",
    "dnt",
    "host",
    "origin",
    "pragma",
    "priority",
    "referer",
    "sec-ch-ua",
    "sec-ch-ua-mobile",
    "sec-ch-ua-platform",
    "sec-fetch-dest",
    "sec-fetch-mode",
    "sec-fetch-site",
    "sec-fetch-user",
    "upgrade-insecure-requests",
    "user-agent",
    ":authority",
    ":method",
    ":path",
    ":scheme",
}

# 100% 强制脱敏的敏感 Header 关键词（绝不向终端/AI 暴露原始凭证）
SENSITIVE_HEADER_RE = re.compile(
    r"(cookie|authorization|api[-_]?key|session|sessid|secret|passw|credential|auth[-_]?token|access[-_]?token|refresh[-_]?token|id[-_]?token|^token$|^x-auth|^x-token$)",
    re.IGNORECASE,
)

# 100% 强制脱敏的敏感 Query / JSON 字段关键词
SENSITIVE_FIELD_RE = re.compile(
    r"(cookie|session|sessid|jsessionid|access_token|refresh_token|id_token|api[-_]?key|secret|passw|pwd|authorization|bearer|credential|^token$)",
    re.IGNORECASE,
)

# 疑似签名/加密参数键名
SUSPECT_KEY_RE = re.compile(
    r"(sign|signature|token|encrypt|cipher|ciphertext|param|data|key|hash|nonce|uuid|digest|mac|payload|md5|sha|sm2|sm3|sm4|aes|rsa|enc|cursor|verify|challenge|verifier)",
    re.IGNORECASE,
)

# 前置初始化/鉴权/公钥/时间同步端点识别
PREREQ_PATH_RE = re.compile(
    r"(^|/)(init|session[-_]?init|handshake|bootstrap|config|pubkey|public[-_]?key|cert|server[-_]?time|timestamp|time|oauth|authorize|token|nonce|challenge|seed|key[-_]?exchange)(/|$)",
    re.IGNORECASE,
)

# 兜底纯文本凭据脱敏
RAW_BEARER_RE = re.compile(r"\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{6,}", re.IGNORECASE)


def _redact_len(value: str) -> str:
    return f"<REDACTED:len={len(value)}>"


def _mask_cookie_header(raw_cookie: str) -> tuple[str, list[str]]:
    """保留 Cookie 键名与长度，100% 遮蔽真实值。"""
    names: list[str] = []
    masked_parts: list[str] = []
    for part in raw_cookie.split(";"):
        chunk = part.strip()
        if not chunk:
            continue
        if "=" in chunk:
            k, v = chunk.split("=", 1)
            k_clean = k.strip()
            names.append(k_clean)
            masked_parts.append(f"{k_clean}={_redact_len(v.strip())}")
        else:
            names.append(chunk)
            masked_parts.append(f"{chunk}=<REDACTED>")
    return "; ".join(masked_parts), names


def _parse_set_cookie(raw_header: str, url: str) -> dict[str, Any]:
    """解析单个 Set-Cookie，自动分诊 HttpOnly vs JS 可读写，并 100% 脱敏 Cookie 值。"""
    parts = [p.strip() for p in raw_header.split(";") if p.strip()]
    name = "<unknown>"
    val_len = 0
    if parts and "=" in parts[0]:
        k, v = parts[0].split("=", 1)
        name = k.strip()
        val_len = len(v.strip())
    elif parts:
        name = parts[0]

    attrs_lower = {p.lower() for p in parts[1:]}
    http_only = "httponly" in attrs_lower
    secure = "secure" in attrs_lower
    same_site = ""
    for p in parts[1:]:
        if p.lower().startswith("samesite="):
            same_site = p.split("=", 1)[1].strip()
            break

    verdict = (
        "HttpOnly 服务端下发（免逆向 JS，维持会话/登录态即可自动携带）"
        if http_only
        else "非 HttpOnly（JS 可读写；若值随请求动态变化，需排查 document.cookie 写入栈）"
    )
    return {
        "url": url,
        "name": name,
        "http_only": http_only,
        "secure": secure,
        "same_site": same_site or "-",
        "masked_value": f"<REDACTED:len={val_len}>",
        "verdict": verdict,
    }


def _mask_header_value(name: str, value: str) -> tuple[str, bool]:
    """按 Header 名称决定是否强制脱敏；返回 (safe_value, was_redacted)。"""
    low = name.strip().lower()
    if low == "cookie":
        masked, _ = _mask_cookie_header(value)
        return masked, True
    if low == "set-cookie":
        info = _parse_set_cookie(value, "")
        flags = ["HttpOnly"] if info["http_only"] else []
        if info["secure"]:
            flags.append("Secure")
        if info["same_site"] != "-":
            flags.append(f"SameSite={info['same_site']}")
        flag_str = ("; " + "; ".join(flags)) if flags else ""
        return f"{info['name']}={info['masked_value']}{flag_str}", True
    if low == "authorization":
        m = re.match(r"^\s*([A-Za-z]+)\s+(.+)$", value)
        if m:
            scheme, secret = m.group(1), m.group(2).strip()
            return f"{scheme} {_redact_len(secret)}", True
        return _redact_len(value), True
    if SENSITIVE_HEADER_RE.search(low):
        return _redact_len(value), True
    cleaned = RAW_BEARER_RE.sub(lambda m: f"{m.group(1)} <REDACTED>", value)
    return cleaned, cleaned != value


def _sanitize_json_obj(obj: Any, depth: int = 0) -> Any:
    """递归脱敏 JSON 对象中的敏感键，避免输出泄露真实凭证。"""
    if depth > 6:
        return "<TRUNCATED>"
    if isinstance(obj, dict):
        out: dict[str, Any] = {}
        for k, v in obj.items():
            key_str = str(k)
            if SENSITIVE_FIELD_RE.search(key_str) and isinstance(v, (str, int, float)):
                out[key_str] = _redact_len(str(v))
            else:
                out[key_str] = _sanitize_json_obj(v, depth + 1)
        return out
    if isinstance(obj, list):
        return [_sanitize_json_obj(item, depth + 1) for item in obj[:10]]
    if isinstance(obj, str):
        safe = RAW_BEARER_RE.sub(lambda m: f"{m.group(1)} <REDACTED>", obj)
        return safe if len(safe) <= 120 else f"{safe[:80]}...(len={len(safe)})"
    return obj


def _safe_identify(value: str, sensitive: bool) -> dict[str, Any] | None:
    """安全调用 crypto_identifier.identify_sample；对敏感字段绝不返回 decoded_preview 或原始明文。"""
    cleaned = value.strip()
    if len(cleaned) < 12:
        return None
    # 排除明显 URL / 常见 MIME / 简单英文句子
    if cleaned.startswith(("http://", "https://")) or " " in cleaned:
        return None
    try:
        res = identify_sample(cleaned)
    except Exception:
        return None

    top = res["candidates"][0] if res.get("candidates") else None
    if not top:
        return None
    # 过滤极低置信度误报
    if top.get("score", 0) < 0.45 and res.get("detected_encoding") == "未知 / 自定义文本":
        return None

    preview = _redact_len(cleaned) if sensitive else (
        cleaned if len(cleaned) <= 44 else f"{cleaned[:28]}...({len(cleaned)} chars)"
    )
    return {
        "length": res["raw_length"],
        "encoding": res["detected_encoding"],
        "decoded_bytes": res["decoded_byte_length"],
        "top_algorithm": top["name"],
        "confidence": top["confidence"],
        "score": top["score"],
        "recommended_script": res.get("recommended_algorithm_script", ""),
        "preview": preview,
    }


def _extract_sourcemap_hints(entry_idx: int, url: str, resp: dict[str, Any]) -> list[dict[str, Any]]:
    """从任意条目（包含被过滤的 JS/.map 条目）中提取 SourceMap 线索。"""
    hints: list[dict[str, Any]] = []
    parsed = urllib.parse.urlsplit(url)
    path_low = parsed.path.lower()

    if path_low.endswith(".map") or path_low.endswith(".js.map"):
        hints.append(
            {
                "entry_index": entry_idx,
                "url": _sanitize_url_for_display(url),
                "source": "direct_map_request",
                "map_ref": parsed.path,
            }
        )

    for h in resp.get("headers") or []:
        hname = str(h.get("name", "")).lower()
        hval = str(h.get("value", "")).strip()
        if hname in ("sourcemap", "x-sourcemap") and hval:
            hints.append(
                {
                    "entry_index": entry_idx,
                    "url": _sanitize_url_for_display(url),
                    "source": f"header:{h.get('name')}",
                    "map_ref": hval,
                }
            )

    content = resp.get("content") or {}
    text = content.get("text")
    if isinstance(text, str) and "sourceMappingURL" in text:
        for m in SOURCEMAP_COMMENT_RE.finditer(text):
            ref = m.group(1).strip()
            # 防止内联 data:application/json;base64,... 超长刷屏
            if len(ref) > 90:
                ref = f"{ref[:60]}...(len={len(ref)})"
            hints.append(
                {
                    "entry_index": entry_idx,
                    "url": _sanitize_url_for_display(url),
                    "source": "js_comment",
                    "map_ref": ref,
                }
            )
    return hints


def _sanitize_url_for_display(raw_url: str) -> str:
    """对 URL 中的敏感 Query 参数值进行 100% 脱敏。"""
    parts = urllib.parse.urlsplit(raw_url)
    if not parts.query:
        return raw_url
    pairs = urllib.parse.parse_qsl(parts.query, keep_blank_values=True)
    safe_pairs: list[tuple[str, str]] = []
    for k, v in pairs:
        if SENSITIVE_FIELD_RE.search(k):
            safe_pairs.append((k, _redact_len(v)))
        else:
            safe_pairs.append((k, v))
    new_query = urllib.parse.urlencode(safe_pairs, safe="<>:=,")
    return urllib.parse.urlunsplit((parts.scheme, parts.netloc, parts.path, new_query, ""))


def _classify_entry(entry: dict[str, Any]) -> tuple[str, str]:
    """
    判定一条 HAR 记录的分类：
      - ("analytics", reason) : 埋点/统计噪音
      - ("static", reason)    : 静态资源噪音（图片/CSS/字体/普通前端 JS 包/.map）
      - ("api", reason)       : 目标业务/API/GraphQL/JSONP/SSE/gRPC-Web 接口
    """
    req = entry.get("request") or {}
    resp = entry.get("response") or {}
    url = str(req.get("url", ""))
    method = str(req.get("method", "GET")).upper()
    parsed = urllib.parse.urlsplit(url)
    host = parsed.netloc.lower()
    path = parsed.path
    path_low = path.lower()
    ext = Path(path_low).suffix
    query_keys = {k.lower() for k, _ in urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)}

    resource_type = str(entry.get("_resourceType") or "").lower()
    mime = str((resp.get("content") or {}).get("mimeType") or "").lower()

    # 1. 埋点/统计域名或路径优先剔除
    if any(k in host for k in ANALYTICS_HOST_KEYWORDS) or ANALYTICS_PATH_RE.search(path_low):
        return "analytics", "analytics_or_telemetry"

    # 2. 明确静态扩展名剔除（图片/CSS/字体/视频/.map）
    if ext in STATIC_EXTENSIONS:
        return "static", f"static_ext:{ext}"

    # 3. 明确静态资源类型
    if resource_type in ("image", "stylesheet", "font", "media", "manifest", "other") and not (
        "json" in mime or "event-stream" in mime or "grpc" in mime
    ):
        return "static", f"resource_type:{resource_type}"

    # 4. 区分普通前端 JS 文件 vs 动态 JSONP 接口
    is_jsonp = bool(query_keys & {"callback", "cb", "jsonp"}) or "jsonp" in path_low
    if is_jsonp:
        return "api", "jsonp_endpoint"
    if ext in JS_EXTENSIONS or (resource_type == "script" and "/api/" not in path_low):
        return "static", "static_js_bundle"

    # 5. HTML 主文档默认归为页面外壳（除非明确含 /api/）
    if resource_type == "document" or (mime.startswith("text/html") and "/api/" not in path_low and method == "GET"):
        return "static", "html_document"

    # 6. 动态 API 强特征
    if resource_type in ("xhr", "fetch", "eventsource", "websocket"):
        return "api", f"resource_type:{resource_type}"
    if any(tok in mime for tok in ("json", "event-stream", "grpc", "protobuf", "msgpack", "ndjson", "octet-stream")):
        return "api", f"api_mime:{mime.split(';')[0]}"
    if method in ("POST", "PUT", "PATCH", "DELETE"):
        return "api", f"method:{method}"
    if any(seg in path_low for seg in ("/api/", "/graphql", "/oauth/", "/rpc", "/v1/", "/v2/", "/v3/")):
        return "api", "api_path"

    return "static", "non_api_get"


def _flatten_json_strings(obj: Any, prefix: str = "", depth: int = 0) -> list[tuple[str, str]]:
    """提取 JSON 中的 (字段路径, 字符串值) 列表，供加密指纹扫描。"""
    if depth > 4:
        return []
    pairs: list[tuple[str, str]] = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            path = f"{prefix}.{k}" if prefix else str(k)
            if isinstance(v, str):
                pairs.append((path, v))
            elif isinstance(v, (dict, list)):
                pairs.extend(_flatten_json_strings(v, path, depth + 1))
    elif isinstance(obj, list):
        for idx, item in enumerate(obj[:5]):
            pairs.extend(_flatten_json_strings(item, f"{prefix}[{idx}]", depth + 1))
    return pairs


def _analyze_response(resp: dict[str, Any]) -> dict[str, Any]:
    """检查响应体特征：SSE、gRPC-Web、JSON 嵌套密文字段或整段密文文本。"""
    content = resp.get("content") or {}
    mime = str(content.get("mimeType") or "").lower()
    text = content.get("text")
    info: dict[str, Any] = {
        "mime_type": mime.split(";")[0] if mime else "",
        "size": content.get("size", len(text) if isinstance(text, str) else 0),
        "is_encrypted": False,
        "protocol_hint": "",
        "encrypted_fields": [],
        "exposed_key_names": [],
    }

    if "text/event-stream" in mime:
        info["protocol_hint"] = "SSE 流式分片响应 (text/event-stream)"
    elif "grpc-web" in mime:
        info["protocol_hint"] = "gRPC-Web 5 字节帧头协议 (application/grpc-web*)"
        info["is_encrypted"] = True
    elif "x-ndjson" in mime or "ndjson" in mime:
        info["protocol_hint"] = "NDJSON 逐行流式响应 (application/x-ndjson)"

    if not isinstance(text, str) or not text.strip():
        return info

    stripped = text.strip()

    # SSE 逐行抽取 data: JSON
    if "text/event-stream" in mime:
        for line in stripped.splitlines():
            if line.startswith("data:"):
                data_part = line[5:].strip()
                try:
                    obj = json.loads(data_part)
                except json.JSONDecodeError:
                    continue
                for field_path, val in _flatten_json_strings(obj):
                    if SUSPECT_KEY_RE.search(field_path) or len(val) >= 24:
                        sensitive = bool(SENSITIVE_FIELD_RE.search(field_path))
                        fp = _safe_identify(val, sensitive=sensitive)
                        if fp:
                            info["is_encrypted"] = True
                            info["encrypted_fields"].append({"field": f"sse:{field_path}", **fp})
                            break
                if info["encrypted_fields"]:
                    break
        return info

    # 尝试按 JSON 解析
    try:
        parsed = json.loads(stripped)
    except json.JSONDecodeError:
        parsed = None

    if isinstance(parsed, dict):
        info["exposed_key_names"] = [str(k) for k in list(parsed.keys())[:20]]
        for field_path, val in _flatten_json_strings(parsed):
            leaf = field_path.split(".")[-1]
            sensitive = bool(SENSITIVE_FIELD_RE.search(leaf))
            if SUSPECT_KEY_RE.search(leaf) or (len(val) >= 32 and " " not in val):
                fp = _safe_identify(val, sensitive=sensitive)
                if fp:
                    info["is_encrypted"] = True
                    info["encrypted_fields"].append({"field": f"resp.{field_path}", **fp})
    elif len(stripped) >= 24 and " " not in stripped[:60]:
        fp = _safe_identify(stripped, sensitive=False)
        if fp:
            info["is_encrypted"] = True
            info["encrypted_fields"].append({"field": "resp.$raw", **fp})

    return info


def _detect_dependency_chains(api_entries: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """基于接口顺序、角色（init/pubkey/time/oauth -> data）与 Cookie/密钥键名重叠自动识别多步依赖链。"""
    chains: list[dict[str, Any]] = []
    seen_pairs: set[tuple[int, int]] = set()

    for i, src in enumerate(api_entries):
        src_is_prereq = src["role"] == "prereq_init" or bool(src["set_cookie_names"])
        if not src_is_prereq:
            continue
        src_origin = src["origin"]
        src_cookies = set(src["set_cookie_names"])
        src_resp_keys = {k.lower() for k in src["response_analysis"].get("exposed_key_names", [])}

        for dst in api_entries[i + 1 :]:
            if dst["origin"] != src_origin:
                continue
            if dst["role"] == "prereq_init" and not (src_cookies & set(dst["cookie_names"])):
                continue

            reasons: list[str] = []
            shared: list[str] = []

            overlap_cookies = sorted(src_cookies & set(dst["cookie_names"]))
            if overlap_cookies:
                reasons.append("Set-Cookie -> Cookie 会话延续")
                shared.extend([f"cookie:{c}" for c in overlap_cookies])

            # 检查前置接口返回键（seed/publicKey/access_token/serverTime/nonce）是否对应后续请求头/参数
            dst_all_keys = (
                {k.lower() for k in dst["custom_headers"].keys()}
                | {k.lower() for k in dst["query_params"].keys()}
                | {f["field"].lower() for f in dst["suspect_fields"]}
            )
            key_hints = {"seed", "publickey", "public_key", "pubkey", "access_token", "token", "nonce", "servertime", "server_time", "key", "salt"}
            exposed_hints = sorted(src_resp_keys & key_hints)
            if exposed_hints and (dst["suspect_fields"] or dst["has_authorization"] or dst["response_analysis"]["is_encrypted"]):
                reasons.append(f"前置返回关键材料 ({', '.join(exposed_hints)}) -> 后续加密/鉴权接口")
                shared.extend([f"key:{k}" for k in exposed_hints])
            elif src["role"] == "prereq_init" and dst["role"] == "business_api" and not reasons:
                reasons.append("同源前置初始化/配置接口先于业务数据接口触发")

            if reasons and (src["index"], dst["index"]) not in seen_pairs:
                seen_pairs.add((src["index"], dst["index"]))
                chains.append(
                    {
                        "from_index": src["index"],
                        "from_method": src["method"],
                        "from_path": src["path"],
                        "to_index": dst["index"],
                        "to_method": dst["method"],
                        "to_path": dst["path"],
                        "reason": "；".join(reasons),
                        "shared_signals": shared,
                    }
                )
    return chains


def analyze_har(har_dict: dict[str, Any], include_static: bool = False) -> dict[str, Any]:
    """
    解析 Chrome HAR 字典，完成静态过滤、100% 凭证脱敏、加密指纹扫描、Cookie 分诊与依赖链分析。
    """
    log = har_dict.get("log") if isinstance(har_dict, dict) else None
    if not isinstance(log, dict) or not isinstance(log.get("entries"), list):
        raise ValueError("无效的 HAR 格式：缺少 `log.entries` 列表。")

    entries = log["entries"]
    api_entries: list[dict[str, Any]] = []
    cookie_triage: list[dict[str, Any]] = []
    sourcemap_hints: list[dict[str, Any]] = []
    filtered_static = 0
    filtered_analytics = 0

    for idx, entry in enumerate(entries, start=1):
        req = entry.get("request") or {}
        resp = entry.get("response") or {}
        raw_url = str(req.get("url", ""))
        if not raw_url:
            continue

        # 无论是否过滤静态资源，都先抓取 SourceMap 线索（.js.map / //# sourceMappingURL=）
        sourcemap_hints.extend(_extract_sourcemap_hints(idx, raw_url, resp))

        category, cat_reason = _classify_entry(entry)
        if category == "analytics" and not include_static:
            filtered_analytics += 1
            continue
        if category == "static" and not include_static:
            filtered_static += 1
            continue

        method = str(req.get("method", "GET")).upper()
        parsed = urllib.parse.urlsplit(raw_url)
        safe_url = _sanitize_url_for_display(raw_url)
        origin = f"{parsed.scheme}://{parsed.netloc}"

        # Query 参数（脱敏 + 指纹扫描）
        raw_query_pairs = urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)
        query_params: dict[str, str] = {}
        suspect_fields: list[dict[str, Any]] = []
        for qk, qv in raw_query_pairs:
            is_sens = bool(SENSITIVE_FIELD_RE.search(qk))
            query_params[qk] = _redact_len(qv) if is_sens else qv
            if SUSPECT_KEY_RE.search(qk) or len(qv) >= 24:
                fp = _safe_identify(qv, sensitive=is_sens)
                if fp:
                    suspect_fields.append({"field": f"query:{qk}", "sensitive": is_sens, **fp})

        # Request Headers（脱敏 + 业务头提取 + 指纹扫描）
        custom_headers: dict[str, str] = {}
        cookie_names: list[str] = []
        has_authorization = False
        for h in req.get("headers") or []:
            hname = str(h.get("name", "")).strip()
            hval = str(h.get("value", "")).strip()
            if not hname:
                continue
            low = hname.lower()
            if low == "cookie":
                _, cnames = _mask_cookie_header(hval)
                cookie_names.extend(cnames)
                continue
            if low == "authorization":
                has_authorization = True
                safe_hval, _ = _mask_header_value(hname, hval)
                custom_headers[hname] = safe_hval
                # 内部识别认证形态（如 JWT），但严格脱敏预览
                token_part = hval.split(None, 1)[1].strip() if " " in hval else hval
                fp = _safe_identify(token_part, sensitive=True)
                if fp:
                    suspect_fields.append({"field": f"header:{hname}", "sensitive": True, **fp})
                continue

            if low in BOILERPLATE_HEADERS:
                continue

            safe_hval, was_redacted = _mask_header_value(hname, hval)
            custom_headers[hname] = safe_hval
            if SUSPECT_KEY_RE.search(hname) or was_redacted or len(hval) >= 20:
                fp = _safe_identify(hval, sensitive=was_redacted)
                if fp:
                    suspect_fields.append({"field": f"header:{hname}", "sensitive": was_redacted, **fp})

        # Request Body（JSON 脱敏 + 字段指纹扫描）
        post_data = req.get("postData") or {}
        req_text = post_data.get("text")
        req_body_preview: Any = None
        if isinstance(req_text, str) and req_text.strip():
            try:
                body_obj = json.loads(req_text)
                req_body_preview = _sanitize_json_obj(body_obj)
                for field_path, val in _flatten_json_strings(body_obj):
                    leaf = field_path.split(".")[-1]
                    is_sens = bool(SENSITIVE_FIELD_RE.search(leaf))
                    if SUSPECT_KEY_RE.search(leaf) or len(val) >= 24:
                        fp = _safe_identify(val, sensitive=is_sens)
                        if fp:
                            suspect_fields.append({"field": f"body.{field_path}", "sensitive": is_sens, **fp})
            except json.JSONDecodeError:
                # 表单或原始文本
                if "=" in req_text and "&" in req_text:
                    form_pairs = urllib.parse.parse_qsl(req_text, keep_blank_values=True)
                    safe_form = {}
                    for fk, fv in form_pairs:
                        is_sens = bool(SENSITIVE_FIELD_RE.search(fk))
                        safe_form[fk] = _redact_len(fv) if is_sens else fv
                        if SUSPECT_KEY_RE.search(fk) or len(fv) >= 24:
                            fp = _safe_identify(fv, sensitive=is_sens)
                            if fp:
                                suspect_fields.append({"field": f"form:{fk}", "sensitive": is_sens, **fp})
                    req_body_preview = safe_form
                else:
                    req_body_preview = _redact_len(req_text) if SENSITIVE_FIELD_RE.search(req_text) else (
                        req_text[:80] + (f"...(len={len(req_text)})" if len(req_text) > 80 else "")
                    )

        # Response Set-Cookie 分诊（HttpOnly vs JS 可读写）
        set_cookie_names: list[str] = []
        for rh in resp.get("headers") or []:
            if str(rh.get("name", "")).lower() == "set-cookie":
                triage_item = _parse_set_cookie(str(rh.get("value", "")), safe_url)
                cookie_triage.append(triage_item)
                set_cookie_names.append(triage_item["name"])

        response_analysis = _analyze_response(resp)
        role = "prereq_init" if PREREQ_PATH_RE.search(parsed.path) else "business_api"

        api_entries.append(
            {
                "index": idx,
                "method": method,
                "origin": origin,
                "path": parsed.path or "/",
                "url": safe_url,
                "status": int(resp.get("status") or 0),
                "mime_type": response_analysis["mime_type"],
                "resource_type": str(entry.get("_resourceType") or ""),
                "category_reason": cat_reason,
                "role": role,
                "query_params": query_params,
                "custom_headers": custom_headers,
                "cookie_names": sorted(set(cookie_names)),
                "set_cookie_names": sorted(set(set_cookie_names)),
                "has_authorization": has_authorization,
                "request_body_preview": req_body_preview,
                "suspect_fields": suspect_fields,
                "response_analysis": response_analysis,
                "time_ms": round(float(entry.get("time") or 0.0), 1),
            }
        )

    dependency_chains = _detect_dependency_chains(api_entries)
    encrypted_count = sum(
        1 for e in api_entries if e["suspect_fields"] or e["response_analysis"]["is_encrypted"]
    )

    next_steps = [
        "1. 优先确认下方【多步依赖链】中的前置接口（如 /init、/pubkey、/oauth），先搞清它们下发了什么密钥/种子；",
        "2. 对标有 `HttpOnly` 的 Cookie 无需浪费时间逆向 JS，直接用 Session/登录态透传即可；",
        "3. 将本脱敏报告直接贴给 AI，并套用 `03_prompts/11_AI逆向HAR整站分析与改版热修提示词手册.md` 的【模板 R1】梳理完整调用图；",
        "4. 锁定单条最核心的目标接口后，用 `toolkit/curl_to_spec.py` 做单接口细化体检，遇到签名不一致再用 `toolkit/diff_debugger.py` 定位首分歧！",
    ]
    if sourcemap_hints:
        next_steps.insert(
            0,
            "0. [高价值发现] 检测到 `.js.map` / `sourceMappingURL` 线索！优先参考 `docs/15_*` 与 `cases/L55_sourcemap_and_minified_diff_lab/` 还原原始源码位置，逆向效率可提升 10 倍！",
        )

    return {
        "summary": {
            "total_entries": len(entries),
            "api_entries_count": len(api_entries),
            "filtered_static_count": filtered_static,
            "filtered_analytics_count": filtered_analytics,
            "encrypted_endpoints_count": encrypted_count,
            "cookie_triage_count": len(cookie_triage),
            "dependency_chains_count": len(dependency_chains),
            "sourcemap_hints_count": len(sourcemap_hints),
        },
        "api_entries": api_entries,
        "cookie_triage": cookie_triage,
        "dependency_chains": dependency_chains,
        "sourcemap_hints": sourcemap_hints,
        "recommended_next_steps": next_steps,
    }


def format_har_report(report: dict[str, Any]) -> str:
    """将 analyze_har() 结果格式化为可直接粘贴给 AI 的 100% 脱敏 Markdown 整站分析报告。"""
    s = report["summary"]
    lines: list[str] = [
        "# HAR 整站抓包脱敏分析与 AI 交接报告（har_analyzer.py）",
        "",
        "## 一、全局降噪体检汇总",
        f"- 原始抓包总数: **{s['total_entries']} 条** -> 筛出核心 API/动态接口: **{s['api_entries_count']} 条**（已过滤静态资源 {s['filtered_static_count']} 条 + 埋点噪音 {s['filtered_analytics_count']} 条）",
        f"- 检出疑似加密/签名接口: **{s['encrypted_endpoints_count']} 个** | 发现多步依赖链: **{s['dependency_chains_count']} 条** | Set-Cookie 分诊: **{s['cookie_triage_count']} 项** | SourceMap 线索: **{s['sourcemap_hints_count']} 条**",
        "- 安全声明: **所有 Cookie / Set-Cookie / Authorization / Token / ApiKey / Password 已 100% 脱敏，可安全发送给 AI 协同分析。**",
        "",
        "## 二、核心 API 接口清单与加密指纹初诊",
        "",
        "| # | Method | Path | Status | 角色 | 关键动态字段 / 响应指纹 |",
        "| :---: | :---: | :--- | :---: | :---: | :--- |",
    ]

    for e in report["api_entries"]:
        role_zh = "前置初始化" if e["role"] == "prereq_init" else "业务接口"
        signals: list[str] = []
        for sf in e["suspect_fields"][:3]:
            signals.append(f"`{sf['field']}` -> {sf['top_algorithm']} ({sf['confidence']})")
        ra = e["response_analysis"]
        if ra["protocol_hint"]:
            signals.append(ra["protocol_hint"])
        for ef in ra["encrypted_fields"][:2]:
            signals.append(f"`{ef['field']}` -> {ef['top_algorithm']} ({ef['confidence']})")
        sig_text = "；".join(signals) if signals else "未见明显加密指纹（普通明文/状态接口）"
        lines.append(f"| #{e['index']} | `{e['method']}` | `{e['path']}` | {e['status']} | {role_zh} | {sig_text} |")

    if report["dependency_chains"]:
        lines.extend(["", "## 三、自动识别的多步接口依赖链（先调用谁 -> 再调用谁）", ""])
        for ch in report["dependency_chains"]:
            sig_note = f"（关联线索: {', '.join(ch['shared_signals'])}）" if ch["shared_signals"] else ""
            lines.append(
                f"- **#{ch['from_index']} `{ch['from_method']} {ch['from_path']}` -> #{ch['to_index']} `{ch['to_method']} {ch['to_path']}`**：{ch['reason']}{sig_note}"
            )

    if report["cookie_triage"]:
        lines.extend(
            [
                "",
                "## 四、Set-Cookie 自动化分诊（HttpOnly 免逆向 vs JS 可读写）",
                "",
                "| Cookie 名称 | HttpOnly | Secure | SameSite | 脱敏占位 | 分诊结论 |",
                "| :--- | :---: | :---: | :---: | :---: | :--- |",
            ]
        )
        for c in report["cookie_triage"]:
            lines.append(
                f"| `{c['name']}` | {'是' if c['http_only'] else '否'} | {'是' if c['secure'] else '否'} | `{c['same_site']}` | `{c['masked_value']}` | {c['verdict']} |"
            )

    if report["sourcemap_hints"]:
        lines.extend(["", "## 五、SourceMap (`.js.map`) 高价值线索", ""])
        for h in report["sourcemap_hints"]:
            lines.append(f"- Entry #{h['entry_index']} (`{h['source']}`): `{h['map_ref']}` (来源: `{h['url']}`)")

    lines.extend(["", "## 六、脱敏明细（供粘贴给 AI 深度分析）", ""])
    for e in report["api_entries"]:
        lines.append(f"### Entry #{e['index']}: `{e['method']} {e['url']}` (HTTP {e['status']}, {e['time_ms']}ms)")
        if e["custom_headers"]:
            lines.append(f"- 业务/认证 Headers (已脱敏): `{json.dumps(e['custom_headers'], ensure_ascii=False)}`")
        if e["cookie_names"]:
            lines.append(f"- 携带 Cookie 名称 (值已隐藏): `{', '.join(e['cookie_names'])}`")
        if e["request_body_preview"] is not None:
            lines.append(f"- 请求体摘要 (已脱敏): `{json.dumps(e['request_body_preview'], ensure_ascii=False)}`")
        if e["suspect_fields"]:
            for sf in e["suspect_fields"]:
                lines.append(
                    f"- 疑似加密入参 `{sf['field']}`: 预览=`{sf['preview']}` | 编码={sf['encoding']} | Top-1={sf['top_algorithm']} ({sf['confidence']})"
                )
        ra = e["response_analysis"]
        for ef in ra["encrypted_fields"]:
            lines.append(
                f"- 疑似加密响应 `{ef['field']}`: 预览=`{ef['preview']}` | 编码={ef['encoding']} | Top-1={ef['top_algorithm']} ({ef['confidence']})"
            )

    lines.extend(["", "## 七、推荐下一步动作", ""])
    lines.extend(report["recommended_next_steps"])
    return "\n".join(lines)


def _build_synthetic_self_test_har() -> tuple[dict[str, Any], list[str]]:
    """构造一份 12 条目的逼真整站 HAR（5 条 API + 7 条静态/埋点），同时返回绝不能泄露的敏感明文列表。"""
    secret_cookie_sid = "SECRET_HTTPONLY_SID_99887766"
    secret_cookie_js = "SECRET_JS_SIGN_COOKIE_445566"
    secret_bearer = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJ1aWQiOjEwMDg2LCJyb2xlIjoiZGVtbyJ9.SECRET_JWT_SIG_XYZ123"
    secret_apikey = "sk_live_SUPER_SECRET_API_KEY_2026"
    secret_pwd = "MySuperSecretPass2026!"

    # 32 字节（64 Hex）SHA-256 签名样例 & 48 字节 Base64 AES 密文样例
    demo_sha256 = "a3f5c8d1e2b40987654321fedcba0123456789abcdef0123456789abcdef1234"
    demo_aes_b64 = "U2FsdGVkX19demoCipherBlockForHarAnalyzerTesting1234567890abcd=="

    def _entry(
        method: str,
        url: str,
        status: int = 200,
        mime: str = "application/json",
        resource_type: str = "fetch",
        req_headers: list[dict[str, str]] | None = None,
        resp_headers: list[dict[str, str]] | None = None,
        post_text: str | None = None,
        resp_text: str = "{}",
    ) -> dict[str, Any]:
        req: dict[str, Any] = {
            "method": method,
            "url": url,
            "headers": req_headers or [],
        }
        if post_text is not None:
            req["postData"] = {"mimeType": "application/json", "text": post_text}
        return {
            "_resourceType": resource_type,
            "time": 42.5,
            "request": req,
            "response": {
                "status": status,
                "headers": resp_headers or [],
                "content": {"mimeType": mime, "size": len(resp_text), "text": resp_text},
            },
        }

    entries = [
        # 1. HTML 主文档 -> 过滤 (static 1)
        _entry("GET", "https://shop.demo.local/", mime="text/html", resource_type="document", resp_text="<html></html>"),
        # 2. CSS -> 过滤 (static 2)
        _entry("GET", "https://shop.demo.local/static/app.css", mime="text/css", resource_type="stylesheet", resp_text="body{}"),
        # 3. PNG 图片 -> 过滤 (static 3)
        _entry("GET", "https://shop.demo.local/img/logo.png", mime="image/png", resource_type="image", resp_text=""),
        # 4. 字体 -> 过滤 (static 4)
        _entry("GET", "https://shop.demo.local/fonts/main.woff2", mime="font/woff2", resource_type="font", resp_text=""),
        # 5. 前端 JS 包（带 sourceMappingURL 线索！）-> 过滤 (static 5)，但必须提取 SourceMap 线索！
        _entry(
            "GET",
            "https://shop.demo.local/assets/app.bundle.js",
            mime="application/javascript",
            resource_type="script",
            resp_text="console.log('app');\n//# sourceMappingURL=app.bundle.js.map\n",
        ),
        # 6. .js.map 文件 -> 过滤 (static 6)，但必须记录 direct_map_request 线索！
        _entry(
            "GET",
            "https://shop.demo.local/assets/app.bundle.js.map",
            mime="application/json",
            resource_type="other",
            resp_text='{"version":3,"sources":["sign.ts"]}',
        ),
        # 7. 第三方统计埋点 -> 过滤 (analytics 1)
        _entry(
            "POST",
            "https://www.google-analytics.com/g/collect?v=2",
            mime="text/plain",
            resource_type="ping",
            post_text='{"event":"page_view"}',
        ),
        # 8. [API 1] 前置初始化接口：下发 HttpOnly + 非 HttpOnly Set-Cookie + 加密 seed
        _entry(
            "POST",
            "https://shop.demo.local/api/v1/session-init",
            mime="application/json",
            resource_type="fetch",
            req_headers=[
                {"name": "X-Api-Key", "value": secret_apikey},
                {"name": "User-Agent", "value": "Mozilla/5.0 Demo"},
            ],
            resp_headers=[
                {"name": "Set-Cookie", "value": f"sid={secret_cookie_sid}; Path=/; HttpOnly; Secure; SameSite=Lax"},
                {"name": "Set-Cookie", "value": f"_js_v={secret_cookie_js}; Path=/"},
            ],
            post_text=json.dumps({"username": "demo_user", "password": secret_pwd}),
            resp_text=json.dumps({"seed": "a1b2c3d4e5f60708", "serverTime": 1700000000}),
        ),
        # 9. [API 2] 核心列表接口：携带 Cookie + Bearer + X-Sign，返回加密 cipher 响应体
        _entry(
            "GET",
            f"https://shop.demo.local/api/v1/products?page=1&sign={demo_sha256}&token={secret_apikey}",
            mime="application/json",
            resource_type="xhr",
            req_headers=[
                {"name": "Cookie", "value": f"sid={secret_cookie_sid}; _js_v={secret_cookie_js}"},
                {"name": "Authorization", "value": f"Bearer {secret_bearer}"},
                {"name": "X-Sign", "value": demo_sha256},
                {"name": "X-Api-Key", "value": secret_apikey},
            ],
            resp_text=json.dumps({"code": 0, "cipher": demo_aes_b64}),
        ),
        # 10. [API 3] GraphQL 单入口接口
        _entry(
            "POST",
            "https://shop.demo.local/api/v1/graphql",
            mime="application/json",
            resource_type="fetch",
            req_headers=[
                {"name": "Cookie", "value": f"sid={secret_cookie_sid}"},
                {"name": "X-Gql-Sign", "value": demo_sha256},
            ],
            post_text=json.dumps({"operationName": "SearchItems", "variables": {"q": "keyboard"}}),
            resp_text=json.dumps({"data": {"searchItems": []}}),
        ),
        # 11. [API 4] 动态 JSONP 接口（虽为 javascript MIME 但带 callback=）
        _entry(
            "GET",
            f"https://shop.demo.local/api/v1/jsonp-feed?callback=cb_1001&sign={demo_sha256}",
            mime="application/javascript",
            resource_type="script",
            resp_text='cb_1001({"items":[]});',
        ),
        # 12. [API 5] SSE 流式加密接口
        _entry(
            "GET",
            "https://shop.demo.local/api/v1/sse-stream?topic=quotes",
            mime="text/event-stream",
            resource_type="eventsource",
            req_headers=[{"name": "X-Stream-Sign", "value": demo_sha256}],
            resp_text=f'id: 1\nevent: chunk\ndata: {{"seq":1,"cipher":"{demo_aes_b64}"}}\n\n',
        ),
    ]
    return {"log": {"version": "1.2", "entries": entries}}, [
        secret_cookie_sid,
        secret_cookie_js,
        secret_bearer,
        secret_apikey,
        secret_pwd,
    ]


def run_self_test() -> None:
    """运行内存 + 临时文件 12 条目合成 HAR 全自动自测，严格断言过滤、识别、链路与 0 凭证泄露。"""
    har_dict, raw_secrets = _build_synthetic_self_test_har()

    with tempfile.TemporaryDirectory(prefix="har_analyzer_test_") as tmp_dir:
        har_path = Path(tmp_dir) / "synthetic_site.har"
        har_path.write_text(json.dumps(har_dict, ensure_ascii=False), encoding="utf-8")
        loaded = json.loads(har_path.read_text(encoding="utf-8"))

        report = analyze_har(loaded, include_static=False)
        md_text = format_har_report(report)
        json_text = json.dumps(report, ensure_ascii=False)

    s = report["summary"]
    assert s["total_entries"] == 12, f"预期 12 条原始记录，实际 {s['total_entries']}"
    assert s["api_entries_count"] == 5, f"预期筛出 5 条核心 API，实际 {s['api_entries_count']}"
    assert s["filtered_static_count"] == 6, f"预期过滤 6 条静态资源，实际 {s['filtered_static_count']}"
    assert s["filtered_analytics_count"] == 1, f"预期过滤 1 条埋点，实际 {s['filtered_analytics_count']}"
    assert s["encrypted_endpoints_count"] >= 4, f"预期检出 >=4 个加密/签名接口，实际 {s['encrypted_endpoints_count']}"
    assert s["cookie_triage_count"] == 2, f"预期 2 条 Set-Cookie 分诊，实际 {s['cookie_triage_count']}"
    assert any(c["http_only"] for c in report["cookie_triage"]) and any(
        not c["http_only"] for c in report["cookie_triage"]
    ), "Cookie 分诊应同时区分 HttpOnly 与非 HttpOnly"
    assert s["dependency_chains_count"] >= 2, f"预期识别 >=2 条 init->data 依赖链，实际 {s['dependency_chains_count']}"
    assert s["sourcemap_hints_count"] >= 2, f"预期识别 >=2 条 SourceMap 线索，实际 {s['sourcemap_hints_count']}"

    # 最高优先级安全断言：0 原始 Cookie / Bearer / ApiKey / Password 泄露！
    for secret in raw_secrets:
        assert secret not in json_text, f"安全失败：JSON 报告中泄露了敏感凭证 {secret[:8]}..."
        assert secret not in md_text, f"安全失败：Markdown 报告中泄露了敏感凭证 {secret[:8]}..."

    print("=" * 76)
    print("har_analyzer.py — Chrome 整站 HAR 过滤 / 脱敏 / 加密体检内置自测")
    print("=" * 76)
    print(f"  [PASS] 静态与埋点降噪过滤 : 12 条原始抓包 -> {s['api_entries_count']} 条 API（过滤静态 {s['filtered_static_count']} + 埋点 {s['filtered_analytics_count']}）")
    print(f"  [PASS] 加密字段与密文响应 : 识别 {s['encrypted_endpoints_count']} 个带动态签名/密文响应/SSE 接口")
    print(f"  [PASS] Set-Cookie 分诊    : {s['cookie_triage_count']} 项（精确区分 HttpOnly 免逆向 vs JS 可读写）")
    print(f"  [PASS] 多步依赖链识别     : {s['dependency_chains_count']} 条（/session-init -> /products, /graphql）")
    print(f"  [PASS] SourceMap 线索嗅探 : {s['sourcemap_hints_count']} 条（js_comment + direct_map_request）")
    print(f"  [PASS] 100% 敏感凭证脱敏  : {len(raw_secrets)}/{len(raw_secrets)} 项 Cookie/Bearer/ApiKey/Password 零泄露")
    print("=" * 76)
    print("har_analyzer.py 全部 6/6 项整站分析与脱敏自测通过！")


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Chrome Save all as HAR 整站抓包一键过滤 + 脱敏 + 加密指纹体检 + AI 交接报告生成器"
    )
    parser.add_argument("--har", help="Chrome 导出的 .har 文件路径")
    parser.add_argument("--json", action="store_true", help="输出结构化 JSON 报告（默认输出脱敏 Markdown）")
    parser.add_argument("--include-static", action="store_true", help="保留静态资源条目（默认过滤图片/CSS/字体/埋点）")
    parser.add_argument("--self-test", action="store_true", help="运行 12 条目合成 HAR 全自动内置自测")
    args = parser.parse_args()

    if args.self_test:
        run_self_test()
        return

    if not args.har:
        parser.print_help()
        print("\n快速体验内置自测:")
        print("  .venv/Scripts/python.exe 02_js_reverse/toolkit/har_analyzer.py --self-test")
        return

    har_path = Path(args.har)
    if not har_path.exists():
        print(f"[ERROR] 未找到 HAR 文件: {har_path}", file=sys.stderr)
        sys.exit(1)

    har_dict = json.loads(har_path.read_text(encoding="utf-8-sig"))
    report = analyze_har(har_dict, include_static=args.include_static)
    if args.json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        print(format_har_report(report))


if __name__ == "__main__":
    main()
