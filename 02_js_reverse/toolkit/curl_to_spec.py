"""
小白接单神器：Chrome `Copy as cURL` 一键解析 + 自动脱敏 + 加密指纹体检 + AI Handoff Card（curl_to_spec.py）

使用流程（60 秒把 F12 抓包变成可直接喂给 AI 的脱敏诊断卡）：
  1. 在 Chrome DevTools -> Network 右键目标接口 -> Copy -> Copy as cURL (bash) 或 Copy as cURL (cmd)；
  2. 保存到临时文本文件（如 req.txt），运行：
       .venv/Scripts/python.exe 02_js_reverse/toolkit/curl_to_spec.py --file req.txt
  3. 本工具自动解析 URL / Query / Headers / Cookies / Body，100% 脱敏 Cookie 与认证凭证，
     自动调用 `toolkit/crypto_identifier.py` 识别所有疑似加密/签名字段，输出可直接复制给 AI 的 Markdown 交接卡！

其他用法：
  .venv/Scripts/python.exe 02_js_reverse/toolkit/curl_to_spec.py --curl "curl 'https://example.com/api?sign=...'"
  .venv/Scripts/python.exe 02_js_reverse/toolkit/curl_to_spec.py --file req.txt --json
  .venv/Scripts/python.exe 02_js_reverse/toolkit/curl_to_spec.py --self-test
"""

from __future__ import annotations

import argparse
import json
import re
import shlex
import sys
import urllib.parse
from pathlib import Path
from typing import Any

MODULE_ROOT = Path(__file__).resolve().parent.parent
if str(MODULE_ROOT) not in sys.path:
    sys.path.insert(0, str(MODULE_ROOT))

from toolkit.crypto_identifier import identify_sample  # noqa: E402

# 永远强制脱敏的敏感 Header 关键词（防止新手把真实登录态泄露给外部 AI）
SENSITIVE_HEADER_KEYWORDS = (
    "cookie",
    "authorization",
    "api-key",
    "apikey",
    "x-auth",
    "auth-token",
    "session",
    "secret",
    "passwd",
    "password",
    "credential",
)

# 永远强制脱敏的敏感字段名关键词（Query / Body）
SENSITIVE_FIELD_KEYWORDS = (
    "cookie",
    "session",
    "sessid",
    "jsessionid",
    "access_token",
    "refresh_token",
    "id_token",
    "api_key",
    "apikey",
    "secret",
    "password",
    "passwd",
    "pwd",
    "authorization",
    "bearer",
)

# 浏览器默认样板请求头（做加密字段体检时跳过，聚焦业务自定义头）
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
    "cookie",
    "authorization",
}

SUSPECT_KEY_RE = re.compile(
    r"(sign|token|encrypt|cipher|param|data|key|hash|nonce|uuid|digest|mac|signature|payload|md5|sha|sm2|sm3|sm4|aes|rsa|enc)",
    re.IGNORECASE,
)

# 常用无参布尔 curl 选项
_BOOL_CURL_FLAGS = {
    "-s",
    "--silent",
    "-S",
    "--show-error",
    "-L",
    "--location",
    "-k",
    "--insecure",
    "-i",
    "--include",
    "-I",
    "--head",
    "-v",
    "--verbose",
    "--compressed",
    "--http1.1",
    "--http2",
    "-G",
    "--get",
    "--globoff",
    "-g",
}

# 需要消耗 1 个后续参数的 curl 选项（其他未知选项也能跳过）
_VALUE_CURL_FLAGS = {
    "-X",
    "--request",
    "-H",
    "--header",
    "-b",
    "--cookie",
    "-d",
    "--data",
    "--data-raw",
    "--data-binary",
    "--data-ascii",
    "--data-urlencode",
    "-A",
    "--user-agent",
    "-e",
    "--referer",
    "-u",
    "--user",
    "--url",
    "-x",
    "--proxy",
    "-o",
    "--output",
    "-m",
    "--max-time",
    "--connect-timeout",
}


def _mask_secret(value: str) -> str:
    raw = str(value)
    if raw.lower().startswith("bearer "):
        return f"Bearer <MASKED len={len(raw) - 7}>"
    if raw.lower().startswith("basic "):
        return f"Basic <MASKED len={len(raw) - 6}>"
    return f"<MASKED len={len(raw)}>"


def _is_sensitive_header(name: str) -> bool:
    low = name.lower()
    return any(k in low for k in SENSITIVE_HEADER_KEYWORDS)


def _is_sensitive_field(name: str) -> bool:
    low = name.lower()
    return any(k in low for k in SENSITIVE_FIELD_KEYWORDS)


def _normalize_curl_text(curl_cmd: str) -> str:
    """兼容 Chrome Copy as cURL (bash) 与 Windows Copy as cURL (cmd) 格式。"""
    text = curl_cmd.strip()
    if not text:
        raise ValueError("输入的 cURL 命令为空。")

    # 检测 Windows CMD 风格（^" 转义引号或 ^ 续行符）
    is_cmd_style = '^"' in text or bool(re.search(r"\^\r?\n", text))
    if is_cmd_style:
        text = re.sub(r"\^\r?\n\s*", " ", text)
        sentinel = "\x00CARET\x00"
        text = text.replace("^^", sentinel)
        # Chrome CMD 风格常把 JSON 内部引号写成 \^" 或 ^\^"
        text = text.replace('^\\^"', '\\"')
        text = text.replace('\\^"', '\\"')
        text = re.sub(r'\^([&%|<>!{}\[\]"])', r"\1", text)
        text = text.replace(sentinel, "^")
    else:
        text = re.sub(r"\\\r?\n\s*", " ", text)

    return text.strip()


def _parse_cookie_string(cookie_str: str) -> dict[str, str]:
    cookies: dict[str, str] = {}
    for part in cookie_str.split(";"):
        item = part.strip()
        if not item:
            continue
        if "=" in item:
            k, v = item.split("=", 1)
            cookies[k.strip()] = v.strip()
        else:
            cookies[item] = ""
    return cookies


def parse_curl(curl_cmd: str) -> dict[str, Any]:
    """将 Bash 或 Windows CMD 风格的 cURL 字符串解析为结构化请求字典。"""
    normalized = _normalize_curl_text(curl_cmd)
    tokens = shlex.split(normalized, posix=True)
    if not tokens:
        raise ValueError("无法从输入中解析出有效 cURL 标记。")

    idx = 0
    if tokens[0].lower() in ("curl", "curl.exe"):
        idx = 1

    method: str | None = None
    force_get = False
    url = ""
    headers: dict[str, str] = {}
    cookies: dict[str, str] = {}
    data_parts: list[str] = []

    while idx < len(tokens):
        tok = tokens[idx]
        if tok in ("-G", "--get"):
            force_get = True
            idx += 1
            continue
        if tok in _BOOL_CURL_FLAGS:
            idx += 1
            continue

        if tok in ("-X", "--request") and idx + 1 < len(tokens):
            method = tokens[idx + 1].upper()
            idx += 2
            continue
        if tok.startswith("-X") and len(tok) > 2:
            method = tok[2:].upper()
            idx += 1
            continue

        if tok in ("-H", "--header") and idx + 1 < len(tokens):
            hdr = tokens[idx + 1]
            if ":" in hdr:
                k, v = hdr.split(":", 1)
                k_clean = k.strip()
                v_clean = v.strip()
                if k_clean.lower() == "cookie":
                    cookies.update(_parse_cookie_string(v_clean))
                else:
                    headers[k_clean] = v_clean
            idx += 2
            continue

        if tok in ("-b", "--cookie") and idx + 1 < len(tokens):
            cookies.update(_parse_cookie_string(tokens[idx + 1]))
            idx += 2
            continue

        if tok in ("-A", "--user-agent") and idx + 1 < len(tokens):
            headers["User-Agent"] = tokens[idx + 1]
            idx += 2
            continue

        if tok in ("-e", "--referer") and idx + 1 < len(tokens):
            headers["Referer"] = tokens[idx + 1]
            idx += 2
            continue

        if tok in ("-u", "--user") and idx + 1 < len(tokens):
            headers["Authorization"] = f"Basic {tokens[idx + 1]}"
            idx += 2
            continue

        if tok == "--url" and idx + 1 < len(tokens):
            url = tokens[idx + 1]
            idx += 2
            continue

        if tok in ("-d", "--data", "--data-raw", "--data-binary", "--data-ascii", "--data-urlencode") and idx + 1 < len(tokens):
            data_parts.append(tokens[idx + 1])
            idx += 2
            continue

        if tok in _VALUE_CURL_FLAGS and idx + 1 < len(tokens):
            idx += 2
            continue

        if tok.startswith(("http://", "https://")) and not url:
            url = tok
            idx += 1
            continue

        idx += 1

    if not url:
        raise ValueError("未在 cURL 命令中找到以 http:// 或 https:// 开头的目标 URL。")

    body_raw = "&".join(data_parts) if data_parts else ""
    if force_get:
        final_method = "GET"
    elif method:
        final_method = method
    else:
        final_method = "POST" if body_raw else "GET"

    parsed_url = urllib.parse.urlsplit(url)
    base_url = urllib.parse.urlunsplit((parsed_url.scheme, parsed_url.netloc, parsed_url.path, "", ""))
    query_params = dict(urllib.parse.parse_qsl(parsed_url.query, keep_blank_values=True))

    body_type = "none"
    body_parsed: Any = None
    if body_raw:
        stripped = body_raw.strip()
        if stripped.startswith(("{", "[")):
            try:
                body_parsed = json.loads(stripped)
                body_type = "json"
            except json.JSONDecodeError:
                body_parsed = body_raw
                body_type = "raw"
        elif "=" in stripped and not stripped.startswith("<"):
            body_parsed = dict(urllib.parse.parse_qsl(stripped, keep_blank_values=True))
            body_type = "form"
        else:
            body_parsed = body_raw
            body_type = "raw"

    return {
        "method": final_method,
        "url": url,
        "base_url": base_url,
        "host": parsed_url.netloc,
        "path": parsed_url.path or "/",
        "query_params": query_params,
        "headers": headers,
        "cookies": cookies,
        "body_type": body_type,
        "body_raw": body_raw,
        "body_parsed": body_parsed,
    }


def _flatten_json(obj: Any, prefix: str = "") -> list[tuple[str, str]]:
    items: list[tuple[str, str]] = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            full_key = f"{prefix}.{k}" if prefix else str(k)
            if isinstance(v, (dict, list)):
                items.extend(_flatten_json(v, full_key))
            elif v is not None:
                items.append((full_key, str(v)))
    elif isinstance(obj, list):
        for i, v in enumerate(obj[:5]):  # 仅抽样前 5 项防止超大数组刷屏
            full_key = f"{prefix}[{i}]"
            if isinstance(v, (dict, list)):
                items.extend(_flatten_json(v, full_key))
            elif v is not None:
                items.append((full_key, str(v)))
    return items


def _mask_nested_obj(obj: Any) -> Any:
    if isinstance(obj, dict):
        out: dict[str, Any] = {}
        for k, v in obj.items():
            if _is_sensitive_field(str(k)) and not isinstance(v, (dict, list)):
                out[k] = _mask_secret(str(v))
            else:
                out[k] = _mask_nested_obj(v)
        return out
    if isinstance(obj, list):
        return [_mask_nested_obj(item) for item in obj]
    return obj


def _recommend_lab(location: str, key: str, top_algo: str) -> str:
    low_key = key.lower()
    low_algo = top_algo.lower()
    if "jwt" in low_algo:
        return "L19_jwt_nonce_replay_lab"
    if "sm2" in low_algo or "sm3" in low_algo or "sm4" in low_algo:
        return "L8_guomi_sm2_sm4_gov_lab / L29_multi_field_guomi_capstone_lab"
    if "rsa" in low_algo:
        return "L7_rsa_long_and_hybrid_lab / L27_envelope_oaep_gcm_lab"
    if "aes" in low_algo or "des" in low_algo:
        return "L3_aes_request_response_lab / L20_webcrypto_aes_gcm_promise_lab"
    if location == "Header" or "sign" in low_key:
        return "L6_dynamic_header_hmac_lab / L28_gov_bidding_capstone_lab"
    if "sha-1" in low_algo:
        return "L1_spa2_sha1_token"
    if "base64" in low_algo:
        return "L1_spa2_sha1_token / L17_custom_base64_and_mod_hash_lab"
    return "L6_dynamic_header_hmac_lab"


def _should_inspect_crypto(key: str, value: str, *, is_custom_header: bool = False) -> bool:
    if not value or _is_sensitive_field(key):
        return False
    val = value.strip()
    if len(val) < 8:
        return False
    if val.startswith(("http://", "https://", "Mozilla/", "application/", "text/")):
        return False
    if re.fullmatch(r"\d{1,13}", val):  # 纯数字/时间戳不算密文
        return False
    if is_custom_header:
        return len(val) >= 12 or bool(SUSPECT_KEY_RE.search(key))
    return len(val) >= 16 or bool(SUSPECT_KEY_RE.search(key))


def analyze_curl(curl_cmd: str) -> dict[str, Any]:
    """解析 cURL -> 脱敏敏感凭证 -> 对疑似加密参数跑指纹识别 -> 返回完整规格字典。"""
    parsed = parse_curl(curl_cmd)

    # 1. 脱敏 Query
    masked_query: dict[str, str] = {}
    for k, v in parsed["query_params"].items():
        masked_query[k] = _mask_secret(v) if _is_sensitive_field(k) else v

    # 2. 脱敏 Headers（分离自定义头与常见浏览器头）
    masked_headers: dict[str, str] = {}
    custom_headers: dict[str, str] = {}
    for k, v in parsed["headers"].items():
        if _is_sensitive_header(k):
            masked_val = _mask_secret(v)
            masked_headers[k] = masked_val
            custom_headers[k] = masked_val
        else:
            masked_headers[k] = v
            if k.lower() not in BOILERPLATE_HEADERS:
                custom_headers[k] = v

    # 3. 脱敏 Cookies（100% 不输出任何原始 Cookie 值）
    masked_cookies = {k: _mask_secret(v) for k, v in parsed["cookies"].items()}

    # 4. 脱敏 Body
    masked_body: Any = None
    if parsed["body_type"] == "json":
        masked_body = _mask_nested_obj(parsed["body_parsed"])
    elif parsed["body_type"] == "form":
        masked_body = {
            k: (_mask_secret(v) if _is_sensitive_field(k) else v)
            for k, v in parsed["body_parsed"].items()
        }
    elif parsed["body_type"] == "raw":
        masked_body = f"<RAW_BODY len={len(parsed['body_raw'])}>"

    # 5. 对所有疑似加密/签名字段自动调用 crypto_identifier
    suspect_fields: list[dict[str, Any]] = []

    def _inspect(location: str, field_name: str, raw_val: str, *, is_custom_hdr: bool = False) -> None:
        if not _should_inspect_crypto(field_name, raw_val, is_custom_header=is_custom_hdr):
            return
        try:
            report = identify_sample(raw_val)
        except Exception:
            return
        top1 = report["candidates"][0]
        preview = raw_val if len(raw_val) <= 28 else f"{raw_val[:14]}...{raw_val[-8:]} (len={len(raw_val)})"
        suspect_fields.append(
            {
                "location": location,
                "field": field_name,
                "length": report["raw_length"],
                "value_preview": preview,
                "encoding": report["detected_encoding"],
                "top_guess": top1["name"],
                "confidence": top1["confidence"],
                "algo_script": report["recommended_algorithm_script"],
                "prompt_template": report["recommended_prompt_template"],
                "recommended_lab": _recommend_lab(location, field_name, top1["name"]),
            }
        )

    for k, v in parsed["query_params"].items():
        _inspect("Query", k, v)
    for k, v in parsed["headers"].items():
        if k.lower() not in BOILERPLATE_HEADERS and not _is_sensitive_header(k):
            _inspect("Header", k, v, is_custom_hdr=True)
    if parsed["body_type"] == "json":
        for k, v in _flatten_json(parsed["body_parsed"]):
            _inspect("JSON Body", k, v)
    elif parsed["body_type"] == "form":
        for k, v in parsed["body_parsed"].items():
            _inspect("Form Body", k, v)

    is_graphql = parsed["path"].lower().endswith("/graphql") or (
        parsed["body_type"] == "json"
        and isinstance(parsed["body_parsed"], dict)
        and ("operationName" in parsed["body_parsed"] or "query" in parsed["body_parsed"])
    )

    return {
        "method": parsed["method"],
        "base_url": parsed["base_url"],
        "host": parsed["host"],
        "path": parsed["path"],
        "is_graphql": is_graphql,
        "query_params": masked_query,
        "custom_headers": custom_headers,
        "masked_headers_count": len(masked_headers),
        "cookie_keys": sorted(masked_cookies.keys()),
        "masked_cookies": masked_cookies,
        "body_type": parsed["body_type"],
        "masked_body": masked_body,
        "suspect_fields": suspect_fields,
    }


def format_handoff_card(spec: dict[str, Any]) -> str:
    """生成可直接粘贴给 AI 的脱敏 Markdown Handoff Card。"""
    lines = [
        "## AI 逆向交接卡（由 `toolkit/curl_to_spec.py` 自动解析并脱敏）",
        "",
        "### 1. 接口概要",
        f"- **请求方法**: `{spec['method']}`",
        f"- **基础地址**: `{spec['base_url']}`",
        f"- **请求体类型**: `{spec['body_type']}`" + ("（检测到 GraphQL 接口，参考 `L22_graphql_signed_query_lab`）" if spec["is_graphql"] else ""),
        f"- **Cookie 字段（已 100% 脱敏）**: `{', '.join(spec['cookie_keys']) if spec['cookie_keys'] else '无'}`",
    ]

    if spec["query_params"]:
        lines.extend(["", "### 2. Query 参数（敏感项已脱敏）", "| 参数名 | 示例值 |", "| :--- | :--- |"])
        for k, v in spec["query_params"].items():
            safe_v = v if len(v) <= 64 else f"{v[:56]}...(len={len(v)})"
            lines.append(f"| `{k}` | `{safe_v}` |")

    if spec["custom_headers"]:
        lines.extend(["", "### 3. 关键自定义请求头（认证/Cookie 已脱敏）", "| Header | 值 |", "| :--- | :--- |"])
        for k, v in spec["custom_headers"].items():
            safe_v = v if len(v) <= 64 else f"{v[:56]}...(len={len(v)})"
            lines.append(f"| `{k}` | `{safe_v}` |")

    if spec["masked_body"] is not None:
        lines.extend(["", "### 4. 请求体结构（敏感项已脱敏）", "```json"])
        if isinstance(spec["masked_body"], (dict, list)):
            lines.append(json.dumps(spec["masked_body"], ensure_ascii=False, indent=2)[:800])
        else:
            lines.append(str(spec["masked_body"])[:400])
        lines.append("```")

    lines.append("")
    lines.append("### 5. 疑似加密 / 签名字段自动指纹体检")
    if spec["suspect_fields"]:
        lines.extend(
            [
                "| 位置 | 字段名 | 长度 | 编码 | Top-1 算法推断 | 推荐参考案例 |",
                "| :--- | :--- | :---: | :--- | :--- | :--- |",
            ]
        )
        for sf in spec["suspect_fields"]:
            lines.append(
                f"| {sf['location']} | `{sf['field']}` | {sf['length']} | {sf['encoding']} "
                f"| {sf['top_guess']} ({sf['confidence']}) | `{sf['recommended_lab']}` |"
            )
    else:
        lines.append("- 未检出高熵疑似加密字段（可能为明文接口或仅靠服务端 Cookie 鉴权，建议先用 `requests` 直连测试！）。")

    lines.extend(
        [
            "",
            "### 6. 建议下一步（喂给 AI 之前再补 1 项材料）",
            "- 把本交接卡粘贴给 AI，并配合 `03_prompts/02_JS逆向专项AI提示词库.md`（模板 1/3）或 `03_prompts/06_AI逆向端到端实战脚本库_从Copy_as_cURL到交单.md`；",
            "- 在 Chrome F12 中全局搜索上述可疑字段名或下 XHR 断点，截取关键 30~80 行加密函数片段一起交给 AI 即可。",
        ]
    )
    return "\n".join(lines)


def run_self_test() -> None:
    """内置自测：覆盖 Bash GET、POST JSON + 动态头、Windows CMD ^\" 格式及 100% 凭证脱敏断言。"""
    secret_cookie = "REAL_SECRET_SESSION_99887766"
    secret_bearer = "eyJhbGciOiJIUzI1NiJ9.REAL_SECRET_TOKEN_PAYLOAD.SIGNATURE_XYZ"
    secret_apikey = "sk-live-SUPER-SECRET-KEY-12345"

    # 1. Bash GET cURL（带 SHA1-like token + Cookie + Authorization）
    curl_bash_get = (
        "curl 'https://api.example.com/v1/items?page=1&token=a94a8fe5ccb19ba61c4c0873d391e987982fbbd3' \\\n"
        "  -H 'Accept: application/json' \\\n"
        f"  -H 'Authorization: Bearer {secret_bearer}' \\\n"
        f"  -b 'sid={secret_cookie}; theme=dark' \\\n"
        "  --compressed"
    )
    spec1 = analyze_curl(curl_bash_get)
    card1 = format_handoff_card(spec1)
    assert spec1["method"] == "GET" and spec1["query_params"]["page"] == "1"
    assert any(s["field"] == "token" and "SHA-1" in s["top_guess"] for s in spec1["suspect_fields"])
    assert secret_cookie not in card1 and secret_bearer not in card1

    # 2. Bash POST JSON cURL（带动态 Header MD5 + AES Base64 + X-Api-Key）
    curl_post_json = (
        "curl 'https://portal.example.com/api/tender/list' \\\n"
        "  -H 'Content-Type: application/json' \\\n"
        "  -H 'portal-sign: e10adc3949ba59abbe56e057f20f883e' \\\n"
        f"  -H 'X-Api-Key: {secret_apikey}' \\\n"
        "  --data-raw '{\"page\":1,\"cipher\":\"AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA=\",\"password\":\"myRawPass123\"}'"
    )
    spec2 = analyze_curl(curl_post_json)
    card2 = format_handoff_card(spec2)
    assert spec2["method"] == "POST" and spec2["body_type"] == "json"
    assert any(s["field"] == "portal-sign" and "MD5" in s["top_guess"] for s in spec2["suspect_fields"])
    assert any(s["field"] == "cipher" and "AES" in s["top_guess"] for s in spec2["suspect_fields"])
    assert secret_apikey not in card2 and "myRawPass123" not in card2

    # 3. Windows CMD ^" 风格 cURL（含 SM2 04 前缀参数 + GraphQL 路径）
    sm2_sample = "04" + ("ab" * 64) + ("cd" * 32) + ("ef" * 16)
    curl_win_cmd = (
        'curl ^"https://gov.example.com/graphql^" ^\n'
        '  -H ^"Content-Type: application/json^" ^\n'
        f'  -H ^"Cookie: auth_sid={secret_cookie}^" ^\n'
        f'  --data-raw ^"{{\\"operationName\\":\\"SearchOrders\\",\\"encKey\\":\\"{sm2_sample}\\"}}^"'
    )
    spec3 = analyze_curl(curl_win_cmd)
    card3 = format_handoff_card(spec3)
    assert spec3["method"] == "POST" and spec3["is_graphql"] is True
    assert any(s["field"] == "encKey" and "SM2" in s["top_guess"] for s in spec3["suspect_fields"])
    assert secret_cookie not in card3

    print("=" * 74)
    print("curl_to_spec.py — Bash / POST JSON / Windows CMD & 脱敏安全内置自测")
    print("=" * 74)
    print("  [PASS] 1. Bash GET cURL         -> 识别 SHA-1 token + 100% 脱敏 Cookie/Bearer")
    print("  [PASS] 2. Bash POST JSON cURL   -> 识别 MD5 header + AES cipher + 100% 脱敏 ApiKey/password")
    print("  [PASS] 3. Windows CMD ^\" cURL   -> 识别 GraphQL + SM2(04) encKey + 100% 脱敏 Cookie")
    print("=" * 74)
    print("全部 3/3 项 cURL 解析与脱敏体检自测通过！")


def main() -> None:
    parser = argparse.ArgumentParser(description="Chrome Copy as cURL 一键解析、脱敏与加密指纹体检工具")
    parser.add_argument("--curl", "-c", help="直接传入单行 cURL 命令字符串")
    parser.add_argument("--file", "-f", help="从文本文件读取 Copy as cURL 内容")
    parser.add_argument("--json", action="store_true", help="以 JSON 格式输出脱敏解析规格")
    parser.add_argument("--self-test", action="store_true", help="运行内置解析与脱敏安全自测")
    args = parser.parse_args()

    if args.self_test:
        run_self_test()
        return

    raw_curl = args.curl
    if args.file:
        raw_curl = Path(args.file).read_text(encoding="utf-8")

    if not raw_curl:
        parser.print_help()
        print("\n快速体验: python 02_js_reverse/toolkit/curl_to_spec.py --self-test")
        return

    spec = analyze_curl(raw_curl)
    if args.json:
        print(json.dumps(spec, ensure_ascii=False, indent=2))
    else:
        print(format_handoff_card(spec))


if __name__ == "__main__":
    main()
