"""
L41 实战案例：AWS SigV4 / 腾讯云 TC3 多级派生规范签名全链路验证靶场

运行方式（在仓库根目录）：
    .venv/Scripts/python.exe 02_js_reverse/cases/L41_hmac_aws_sigv4_style_lab/mock_server_and_client.py

本靶场完整验证：
    1. Python (sigv4_signer.py) vs Node (NodeRunner -> sigv4_signer.js) 4 步输出 100% 逐字节一致；
    2. 负向验证：篡改 Body 1 字节 -> HTTP 403；遗漏必签头 content-type -> HTTP 403；
    3. 正向采集：第 1 页用纯 Python 签名 (HTTP 200)，第 2 页用 NodeRunner 签名 (HTTP 200)！
"""

from __future__ import annotations

import json
import re
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

MODULE_ROOT = Path(__file__).resolve().parents[2]
if str(MODULE_ROOT) not in sys.path:
    sys.path.insert(0, str(MODULE_ROOT))

from toolkit.node_runner import NodeRunner

from sigv4_signer import ALGORITHM, DEFAULT_SERVICE, sign_sigv4_request

CASE_DIR = Path(__file__).resolve().parent
SIGV4_JS = CASE_DIR / "sigv4_signer.js"
API_URI = "/api/v4/cloud/resources"
REQUIRED_SIGNED_HEADERS = {"content-type", "host", "x-sigv4-ts"}

MOCK_CLOUD_RESOURCES: list[dict[str, Any]] = [
    {"res_id": f"CVM-{i:04d}", "name": name, "zone": zone, "cpu": cpu}
    for i, (name, zone, cpu) in enumerate(
        [
            ("华东数据采集调度节点-01", "cn-east-1", 8),
            ("华东高并发异步Worker-02", "cn-east-1", 16),
            ("对象存储归档网关-03", "cn-east-2", 4),
            ("华南日志审计分析节点-04", "cn-south-1", 8),
            ("华北多级签名鉴权网关-05", "cn-north-1", 16),
            ("西北冷备数据仓库-06", "cn-west-1", 32),
        ],
        start=1,
    )
]

_AUTH_RE = re.compile(
    rf"^{re.escape(ALGORITHM)}\s+Credential=([^,\s]+),\s*SignedHeaders=([^,\s]+),\s*Signature=([0-9a-f]{{64}})$"
)


class _SigV4CloudHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: Any) -> None:
        return

    def _send_json(self, status: int, body: dict[str, Any]) -> None:
        raw = json.dumps(body, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_POST(self) -> None:
        parsed = urllib.parse.urlsplit(self.path)
        if parsed.path != API_URI:
            self._send_json(404, {"code": 404, "msg": "not found"})
            return

        length = int(self.headers.get("Content-Length", "0"))
        raw_body = self.rfile.read(length).decode("utf-8")

        auth_hdr = self.headers.get("Authorization", "")
        match = _AUTH_RE.match(auth_hdr)
        if not match:
            self._send_json(403, {"code": 403, "msg": "malformed Authorization header"})
            return

        _cred, signed_headers_str, recv_sig = match.groups()
        signed_header_list = [h.strip().lower() for h in signed_headers_str.split(";") if h.strip()]
        if not REQUIRED_SIGNED_HEADERS.issubset(set(signed_header_list)):
            self._send_json(403, {"code": 403, "msg": "missing_required_signed_header"})
            return

        ts_str = self.headers.get("X-Sigv4-Ts", "")
        try:
            if abs(int(time.time()) - int(ts_str)) > 60:
                self._send_json(401, {"code": 401, "msg": "timestamp_expired"})
                return
        except ValueError:
            self._send_json(401, {"code": 401, "msg": "invalid_timestamp"})
            return

        # 仅取 SignedHeaders 列出的请求头重新拼装并验签
        subset_headers = {h: self.headers.get(h, "") for h in signed_header_list}
        query_dict = dict(urllib.parse.parse_qsl(parsed.query, keep_blank_values=True))
        expected = sign_sigv4_request(
            method="POST",
            uri=parsed.path,
            query=query_dict,
            headers=subset_headers,
            body=raw_body,
            timestamp=ts_str,
            service=DEFAULT_SERVICE,
        )
        if recv_sig != expected["signature"]:
            self._send_json(403, {"code": 403, "msg": "signature_mismatch"})
            return

        payload = json.loads(raw_body)
        page = max(1, int(payload.get("page", 1)))
        size = max(1, min(10, int(payload.get("page_size", 3))))
        start = (page - 1) * size
        self._send_json(
            200,
            {"code": 0, "page": page, "total": len(MOCK_CLOUD_RESOURCES), "items": MOCK_CLOUD_RESOURCES[start : start + size]},
        )


def _post_local(
    base_url: str,
    uri: str,
    query: dict[str, Any],
    raw_body: str,
    headers: dict[str, str],
) -> tuple[int, dict[str, Any]]:
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    qs = urllib.parse.urlencode(query, quote_via=urllib.parse.quote)
    req = urllib.request.Request(
        f"{base_url}{uri}?{qs}",
        data=raw_body.encode("utf-8"),
        headers=headers,
        method="POST",
    )
    try:
        with opener.open(req, timeout=5) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as err:
        return err.code, json.loads(err.read().decode("utf-8"))


def main() -> None:
    server = ThreadingHTTPServer(("127.0.0.1", 0), _SigV4CloudHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    host_header = f"127.0.0.1:{port}"
    base_url = f"http://{host_header}"
    runner = NodeRunner(SIGV4_JS)

    try:
        now_ts = int(time.time())
        query_p1 = {"region": "cn east", "page": 1}
        body_p1 = json.dumps({"page": 1, "page_size": 3}, separators=(",", ":"))
        base_headers = {"Host": host_header, "Content-Type": "application/json"}

        # 1) 验证 Python == Node 4 步输出（含 CanonicalRequest、StringToSign、Authorization）逐字节一致
        py_sig = sign_sigv4_request(
            method="POST", uri=API_URI, query=query_p1, headers=base_headers, body=body_p1, timestamp=now_ts
        )
        js_sig = runner.call(
            "signSigV4Request",
            {
                "method": "POST",
                "uri": API_URI,
                "query": query_p1,
                "headers": base_headers,
                "body": body_p1,
                "timestamp": now_ts,
            },
        )
        assert py_sig["canonical_request"] == js_sig["canonical_request"]
        assert py_sig["string_to_sign"] == js_sig["string_to_sign"]
        assert py_sig["authorization"] == js_sig["authorization"]

        # 2) 负向验证 A：篡改 Body 导致 PayloadHash 失配 -> HTTP 403
        hdrs_p1 = {**base_headers, "X-Sigv4-Ts": py_sig["ts"], "Authorization": py_sig["authorization"]}
        tampered_st, tampered_resp = _post_local(
            base_url, API_URI, query_p1, json.dumps({"page": 99, "page_size": 3}, separators=(",", ":")), hdrs_p1
        )
        assert tampered_st == 403

        # 负向验证 B：SignedHeaders 遗漏 content-type -> HTTP 403
        missing_hdr_sig = sign_sigv4_request(
            method="POST", uri=API_URI, query=query_p1, headers={"Host": host_header}, body=body_p1, timestamp=now_ts
        )
        missing_st, missing_resp = _post_local(
            base_url,
            API_URI,
            query_p1,
            body_p1,
            {**base_headers, "X-Sigv4-Ts": missing_hdr_sig["ts"], "Authorization": missing_hdr_sig["authorization"]},
        )
        assert missing_st == 403 and missing_resp.get("msg") == "missing_required_signed_header"

        # 3) 正向采集：第 1 页纯 Python，第 2 页 NodeRunner -> 全部 HTTP 200
        st1, res1 = _post_local(base_url, API_URI, query_p1, body_p1, hdrs_p1)
        assert st1 == 200

        query_p2 = {"region": "cn east", "page": 2}
        body_p2 = json.dumps({"page": 2, "page_size": 3}, separators=(",", ":"))
        js_sig_p2 = runner.call(
            "signSigV4Request",
            {
                "method": "POST",
                "uri": API_URI,
                "query": query_p2,
                "headers": base_headers,
                "body": body_p2,
                "timestamp": int(time.time()),
            },
        )
        hdrs_p2 = {**base_headers, "X-Sigv4-Ts": js_sig_p2["ts"], "Authorization": js_sig_p2["authorization"]}
        st2, res2 = _post_local(base_url, API_URI, query_p2, body_p2, hdrs_p2)
        assert st2 == 200

        all_items = res1["items"] + res2["items"]
        print("[L41 云厂商 AWS SigV4 / TC3 多级派生签名靶场] 全链路验证 PASS")
        print(f"  跨端4步对齐: CanonicalRequest / StringToSign / Authorization Python == Node PASS")
        print(f"  风控拦截   : 篡改Body -> HTTP {tampered_st} ({tampered_resp.get('msg')}) | 漏签Header -> HTTP {missing_st}")
        print(f"  双页采集   : 纯Python(p1)->HTTP {st1} | NodeRunner(p2)->HTTP {st2} (共 {len(all_items)} 台云资源)")
        for idx, row in enumerate([res1["items"][0], res2["items"][0]], start=1):
            print(f"    {idx}. [{row['res_id']}] {row['name']} | {row['zone']} | {row['cpu']} vCPU")
    finally:
        server.shutdown()
        server.server_close()


if __name__ == "__main__":
    main()
