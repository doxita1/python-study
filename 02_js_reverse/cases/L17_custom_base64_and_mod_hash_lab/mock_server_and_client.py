"""
L17 实战验证脚本：本地魔改算法靶场（标准库吃 403 -> diff_debugger 确诊 -> maketrans + NodeRunner 拿 200）

运行方式（在仓库根目录）：
    .venv/Scripts/python.exe 02_js_reverse/cases/L17_custom_base64_and_mod_hash_lab/mock_server_and_client.py

本脚本 100% 本地闭环（绑定 127.0.0.1 随机空闲端口，绕过系统代理）：
    1. 启动模拟加密查询接口 POST /api/v1/modified/query（要求自定义 Base64 载荷 + 魔改 IV MD5 签名）；
    2. 负向测试：使用 Python 标准 `base64` + 标准 `hashlib.md5` 发请求 -> 服务端拒收 HTTP 403；
    3. 排错诊断：调用 `toolkit/diff_debugger.py` 对同一明文对比标准 MD5 vs 魔改 MD5，确诊底层常量被改；
    4. 正向采集：混合方案（纯 Python `maketrans` 自定义 Base64 + `NodeRunner` 魔改 MD5）连续抓 2 页 HTTP 200，
       并用纯 Python `custom_b64_decode` 解密还原响应业务数据！
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import sys
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

CASE_DIR = Path(__file__).resolve().parent
if str(CASE_DIR) not in sys.path:
    sys.path.insert(0, str(CASE_DIR))

from solution import (
    build_hybrid_request,
    custom_b64_decode,
    custom_b64_encode,
    diagnose_md5_modification,
    node_modified_md5,
)

MOCK_EQUITY_LISTINGS: list[dict[str, Any]] = [
    {"proj_id": "EQ-2026-01", "title": "省属冷链物流中心股权转让项目", "base_price_wan": 480.0},
    {"proj_id": "EQ-2026-02", "title": "新能源充电场站运营权挂牌公告", "base_price_wan": 215.5},
    {"proj_id": "EQ-2026-03", "title": "智慧农机仓储基地资产包招商", "base_price_wan": 630.0},
    {"proj_id": "EQ-2026-04", "title": "工业园区光伏屋顶收益权转让", "base_price_wan": 190.0},
]


class _ModifiedAlgoHandler(BaseHTTPRequestHandler):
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
        if self.path != "/api/v1/modified/query":
            self._send_json(404, {"code": 404, "msg": "not found"})
            return

        length = int(self.headers.get("Content-Length", "0"))
        try:
            req_body = json.loads(self.rfile.read(length).decode("utf-8"))
            payload = str(req_body["payload"])
            sign = str(req_body["sign"])
        except Exception:
            self._send_json(400, {"code": 400, "msg": "bad request body"})
            return

        # 1) 校验魔改 MD5 签名（标准 hashlib.md5 必然无法通过）
        expected_sign = node_modified_md5(f"{payload}|L17_MOD_SALT")
        if not hmac.compare_digest(sign, expected_sign):
            self._send_json(403, {"code": 403, "msg": "invalid modified-MD5 signature"})
            return

        # 2) 用自定义码表解开 payload（标准 Base64 必然解出乱码或报错）
        try:
            query = json.loads(custom_b64_decode(payload))
        except Exception:
            self._send_json(403, {"code": 403, "msg": "invalid custom-Base64 payload"})
            return

        page = max(1, int(query.get("page", 1)))
        start = (page - 1) * 2
        items = MOCK_EQUITY_LISTINGS[start : start + 2]

        # 3) 响应同样使用自定义 Base64 编码返回
        resp_plain = json.dumps({"page": page, "total": len(MOCK_EQUITY_LISTINGS), "items": items}, ensure_ascii=False)
        self._send_json(200, {"code": 0, "msg": "ok", "data": custom_b64_encode(resp_plain)})


def _post_local_json(url: str, body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    req = urllib.request.Request(
        url,
        data=json.dumps(body).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with opener.open(req, timeout=5) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as err:
        return err.code, json.loads(err.read().decode("utf-8"))


def main() -> None:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")

    server = ThreadingHTTPServer(("127.0.0.1", 0), _ModifiedAlgoHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    endpoint = f"http://127.0.0.1:{port}/api/v1/modified/query"

    try:
        now_ts = int(time.time())

        # 1) 负向验证：用标准 base64 + 标准 hashlib.md5 必然被服务端 403 拒收
        raw_json = json.dumps({"page": 1, "ts": now_ts}, separators=(",", ":"))
        std_payload = base64.b64encode(raw_json.encode("utf-8")).decode("ascii")
        std_sign = hashlib.md5(f"{std_payload}|L17_MOD_SALT".encode("utf-8")).hexdigest()
        bad_status, _ = _post_local_json(endpoint, {"payload": std_payload, "sign": std_sign})
        if bad_status != 403:
            raise AssertionError(f"标准算法请求预期应返回 403，实际 HTTP {bad_status}")

        # 2) 用 toolkit/diff_debugger.py 确诊 MD5 魔改（长度同为 32 但内容从头分歧）
        diag = diagnose_md5_modification("123456")
        diff_code = diag["diff_report"]["issues"][0]["code"]
        diff_idx = diag["diff_report"]["first_divergence"]["index"]

        # 3) 正向采集：混合方案（纯 Python maketrans + NodeRunner 魔改 MD5）抓 2 页全部 HTTP 200
        all_items: list[dict[str, Any]] = []
        signs: list[str] = []
        for page in (1, 2):
            req_body = build_hybrid_request({"page": page, "ts": now_ts + page})
            status, resp_json = _post_local_json(endpoint, req_body)
            if status != 200 or resp_json.get("code") != 0:
                raise AssertionError(f"第 {page} 页请求失败: HTTP {status}, {resp_json}")
            decoded_data = json.loads(custom_b64_decode(resp_json["data"]))
            all_items.extend(decoded_data["items"])
            signs.append(req_body["sign"])

        print("[L17 魔改算法实战 | 自定义 Base64 码表 + 魔改 IV MD5] PASS")
        print(f"  标准库踩坑对照 : 标准 base64 + hashlib.md5 -> 服务端拒收 HTTP {bad_status}")
        print(
            f"  2分钟魔改确诊  : MD5('123456') 标准={diag['std_md5'][:10]}... vs 目标={diag['mod_md5'][:10]}... "
            f"(diff_debugger={diff_code}, idx={diff_idx})"
        )
        print(f"  混合降维通关   : maketrans(Py) + NodeRunner(JS魔改MD5) -> Page 1 & Page 2 全部 HTTP 200")
        print(f"  魔改签名样本   : P1={signs[0]} | P2={signs[1][:16]}...")
        print(
            f"  解码采回数据   : 共 {len(all_items)} 条 -> "
            + " / ".join(f"{it['proj_id']}:{it['title']}" for it in all_items[:2])
        )
    finally:
        server.shutdown()
        server.server_close()


if __name__ == "__main__":
    main()
