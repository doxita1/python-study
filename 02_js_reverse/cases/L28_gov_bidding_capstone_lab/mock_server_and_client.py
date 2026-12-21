"""
L28 毕业综合靶场 A：政企招投标平台（Webpack portal-sign + AES-CBC 密文响应 + PersistentNodeWorker 5页高速采集）

运行方式（在仓库根目录）：
    .venv/Scripts/python.exe 02_js_reverse/cases/L28_gov_bidding_capstone_lab/mock_server_and_client.py

本脚本 100% 本地自闭环（绑定 127.0.0.1 随机空闲端口，绕过系统代理）：
    1. 启动模拟省级公共资源交易接口 `POST /api/portal/ggzy/list`（共 5 页 × 5 条 = 25 条招标公告）；
    2. 严格校验大写 MD5 请求头 `portal-sign` + `X-Ts`，篡改或缺失即返回 HTTP 403；
    3. 响应体采用 `{"Code": 200, "Data": "<Base64 AES-128-CBC 密文>"}` 格式；
    4. 客户端使用常驻管道 **`PersistentNodeWorker`**（仅拉起 1 个 Node 进程），高速完成全部 5 页签名与密文解密，
       校验 25 条公告唯一去重与字段完整性，退出后断言 `worker.is_alive() is False`（零残留 Node 进程）！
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

from Crypto.Cipher import AES
from Crypto.Util.Padding import pad

CASE_DIR = Path(__file__).resolve().parent
JS_REVERSE_ROOT = CASE_DIR.parents[1]
if str(JS_REVERSE_ROOT) not in sys.path:
    sys.path.insert(0, str(JS_REVERSE_ROOT))

from toolkit.node_sign_server import PersistentNodeWorker

SIGNER_JS = CASE_DIR / "webpack_portal_signer.js"

PORTAL_SALT = "FJ_SX_PORTAL_SALT_2026"
AES_KEY = b"L28_GOV_BID_KEY6"
AES_IV = b"L28_GOV_BID_IV06"

REGIONS = ["福州", "厦门", "泉州", "太原", "晋中"]
CATEGORIES = ["市政工程", "智慧政务", "医疗设备", "农田水利", "校园信息化"]

MOCK_TENDERS: list[dict[str, Any]] = [
    {
        "notice_id": f"GGZY-2026-{idx:03d}",
        "region": REGIONS[(idx - 1) % len(REGIONS)],
        "category": CATEGORIES[(idx - 1) % len(CATEGORIES)],
        "title": f"{REGIONS[(idx - 1) % len(REGIONS)]}市第{idx:02d}号{CATEGORIES[(idx - 1) % len(CATEGORIES)]}公开招标公告",
        "budget_wan": round(35.0 + idx * 12.5, 1),
    }
    for idx in range(1, 26)
]


def _server_expected_portal_sign(params: dict[str, Any], ts: int) -> str:
    keys = sorted(k for k, v in params.items() if v is not None and v != "")
    canon = "&".join(f"{k}={params[k]}" for k in keys)
    raw = f"{canon}&ts={ts}&salt={PORTAL_SALT}"
    return hashlib.md5(raw.encode("utf-8")).hexdigest().upper()


def _server_encrypt_data(obj: dict[str, Any]) -> str:
    raw = json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    cipher = AES.new(AES_KEY, AES.MODE_CBC, AES_IV)
    return base64.b64encode(cipher.encrypt(pad(raw, 16))).decode("ascii")


class _PortalBiddingHandler(BaseHTTPRequestHandler):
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
        if self.path != "/api/portal/ggzy/list":
            self._send_json(404, {"Code": 404, "Msg": "not found"})
            return

        length = int(self.headers.get("Content-Length", "0"))
        try:
            params = json.loads(self.rfile.read(length).decode("utf-8"))
        except Exception:
            self._send_json(400, {"Code": 400, "Msg": "invalid json"})
            return

        got_sign = str(self.headers.get("portal-sign", "")).strip()
        ts_raw = str(self.headers.get("X-Ts", "")).strip()
        if not got_sign or not ts_raw.isdigit():
            self._send_json(403, {"Code": 403, "Msg": "missing portal-sign or X-Ts"})
            return

        expected = _server_expected_portal_sign(params, int(ts_raw))
        if not hmac.compare_digest(got_sign, expected):
            self._send_json(403, {"Code": 403, "Msg": "invalid portal-sign"})
            return

        page_no = max(1, int(params.get("pageNo", 1)))
        page_size = max(1, min(20, int(params.get("pageSize", 5))))
        start = (page_no - 1) * page_size
        page_rows = MOCK_TENDERS[start : start + page_size]

        enc_data = _server_encrypt_data({"pageNo": page_no, "total": len(MOCK_TENDERS), "rows": page_rows})
        self._send_json(200, {"Code": 200, "Msg": "ok", "Data": enc_data})


def _post_portal(url: str, body: dict[str, Any], headers: dict[str, str]) -> tuple[int, dict[str, Any]]:
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    hdrs = {"Content-Type": "application/json"}
    hdrs.update(headers)
    req = urllib.request.Request(
        url,
        data=json.dumps(body, ensure_ascii=False).encode("utf-8"),
        headers=hdrs,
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

    server = ThreadingHTTPServer(("127.0.0.1", 0), _PortalBiddingHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    endpoint = f"http://127.0.0.1:{port}/api/portal/ggzy/list"

    worker_ref: PersistentNodeWorker | None = None
    try:
        now_ts = int(time.time())

        # 1) 负向验证：篡改 portal-sign 应被后端 403 拒收
        bad_status, _ = _post_portal(
            endpoint,
            {"kind": "GCJS", "pageNo": 1, "pageSize": 5},
            {"portal-sign": "0" * 32, "X-Ts": str(now_ts)},
        )
        assert bad_status == 403, f"篡改 portal-sign 预期返回 403，实际 HTTP {bad_status}"

        # 2) 使用单个常驻 PersistentNodeWorker 高速签发并解密全部 5 页（25 条招投标公告）
        t0 = time.perf_counter()
        collected: list[dict[str, Any]] = []
        seen_ids: set[str] = set()
        first_sign = ""

        with PersistentNodeWorker(SIGNER_JS) as worker:
            worker_ref = worker
            worker_pid = worker.pid
            for page_no in range(1, 6):
                params = {"kind": "GCJS", "pageNo": page_no, "pageSize": 5}
                hdrs = worker.call("signPortalRequest", params, now_ts + page_no)
                if page_no == 1:
                    first_sign = hdrs["portal-sign"]

                status, resp = _post_portal(endpoint, params, hdrs)
                if status != 200 or resp.get("Code") != 200:
                    raise AssertionError(f"第 {page_no} 页请求失败: HTTP {status}, {resp}")

                decrypted = worker.call("decryptPortalData", resp["Data"])
                for row in decrypted["rows"]:
                    if row["notice_id"] not in seen_ids:
                        seen_ids.add(row["notice_id"])
                        collected.append(row)

        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        assert worker_ref is not None and not worker_ref.is_alive(), "PersistentNodeWorker 退出后未关闭！"
        assert len(collected) == 25, f"预期采回 25 条唯一公告，实际 {len(collected)} 条"

        print("[L28 毕业综合靶场 A | 政企招投标 Webpack portal-sign + AES-CBC + PersistentNodeWorker] PASS")
        print(f"  负向校验     : 篡改 portal-sign -> 服务端拒收 HTTP {bad_status}")
        print(
            f"  常驻管道高速 : 单一 Node Worker (pid={worker_pid}, 退出后已回收) 完成 5页加签+解密 耗时 {elapsed_ms:.1f}ms"
        )
        print(f"  采集去重统计 : 5/5 页全部 HTTP 200 | 共采回 {len(collected)} 条唯一招标公告 | 首签={first_sign}")
        print(
            f"  公告样本     : [{collected[0]['notice_id']}] {collected[0]['title']} (预算 ¥{collected[0]['budget_wan']}万) | "
            f"[{collected[-1]['notice_id']}] {collected[-1]['region']}"
        )
    finally:
        server.shutdown()
        server.server_close()


if __name__ == "__main__":
    main()
