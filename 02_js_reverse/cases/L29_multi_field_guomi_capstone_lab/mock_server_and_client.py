"""
L29 毕业压轴靶场 B：4 字段联动政企国密双模式实战（Pure Python gmssl + PersistentNodeWorker sm-crypto）

运行方式（在仓库根目录）：
    .venv/Scripts/python.exe 02_js_reverse/cases/L29_multi_field_guomi_capstone_lab/mock_server_and_client.py

本脚本 100% 本地自闭环（绑定 127.0.0.1 随机空闲端口，绕过系统代理）：
    1. 启动模拟农机补贴/行业指数接口 `POST /api/subsidy/query?page=<p>&sign=<sm3>`（4 页 × 5 条 = 20 条记录），
       同时强制校验 4 个联动字段：Header `X-Uuid` + Query `sign`(SM3) + Body `encKey`(SM2 04/C1C3C2) + Body `parameter`(SM4-CBC)，
       并用同一会话 SM4-CBC 密钥加密响应 `{"code": 0, "data": "<sm4_hex>"}`；
    2. 跨语言基准验算：确认 Python `gmssl` 与 Node `sm-crypto` 在 SM3 摘要与 SM4-CBC 密文上 100% 逐字节一致；
    3. 负向验证：篡改 Query `sign` 1 位 -> 服务端拒收 HTTP 403；
    4. 双模式联采：
       - 模式 A（纯 Python `gmssl`）：采集第 1、2 页（10 条记录，HTTP 200）；
       - 模式 B（Python HTTP + `PersistentNodeWorker` 常驻加载 `guomi_capstone.js`）：采集第 3、4 页（10 条记录，HTTP 200）；
    5. 校验 20 条唯一补贴记录完整还原，退出后断言 `worker.is_alive() is False`（零残留 Node 进程）！
"""

from __future__ import annotations

import hmac
import json
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

CASE_DIR = Path(__file__).resolve().parent
JS_REVERSE_ROOT = CASE_DIR.parents[1]
for p in (str(CASE_DIR), str(JS_REVERSE_ROOT)):
    if p not in sys.path:
        sys.path.insert(0, p)

from guomi_capstone import (
    build_capstone_request,
    compute_query_sign,
    decrypt_capstone_response,
    sm2_decrypt_c1c3c2,
    sm4_cbc_decrypt_hex,
    sm4_cbc_encrypt_hex,
)
from toolkit.node_sign_server import PersistentNodeWorker

CAPSTONE_JS = CASE_DIR / "guomi_capstone.js"

COUNTIES = ["成都市温江区", "绵阳市涪城区", "德阳市广汉市", "眉山市东坡区", "南充市顺庆区"]
MACHINES = ["轮式拖拉机", "联合收割机", "高速插秧机", "植保无人机", "烘干机机组"]

MOCK_SUBSIDY_RECORDS: list[dict[str, Any]] = [
    {
        "record_id": f"SC-NJ-2026-{i:03d}",
        "county": COUNTIES[(i - 1) % len(COUNTIES)],
        "machine": MACHINES[(i - 1) % len(MACHINES)],
        "subsidy_yuan": 4500 + i * 350,
    }
    for i in range(1, 21)
]


class _GuomiCapstoneServer(ThreadingHTTPServer):
    def __init__(self, addr: tuple[str, int], handler_cls: type[BaseHTTPRequestHandler]) -> None:
        super().__init__(addr, handler_cls)
        self.seen_uuids: set[str] = set()


class _GuomiCapstoneHandler(BaseHTTPRequestHandler):
    server: _GuomiCapstoneServer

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
        if parsed.path != "/api/subsidy/query":
            self._send_json(404, {"code": 404, "msg": "not found"})
            return

        qs = urllib.parse.parse_qs(parsed.query)
        try:
            url_page = int(qs.get("page", ["0"])[0])
            query_sign = str(qs.get("sign", [""])[0]).strip().lower()
            req_uuid = str(self.headers.get("X-Uuid", "")).strip()
            ts = int(self.headers.get("X-Ts", "0"))
            length = int(self.headers.get("Content-Length", "0"))
            body = json.loads(self.rfile.read(length).decode("utf-8"))
            enc_key = str(body["encKey"])
            parameter = str(body["parameter"])
        except Exception:
            self._send_json(400, {"code": 400, "msg": "invalid 4-field guomi request"})
            return

        # 1) 校验 Header X-Uuid 非空且防重放
        if not req_uuid or req_uuid in self.server.seen_uuids:
            self._send_json(409, {"code": 409, "msg": "missing or replayed X-Uuid"})
            return

        # 2) 校验 Query sign (SM3 联动 uuid + ts + page + SM3(parameter))
        expected_sign = compute_query_sign(req_uuid, ts, url_page, parameter)
        if not hmac.compare_digest(query_sign, expected_sign):
            self._send_json(403, {"code": 403, "msg": "invalid Query SM3 sign"})
            return

        # 3) SM2 私钥（mode=1 C1C3C2 + 自动剥 04）解包一次性 SM4 会话密钥
        try:
            if not enc_key.lower().startswith("04"):
                raise ValueError("encKey missing 04 uncompressed prefix")
            session_info = json.loads(sm2_decrypt_c1c3c2(enc_key))
            key_hex = str(session_info["key"])
            iv_hex = str(session_info["iv"])
        except Exception:
            self._send_json(403, {"code": 403, "msg": "SM2 encKey decrypt failed"})
            return

        # 4) SM4-CBC 解密 parameter 并验证页码一致性
        try:
            filter_obj = json.loads(sm4_cbc_decrypt_hex(parameter, key_hex, iv_hex))
        except Exception:
            self._send_json(403, {"code": 403, "msg": "SM4 parameter decrypt failed"})
            return

        if int(filter_obj.get("page", -1)) != url_page:
            self._send_json(403, {"code": 403, "msg": "page mismatch between query and encrypted parameter"})
            return

        self.server.seen_uuids.add(req_uuid)
        page_size = max(1, min(10, int(filter_obj.get("pageSize", 5))))
        start = (url_page - 1) * page_size
        items = MOCK_SUBSIDY_RECORDS[start : start + page_size]

        # 5) 使用同一次请求的 SM4 会话密钥加密业务响应
        resp_plain = json.dumps(
            {"page": url_page, "total": len(MOCK_SUBSIDY_RECORDS), "items": items},
            ensure_ascii=False,
        )
        enc_resp = sm4_cbc_encrypt_hex(resp_plain, key_hex, iv_hex)
        self._send_json(200, {"code": 0, "msg": "ok", "data": enc_resp})


def _post_guomi(
    base_url: str,
    query: dict[str, Any],
    headers: dict[str, str],
    body: dict[str, Any],
) -> tuple[int, dict[str, Any]]:
    qs = urllib.parse.urlencode(query)
    url = f"{base_url}/api/subsidy/query?{qs}"
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    hdrs = {"Content-Type": "application/json"}
    hdrs.update(headers)
    req = urllib.request.Request(
        url,
        data=json.dumps(body).encode("utf-8"),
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

    server = _GuomiCapstoneServer(("127.0.0.1", 0), _GuomiCapstoneHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base_url = f"http://127.0.0.1:{port}"

    worker_ref: PersistentNodeWorker | None = None
    try:
        now_ts = int(time.time())
        fixed_uuid = "11223344556677889900aabbccddeeff"
        fixed_key = "0123456789abcdef0123456789abcdef"
        fixed_iv = "fedcba9876543210fedcba9876543210"
        parity_filter = {"page": 1, "pageSize": 5, "province": "四川", "year": 2026}

        # 1) 打开单个常驻 PersistentNodeWorker，先做跨语言 SM3 & SM4-CBC 逐字节一致性验算
        py_parity = build_capstone_request(
            parity_filter,
            1,
            now_ts,
            uuid_str=fixed_uuid,
            session_key_hex=fixed_key,
            session_iv_hex=fixed_iv,
        )

        all_records: list[dict[str, Any]] = []
        seen_ids: set[str] = set()

        with PersistentNodeWorker(CAPSTONE_JS) as worker:
            worker_ref = worker
            node_parity = worker.call(
                "buildCapstoneRequest",
                parity_filter,
                1,
                now_ts,
                fixed_uuid,
                fixed_key,
                fixed_iv,
            )
            assert py_parity["body"]["parameter"] == node_parity["body"]["parameter"], "SM4-CBC 跨语言密文不一致！"
            assert py_parity["query"]["sign"] == node_parity["query"]["sign"], "SM3 Query 签名跨语言不一致！"

            # 2) 负向验证：篡改 Query sign 1 位 -> 服务端拒收 HTTP 403
            tampered_query = dict(py_parity["query"])
            tampered_query["sign"] = ("0" if tampered_query["sign"][0] != "0" else "1") + tampered_query["sign"][1:]
            st_bad, _ = _post_guomi(base_url, tampered_query, py_parity["headers"], py_parity["body"])
            assert st_bad == 403, f"篡改 Query sign 预期返回 403，实际 HTTP {st_bad}"

            # 3) 模式 A：纯 Python gmssl 采集第 1、2 页（10 条记录）
            for page in (1, 2):
                flt = {"page": page, "pageSize": 5, "province": "四川", "year": 2026}
                req_a = build_capstone_request(flt, page, now_ts + page)
                st, resp = _post_guomi(base_url, req_a["query"], req_a["headers"], req_a["body"])
                if st != 200 or resp.get("code") != 0:
                    raise AssertionError(f"Mode A 第 {page} 页失败: HTTP {st}, {resp}")
                plain = decrypt_capstone_response(resp["data"], req_a["sessionKeyHex"], req_a["sessionIvHex"])
                for row in plain["items"]:
                    if row["record_id"] not in seen_ids:
                        seen_ids.add(row["record_id"])
                        all_records.append(row)

            # 4) 模式 B：Python HTTP + PersistentNodeWorker(sm-crypto) 采集第 3、4 页（10 条记录）
            for page in (3, 4):
                flt = {"page": page, "pageSize": 5, "province": "四川", "year": 2026}
                req_b = worker.call("buildCapstoneRequest", flt, page, now_ts + page)
                st, resp = _post_guomi(base_url, req_b["query"], req_b["headers"], req_b["body"])
                if st != 200 or resp.get("code") != 0:
                    raise AssertionError(f"Mode B 第 {page} 页失败: HTTP {st}, {resp}")
                plain = worker.call(
                    "decryptCapstoneResponse", resp["data"], req_b["sessionKeyHex"], req_b["sessionIvHex"]
                )
                for row in plain["items"]:
                    if row["record_id"] not in seen_ids:
                        seen_ids.add(row["record_id"])
                        all_records.append(row)

        assert worker_ref is not None and not worker_ref.is_alive(), "PersistentNodeWorker 退出后未回收！"
        assert len(all_records) == 20, f"预期采回 20 条唯一补贴记录，实际 {len(all_records)} 条"

        print("[L29 毕业压轴靶场 B | 4字段联动国密 SM2+SM3+SM4 双模式采集] PASS")
        print("  跨语言互验     : Python(gmssl) == Node(sm-crypto) SM3 & SM4-CBC 100% 逐字节一致")
        print(f"  负向拦截校验   : 篡改 Query SM3 sign 1位 -> 服务端拒收 HTTP {st_bad}")
        print("  双模式4页全通  : 模式A纯Python(P1-P2, 200) + 模式B常驻Node(P3-P4, 200, 已回收零残留)")
        print(
            f"  采集汇总样本   : 共 {len(all_records)} 条唯一补贴记录 | "
            f"[{all_records[0]['record_id']}] {all_records[0]['county']}-{all_records[0]['machine']}(¥{all_records[0]['subsidy_yuan']}) .. "
            f"[{all_records[-1]['record_id']}]"
        )
    finally:
        server.shutdown()
        server.server_close()


if __name__ == "__main__":
    main()
