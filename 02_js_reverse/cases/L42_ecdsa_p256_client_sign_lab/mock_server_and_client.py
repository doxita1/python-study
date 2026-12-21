"""
L42 实战案例：客户端 ECDSA (P-256 / SHA-256) + ASN.1 DER vs IEEE P1363 (64B) 全链路靶场

运行方式（在仓库根目录）：
    .venv/Scripts/python.exe 02_js_reverse/cases/L42_ecdsa_p256_client_sign_lab/mock_server_and_client.py

本靶场完整演示高安全客户端 ECDSA 签名的 4 个关键验证：
    1. Python (der_to_p1363) 与 Node (crypto.subtle) 双向交叉验签 100% 互通；
    2. 踩坑复现：直接发送 Python 默认 ASN.1 DER (70~72B) 签名 -> 服务端拒收 HTTP 400 (invalid_sig_format)；
    3. 篡改验签拦截：修改 Body 1 字节 -> 服务端拒收 HTTP 403 (invalid_ecdsa_signature)；
    4. 正向双端采集：第 1 页用 Python P1363 签名 (HTTP 200)，第 2 页用 Node crypto.subtle 签名 (HTTP 200)！
"""

from __future__ import annotations

import base64
import json
import sys
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

MODULE_ROOT = Path(__file__).resolve().parents[2]
if str(MODULE_ROOT) not in sys.path:
    sys.path.insert(0, str(MODULE_ROOT))

from toolkit.node_runner import NodeRunner

from ecdsa_sign import (
    generate_p256_keypair,
    sign_der_b64,
    sign_p1363_b64,
    verify_p1363_b64,
)

CASE_DIR = Path(__file__).resolve().parent
ECDSA_JS = CASE_DIR / "ecdsa_sign.js"
API_PATH = "/api/v5/signed-tx"

MOCK_TX_LIST: list[dict[str, Any]] = [
    {"tx_id": f"TX-2026-{i:04d}", "asset": asset, "amount": amt}
    for i, (asset, amt) in enumerate(
        [
            ("清结算电子凭证 #1", 12500.0),
            ("供应链应收确权单 #2", 48000.0),
            ("政务电子签章存证 #3", 3200.0),
            ("跨境贸易结算单 #4", 91400.0),
            ("企业对公回执校验 #5", 7600.0),
            ("电子保函验签回单 #6", 65000.0),
        ],
        start=1,
    )
]


class _EcdsaTxHandler(BaseHTTPRequestHandler):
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
        if self.path != API_PATH:
            self._send_json(404, {"code": 404, "msg": "not found"})
            return

        length = int(self.headers.get("Content-Length", "0"))
        raw_body = self.rfile.read(length).decode("utf-8")

        pub_b64 = self.headers.get("X-Client-Pub", "")
        sig_b64 = self.headers.get("X-Ecdsa-Sig", "")
        ts_str = self.headers.get("X-Timestamp", "")
        if not pub_b64 or not sig_b64 or not ts_str:
            self._send_json(403, {"code": 403, "msg": "missing ecdsa headers"})
            return

        # 严格校验 64 字节 IEEE P1363 签名格式（拒绝未转换的 70~72B ASN.1 DER！）
        try:
            sig_raw = base64.b64decode(sig_b64)
        except Exception:
            self._send_json(400, {"code": 400, "msg": "invalid_sig_format"})
            return
        if len(sig_raw) != 64:
            self._send_json(
                400,
                {"code": 400, "msg": f"invalid_sig_format: expected 64B P1363, got {len(sig_raw)}B"},
            )
            return

        signing_msg = f"{self.path}|{ts_str}|{raw_body}"
        if not verify_p1363_b64(signing_msg, sig_b64, pub_b64):
            self._send_json(403, {"code": 403, "msg": "invalid_ecdsa_signature"})
            return

        payload = json.loads(raw_body)
        page = max(1, int(payload.get("page", 1)))
        size = max(1, min(10, int(payload.get("page_size", 3))))
        start = (page - 1) * size
        self._send_json(
            200,
            {"code": 0, "page": page, "total": len(MOCK_TX_LIST), "items": MOCK_TX_LIST[start : start + size]},
        )


def _post_local(url: str, raw_body: str, headers: dict[str, str]) -> tuple[int, dict[str, Any]]:
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    req = urllib.request.Request(
        url,
        data=raw_body.encode("utf-8"),
        headers={"Content-Type": "application/json", **headers},
        method="POST",
    )
    try:
        with opener.open(req, timeout=8) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as err:
        return err.code, json.loads(err.read().decode("utf-8"))


def main() -> None:
    server = ThreadingHTTPServer(("127.0.0.1", 0), _EcdsaTxHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    endpoint = f"http://127.0.0.1:{port}{API_PATH}"
    runner = NodeRunner(ECDSA_JS)

    try:
        py_kp = generate_p256_keypair()
        js_kp = runner.call("generateP256Keypair")

        now_ts = str(int(time.time()))
        body_p1 = json.dumps({"page": 1, "page_size": 3}, separators=(",", ":"))
        msg_p1 = f"{API_PATH}|{now_ts}|{body_p1}"

        # 1) 跨语言双向交叉验签：Node 验 Python P1363 签名 & Python 验 Node crypto.subtle 签名！
        py_sig_p1363 = sign_p1363_b64(msg_p1, py_kp["private_pem"])
        js_sig_p1363 = runner.call("signP1363WebCrypto", msg_p1, js_kp["private_jwk"])
        assert runner.call("verifyP1363WebCrypto", msg_p1, py_sig_p1363, py_kp["public_spki_b64"]) is True
        assert verify_p1363_b64(msg_p1, js_sig_p1363, js_kp["public_spki_b64"]) is True

        # 2) 踩坑演示：直接把 Python 默认 70~72B DER 签名发给只认 64B P1363 的后端 -> HTTP 400!
        py_raw_der = sign_der_b64(msg_p1, py_kp["private_pem"])
        der_st, der_resp = _post_local(
            endpoint,
            body_p1,
            {"X-Client-Pub": py_kp["public_spki_b64"], "X-Timestamp": now_ts, "X-Ecdsa-Sig": py_raw_der},
        )
        assert der_st == 400 and "invalid_sig_format" in der_resp.get("msg", "")

        # 3) 防篡改测试：修改 Body 后沿用合法 64B 签名 -> HTTP 403!
        tampered_st, tampered_resp = _post_local(
            endpoint,
            json.dumps({"page": 99, "page_size": 3}, separators=(",", ":")),
            {"X-Client-Pub": py_kp["public_spki_b64"], "X-Timestamp": now_ts, "X-Ecdsa-Sig": py_sig_p1363},
        )
        assert tampered_st == 403 and tampered_resp.get("msg") == "invalid_ecdsa_signature"

        # 4) 正向采集：第 1 页用 Python P1363，第 2 页用 Node crypto.subtle -> 全部 HTTP 200!
        st1, res1 = _post_local(
            endpoint,
            body_p1,
            {"X-Client-Pub": py_kp["public_spki_b64"], "X-Timestamp": now_ts, "X-Ecdsa-Sig": py_sig_p1363},
        )
        assert st1 == 200

        body_p2 = json.dumps({"page": 2, "page_size": 3}, separators=(",", ":"))
        ts2 = str(int(time.time()))
        js_sig_p2 = runner.call("signP1363WebCrypto", f"{API_PATH}|{ts2}|{body_p2}", js_kp["private_jwk"])
        st2, res2 = _post_local(
            endpoint,
            body_p2,
            {"X-Client-Pub": js_kp["public_spki_b64"], "X-Timestamp": ts2, "X-Ecdsa-Sig": js_sig_p2},
        )
        assert st2 == 200

        all_items = res1["items"] + res2["items"]
        print("[L42 客户端 ECDSA-P256 (DER vs IEEE P1363) 靶场] 全链路验证 PASS")
        print("  双向互验   : Node 验 Python(der_to_p1363) PASS | Python 验 Node(crypto.subtle) PASS")
        print(f"  格式与篡改 : 错发原始DER -> HTTP {der_st} ({der_resp['msg']}) | 篡改Body -> HTTP {tampered_st}")
        print(f"  双页采集   : Python P1363(p1)->HTTP {st1} | Node WebCrypto(p2)->HTTP {st2} (共 {len(all_items)} 条存证)")
        for idx, row in enumerate([res1["items"][0], res2["items"][0]], start=1):
            print(f"    {idx}. [{row['tx_id']}] {row['asset']} | ¥{row['amount']}")
    finally:
        server.shutdown()
        server.server_close()


if __name__ == "__main__":
    main()
