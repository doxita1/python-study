"""
L62: 单字段打包密文黑盒 —— Encrypt-then-MAC 本地攻防实战。

本地随机端口服务端（POST /api/etm/transfer）仅接收单个不透明 Base64 字段 {"payload": "..."}，
拆解 IV[0:16] || CT[16:-32] || MAC[-32:] 并严格执行“先常量时间验 MAC、后 AES 解密”，
返回同样采用 Encrypt-then-MAC 打包的单字段密文响应。

本脚本依次验证：
1. 固定 IV 逐字节一致性：Python seal_etm_b64 == Node sealEtmBase64 100% 字符完全相同
2. 随机 IV 双向互通：Py 打包 -> Node 拆解 == 原文，AND Node 打包 -> Py 拆解 == 原文
3. 1-bit 篡改拦截：翻转 IV 第 0 字节 1 bit OR 翻转密文第 20 字节 1 bit -> 均被拦截（HTTP 403 mac_verification_failed）
4. 真请求拉取：Page 1（Python 打包+解包）与 Page 2（NodeRunner 打包+解包）均返回 HTTP 200
"""

from __future__ import annotations

import base64
import json
import sys
import threading
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

CASE_DIR = Path(__file__).resolve().parent
MODULE_ROOT = CASE_DIR.parents[1]
if str(MODULE_ROOT) not in sys.path:
    sys.path.insert(0, str(MODULE_ROOT))
if str(CASE_DIR) not in sys.path:
    sys.path.insert(0, str(CASE_DIR))

from etm_codec import (  # noqa: E402
    EtmMacError,
    flip_one_bit_in_b64,
    open_etm_b64,
    seal_etm_b64,
)
from toolkit.node_runner import NodeRunner  # noqa: E402

TRANSFER_PAGES = {
    1: [
        {"ref": "ETM-101", "title": "Encrypt-then-MAC 单字段令牌", "amount": 1250.0},
        {"ref": "ETM-102", "title": "IV+CT+MAC 长度指纹识别", "amount": 640.0},
        {"ref": "ETM-103", "title": "常量时间验签防 Padding Oracle", "amount": 980.0},
    ],
    2: [
        {"ref": "ETM-201", "title": "NodeRunner 双向打包解包互通", "amount": 2100.0},
        {"ref": "ETM-202", "title": "EncKey 与 MacKey 密钥隔离", "amount": 430.0},
        {"ref": "ETM-203", "title": "随机 IV 抗重放密文通道", "amount": 775.0},
    ],
}


class EtmTransferHandler(BaseHTTPRequestHandler):
    def log_message(self, fmt: str, *args) -> None:
        return

    def _send_json(self, status: int, payload: dict) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self) -> None:
        if self.path != "/api/etm/transfer":
            self._send_json(404, {"error": "not_found"})
            return

        length = int(self.headers.get("Content-Length", "0"))
        try:
            envelope = json.loads(self.rfile.read(length).decode("utf-8"))
            blob_b64 = str(envelope.get("payload", ""))
        except Exception:
            self._send_json(400, {"error": "invalid_json"})
            return

        try:
            plain_text = open_etm_b64(blob_b64)
        except EtmMacError:
            self._send_json(403, {"error": "mac_verification_failed"})
            return

        req_obj = json.loads(plain_text)
        page = int(req_obj.get("page", 1))
        items = TRANSFER_PAGES.get(page, TRANSFER_PAGES[1])
        resp_plain = json.dumps(
            {"page": page, "count": len(items), "transfers": items},
            ensure_ascii=False,
            separators=(",", ":"),
        )
        self._send_json(200, {"code": 0, "payload": seal_etm_b64(resp_plain)})


def post_payload(opener: urllib.request.OpenerDirector, url: str, blob_b64: str) -> tuple[int, dict]:
    data = json.dumps({"payload": blob_b64}).encode("utf-8")
    req = urllib.request.Request(
        url, data=data, method="POST", headers={"Content-Type": "application/json"}
    )
    try:
        with opener.open(req, timeout=5) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read().decode("utf-8"))


def main() -> None:
    runner = NodeRunner(CASE_DIR / "etm_codec.js")
    server = ThreadingHTTPServer(("127.0.0.1", 0), EtmTransferHandler)
    port = server.server_address[1]
    api_url = f"http://127.0.0.1:{port}/api/etm/transfer"
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    try:
        # 1. 固定 IV 下 Python == Node 100% 字节级一致
        fixed_iv = "00112233445566778899aabbccddeeff"
        sample_json = json.dumps({"page": 1, "note": "单字段EtM对齐测试"}, ensure_ascii=False, separators=(",", ":"))
        py_fixed = seal_etm_b64(sample_json, iv_hex_override=fixed_iv)
        js_fixed = runner.call("sealEtmBase64", sample_json, fixed_iv)
        assert py_fixed == js_fixed
        raw_len = len(base64.b64decode(py_fixed))
        assert raw_len >= 64 and (raw_len - 48) % 16 == 0

        # 2. 随机 IV 双向互通：Py -> Node 与 Node -> Py
        py_rand = seal_etm_b64(sample_json)
        assert runner.call("openEtmBase64", py_rand) == sample_json
        js_rand = runner.call("sealEtmBase64", sample_json)
        assert open_etm_b64(js_rand) == sample_json

        # 3. 篡改拦截：翻转 IV 第 0 字节 1 bit & 翻转密文第 20 字节 1 bit -> HTTP 403 mac_verification_failed
        st_iv_flip, r_iv_flip = post_payload(opener, api_url, flip_one_bit_in_b64(py_rand, 0))
        assert st_iv_flip == 403 and r_iv_flip["error"] == "mac_verification_failed"

        st_ct_flip, r_ct_flip = post_payload(opener, api_url, flip_one_bit_in_b64(py_rand, 20))
        assert st_ct_flip == 403 and r_ct_flip["error"] == "mac_verification_failed"

        # 4. Page 1（Python 封包 + 解包）-> HTTP 200
        p1_blob = seal_etm_b64(json.dumps({"page": 1, "client": "python"}, separators=(",", ":")))
        st_p1, r_p1 = post_payload(opener, api_url, p1_blob)
        assert st_p1 == 200
        dec_p1 = json.loads(open_etm_b64(r_p1["payload"]))
        assert dec_p1["count"] == 3

        # 5. Page 2（NodeRunner 封包 + 解包）-> HTTP 200
        p2_blob = runner.call("sealEtmBase64", json.dumps({"page": 2, "client": "node"}, separators=(",", ":")))
        st_p2, r_p2 = post_payload(opener, api_url, p2_blob)
        assert st_p2 == 200
        dec_p2 = json.loads(runner.call("openEtmBase64", r_p2["payload"]))
        assert dec_p2["count"] == 3

        print("[L62 Encrypt-then-MAC (IV || CT || HMAC) Lab] PASS")
        print(f"  1. Fixed-IV Py == Node exact parity: 100% MATCH (raw_len={raw_len} = 16B IV + {raw_len - 48}B CT + 32B MAC)")
        print("  2. Random-IV bidirectional parity: Py->JS=OK | JS->Py=OK")
        print(f"  3. Bit-flip traps: IV flip -> HTTP {st_iv_flip} ({r_iv_flip['error']}); CT flip -> HTTP {st_ct_flip} ({r_ct_flip['error']})")
        print(f"  4. Page 1 (Python EtM): HTTP {st_p1} | transfers={dec_p1['count']} | first='{dec_p1['transfers'][0]['title']}'")
        print(f"  5. Page 2 (NodeRunner EtM): HTTP {st_p2} | transfers={dec_p2['count']} | first='{dec_p2['transfers'][0]['title']}'")
    finally:
        server.shutdown()
        server.server_close()


if __name__ == "__main__":
    main()
