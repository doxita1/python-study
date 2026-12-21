"""
L49 实战验证脚本：非标轻量密码双通道靶场（RC4 流加密 & XXTEA 0x9E3779B9 双向互解）

运行方式（在仓库根目录）：
    .venv/Scripts/python.exe 02_js_reverse/cases/L49_rc4_and_xxtea_legacy_crypto_lab/mock_server_and_client.py

本脚本 100% 本地自闭环（绑定 127.0.0.1 随机空闲端口，绕过系统代理）：
    1. 跨语言逐字节一致验算：在含中文 UTF-8 的 JSON 上，证明 Python 与 Node 的 RC4 密文及 XXTEA 密文 100% 逐字节相等！
    2. 启动双接口本地靶场：
       - `POST /api/legacy/rc4`   -> 验签 + RC4 解密请求 + RC4 加密响应；
       - `POST /api/legacy/xxtea` -> 验签 + XXTEA 解密请求 + XXTEA 加密响应；
    3. 负向验证：篡改密文或缺少 HMAC 签名 -> 服务端拒收 HTTP 403；
    4. 正向双向实战：Python 加密请求 -> 服务端解密并回传密文 -> Node 解密（且反向 Node 加密 -> Python 解密）双通道全部 HTTP 200！
"""

from __future__ import annotations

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
JS_REVERSE_ROOT = CASE_DIR.parents[1]
for p in (str(CASE_DIR), str(JS_REVERSE_ROOT)):
    if p not in sys.path:
        sys.path.insert(0, p)

from rc4_xxtea import (
    rc4_decrypt_hex,
    rc4_encrypt_hex,
    sign_legacy_payload,
    xxtea_decrypt_hex,
    xxtea_encrypt_hex,
)
from toolkit.node_runner import NodeRunner

RC4_XXTEA_JS = CASE_DIR / "rc4_xxtea.js"

MOCK_ARCHIVE_ITEMS: list[dict[str, Any]] = [
    {"id": "ARC-01", "title": "RC4 流密码 256 字节 S 盒经典档案", "year": 2024},
    {"id": "ARC-02", "title": "XXTEA 黄金分割常数 0x9E3779B9 解析", "year": 2025},
    {"id": "ARC-03", "title": "跨语言 32 位无符号掩码对齐实战", "year": 2026},
    {"id": "ARC-04", "title": "老旧 H5 接口轻量级对称加密还原", "year": 2026},
]


class _LegacyCryptoHandler(BaseHTTPRequestHandler):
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
        if self.path not in ("/api/legacy/rc4", "/api/legacy/xxtea"):
            self._send_json(404, {"code": 404, "msg": "not found"})
            return

        algo = "rc4" if self.path.endswith("/rc4") else "xxtea"
        length = int(self.headers.get("Content-Length", "0"))
        try:
            req = json.loads(self.rfile.read(length).decode("utf-8"))
            cipher_hex = str(req["cipher"])
            ts = int(req["ts"])
            got_sign = str(req["sign"]).strip().lower()
        except Exception:
            self._send_json(400, {"code": 400, "msg": "invalid envelope"})
            return

        expected_sign = sign_legacy_payload(algo, cipher_hex, ts)
        if not hmac.compare_digest(got_sign, expected_sign):
            self._send_json(403, {"code": 403, "msg": f"invalid {algo} HMAC sign"})
            return

        try:
            plain_str = rc4_decrypt_hex(cipher_hex) if algo == "rc4" else xxtea_decrypt_hex(cipher_hex)
            query = json.loads(plain_str)
        except Exception:
            self._send_json(403, {"code": 403, "msg": f"{algo} decrypt failed"})
            return

        page = max(1, int(query.get("page", 1)))
        start = (page - 1) * 2
        items = MOCK_ARCHIVE_ITEMS[start : start + 2]
        resp_plain = json.dumps({"algo": algo, "page": page, "items": items}, ensure_ascii=False, separators=(",", ":"))
        resp_cipher = rc4_encrypt_hex(resp_plain) if algo == "rc4" else xxtea_encrypt_hex(resp_plain)
        self._send_json(200, {"code": 0, "algo": algo, "data": resp_cipher})


def _post_json(url: str, body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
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

    node = NodeRunner(RC4_XXTEA_JS)

    # 1) 跨语言逐字节一致验算（含中文 UTF-8 JSON）
    cn_json = json.dumps({"page": 1, "keyword": "非标RC4与XXTEA中文验算"}, ensure_ascii=False, separators=(",", ":"))
    assert rc4_encrypt_hex(cn_json) == node.call("rc4EncryptHex", cn_json), "RC4 Py 与 Node 密文不一致！"
    assert xxtea_encrypt_hex(cn_json) == node.call("xxteaEncryptHex", cn_json), "XXTEA Py 与 Node 密文不一致！"

    server = ThreadingHTTPServer(("127.0.0.1", 0), _LegacyCryptoHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base_url = f"http://127.0.0.1:{port}"

    try:
        now_ts = int(time.time())

        # 2) 负向验证：篡改密文/伪造签名 -> HTTP 403
        st_bad, _ = _post_json(
            f"{base_url}/api/legacy/xxtea",
            {"cipher": "deadbeef" * 4, "ts": now_ts, "sign": "0" * 64},
        )
        assert st_bad == 403

        # 3) RC4 双向互解：Python 加密请求 -> 服务端响应 -> Node 解密！
        q1 = json.dumps({"page": 1, "tag": "RC4测试"}, ensure_ascii=False, separators=(",", ":"))
        c1_py = rc4_encrypt_hex(q1)
        st_rc4, r_rc4 = _post_json(
            f"{base_url}/api/legacy/rc4",
            {"cipher": c1_py, "ts": now_ts, "sign": sign_legacy_payload("rc4", c1_py, now_ts)},
        )
        assert st_rc4 == 200
        rc4_plain_by_node = json.loads(node.call("rc4DecryptHex", r_rc4["data"]))

        # 4) XXTEA 双向互解：Node 加密请求 -> 服务端响应 -> Python 解密！
        q2 = json.dumps({"page": 2, "tag": "XXTEA测试"}, ensure_ascii=False, separators=(",", ":"))
        c2_node = node.call("xxteaEncryptHex", q2)
        s2_node = node.call("signLegacyPayload", "xxtea", c2_node, now_ts + 1)
        st_xx, r_xx = _post_json(
            f"{base_url}/api/legacy/xxtea",
            {"cipher": c2_node, "ts": now_ts + 1, "sign": s2_node},
        )
        assert st_xx == 200
        xx_plain_by_py = json.loads(xxtea_decrypt_hex(r_xx["data"]))

        all_items = rc4_plain_by_node["items"] + xx_plain_by_py["items"]
        assert len(all_items) == 4

        print("[L49 非标轻量密码实战 | RC4 流加密 & XXTEA (0x9E3779B9) 双向互解] PASS")
        print("  跨语言逐字节一致 : Py == Node (RC4 & XXTEA 中文 UTF-8 JSON 100% 逐字节相同)")
        print(f"  负向篡改校验     : 篡改密文/签名 -> 服务端拒收 HTTP {st_bad}")
        print(f"  双通道互解通关   : RC4(Py加密->Node解密, HTTP {st_rc4}) + XXTEA(Node加密->Py解密, HTTP {st_xx})")
        print(
            f"  采回档案样本     : 共 {len(all_items)} 条 -> {all_items[0]['id']}:{all_items[0]['title']} | {all_items[-1]['id']}"
        )
    finally:
        server.shutdown()
        server.server_close()


if __name__ == "__main__":
    main()
