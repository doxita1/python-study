"""
A6 — 工业级黑盒执行第 6 关：Unidbg 模拟执行 + SpringBoot 风格 HTTP 签名微服务实战

当目标 SO 经过 OLLVM 控制流平坦化或包含上千行复杂混合变换时，手写 Python 还原性价比极低：
工程界成熟方案是用 **Unidbg** 直接在 PC/Linux 服务器的 JVM 里黑盒跑通目标 ARM64 `.so`，
再包一层轻量 HTTP 服务 (`POST /unidbg/sign`) 给 Python 爬虫高并发调用——完全摆脱实体手机！

本脚本在本地零依赖演示完整双服务微服务架构（两个服务均用 127.0.0.1:0 临时端口并自动回收）：
  1. 模拟 Unidbg HTTP 签名微服务 (`GET /health`, `POST /unidbg/sign`)
  2. 模拟加密 App 业务服务端 (`GET /api/v2/feed?page=1..5`，校验 X-Unidbg-Sign 并返回 AES-128-CBC 密文)
  3. Python 爬虫客户端：
       - 验证无签名请求被 App API 拒绝 -> HTTP 403
       - 探测 Unidbg 微服务 `/health` 就绪
       - 连续 5 页通过 `POST /unidbg/sign` 获取签名 -> 采回并解密 15 条数据 (HTTP 200)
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
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad

# 教学演示专用虚拟密钥（模拟封在 SO 内部不愿手工还原的多轮签名密钥 + 响应 AES 密钥）
SO_BLACKBOX_KEY = b"unidbg_so_blackbox_key_2026"
RESP_AES_KEY = b"A6UnidbgAesKey16"
RESP_AES_IV = b"A6UnidbgAesIv016"


def simulate_arm64_so_sign(path: str, page: int, ts: int, device_id: str) -> str:
    """模拟 Unidbg 在 JVM 内黑盒调用 libsigner.so 后吐出的最终签名字符串。"""
    canonical = f"device={device_id}&page={page}&path={path}|ts={ts}"
    stage1 = hashlib.sha256((canonical + "|ollvm_round1").encode("utf-8")).digest()
    stage2 = hmac.new(SO_BLACKBOX_KEY, stage1 + f"|{ts}".encode("utf-8"), hashlib.sha256).hexdigest()
    return f"udbg_{stage1.hex()[:12]}_{stage2[:20]}"


def aes_encrypt_json(obj: dict[str, Any]) -> str:
    raw = json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    cipher = AES.new(RESP_AES_KEY, AES.MODE_CBC, iv=RESP_AES_IV)
    return base64.b64encode(cipher.encrypt(pad(raw, 16))).decode("ascii")


def aes_decrypt_json(cipher_b64: str) -> dict[str, Any]:
    raw = base64.b64decode(cipher_b64.encode("ascii"))
    cipher = AES.new(RESP_AES_KEY, AES.MODE_CBC, iv=RESP_AES_IV)
    plain = unpad(cipher.decrypt(raw), 16)
    return json.loads(plain.decode("utf-8"))


class UnidbgMockServer(ThreadingHTTPServer):
    def __init__(self, addr: tuple[str, int], handler_cls: type[BaseHTTPRequestHandler]) -> None:
        super().__init__(addr, handler_cls)
        self.calls_served = 0
        self.call_lock = threading.Lock()


class UnidbgMicroserviceHandler(BaseHTTPRequestHandler):
    server: UnidbgMockServer

    def log_message(self, format: str, *args: Any) -> None:
        return

    def _send_json(self, status: int, body: dict[str, Any]) -> None:
        raw = json.dumps(body, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self) -> None:
        if self.path == "/health":
            self._send_json(
                200,
                {"status": "UP", "engine": "unidbg-arm64-pool", "calls_served": self.server.calls_served},
            )
            return
        self._send_json(404, {"error": "not_found"})

    def do_POST(self) -> None:
        if self.path != "/unidbg/sign":
            self._send_json(404, {"error": "not_found"})
            return
        length = int(self.headers.get("Content-Length", "0"))
        body = json.loads(self.rfile.read(length).decode("utf-8"))
        sign = simulate_arm64_so_sign(
            path=str(body["path"]),
            page=int(body["page"]),
            ts=int(body["ts"]),
            device_id=str(body["device_id"]),
        )
        with self.server.call_lock:
            self.server.calls_served += 1
        self._send_json(200, {"ok": True, "sign": sign, "pool_worker": "worker-1"})


class AppFeedApiHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: Any) -> None:
        return

    def _send_json(self, status: int, body: dict[str, Any]) -> None:
        raw = json.dumps(body, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self) -> None:
        parsed = urllib.parse.urlparse(self.path)
        if parsed.path != "/api/v2/feed":
            self._send_json(404, {"code": 404, "error": "not_found"})
            return
        qs = urllib.parse.parse_qs(parsed.query)
        page = int(qs.get("page", ["1"])[0])
        ts_raw = self.headers.get("X-Req-Ts", "")
        device_id = self.headers.get("X-Device-Id", "")
        client_sign = self.headers.get("X-Unidbg-Sign", "")

        try:
            ts = int(ts_raw)
        except ValueError:
            self._send_json(403, {"code": 403, "error": "missing_unidbg_sign"})
            return

        expected = simulate_arm64_so_sign(parsed.path, page, ts, device_id)
        if not client_sign or not hmac.compare_digest(expected, client_sign):
            self._send_json(403, {"code": 403, "error": "invalid_unidbg_sign"})
            return

        items = [
            {"item_id": f"UD-{page}0{idx}", "page": page, "title": f"高并发行业资讯 P{page}-#{idx}", "hot": 1000 + page * 100 + idx}
            for idx in (1, 2, 3)
        ]
        self._send_json(200, {"code": 200, "page": page, "enc_payload": aes_encrypt_json({"page": page, "items": items})})


def http_request_json(
    opener: urllib.request.OpenerDirector,
    url: str,
    *,
    method: str = "GET",
    payload: dict[str, Any] | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, Any]]:
    data = None
    req_headers = dict(headers or {})
    if payload is not None:
        data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        req_headers.setdefault("Content-Type", "application/json; charset=utf-8")
    req = urllib.request.Request(url, data=data, headers=req_headers, method=method)
    try:
        with opener.open(req, timeout=5) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read().decode("utf-8"))


def main() -> None:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")

    unidbg_server = UnidbgMockServer(("127.0.0.1", 0), UnidbgMicroserviceHandler)
    app_server = ThreadingHTTPServer(("127.0.0.1", 0), AppFeedApiHandler)

    t1 = threading.Thread(target=unidbg_server.serve_forever, daemon=True)
    t2 = threading.Thread(target=app_server.serve_forever, daemon=True)
    t1.start()
    t2.start()

    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    unidbg_url = f"http://127.0.0.1:{unidbg_server.server_address[1]}"
    app_url = f"http://127.0.0.1:{app_server.server_address[1]}"
    device_id = "pixel6_lab_demo"

    try:
        # 1. 验证未签名直连 App API 被拦截 -> HTTP 403
        st_unsigned, _ = http_request_json(opener, f"{app_url}/api/v2/feed?page=1")
        assert st_unsigned == 403

        # 2. 检查 Unidbg HTTP 签名服务健康状态
        st_health, health_body = http_request_json(opener, f"{unidbg_url}/health")
        assert st_health == 200 and health_body["status"] == "UP"

        # 3. 连续 5 页：先请求 Unidbg 微服务签出 X-Unidbg-Sign，再请求 App API 并解密响应
        collected: list[dict[str, Any]] = []
        for page in range(1, 6):
            ts = int(time.time())
            st_sign, sign_body = http_request_json(
                opener,
                f"{unidbg_url}/unidbg/sign",
                method="POST",
                payload={"path": "/api/v2/feed", "page": page, "ts": ts, "device_id": device_id},
            )
            assert st_sign == 200 and sign_body["ok"] is True

            st_api, api_body = http_request_json(
                opener,
                f"{app_url}/api/v2/feed?page={page}",
                headers={
                    "X-Req-Ts": str(ts),
                    "X-Device-Id": device_id,
                    "X-Unidbg-Sign": sign_body["sign"],
                },
            )
            assert st_api == 200 and "enc_payload" in api_body
            plain = aes_decrypt_json(api_body["enc_payload"])
            assert len(plain["items"]) == 3
            collected.extend(plain["items"])

        assert len(collected) == 15 and unidbg_server.calls_served == 5

        print("[A6 工业级黑盒执行 | Unidbg HTTP 签名微服务 + 加密 App API 5页采集] PASS")
        print(f"  未签名拦截校验 : 直连 App API -> HTTP {st_unsigned} | Unidbg 微服务 /health -> HTTP {st_health} ({health_body['engine']})")
        print(f"  5 页联调采回   : Unidbg 签发 {unidbg_server.calls_served} 次 -> App API 5/5 HTTP 200 -> AES-128-CBC 解密共 {len(collected)} 条")
        print(f"  首尾数据确认   : {collected[0]['item_id']} ({collected[0]['title']}) .. {collected[-1]['item_id']} ({collected[-1]['title']})")
        print("  服务生命周期   : Unidbg 微服务 + App API 双临时服务将在退出时自动回收")
    finally:
        unidbg_server.shutdown()
        unidbg_server.server_close()
        app_server.shutdown()
        app_server.server_close()


if __name__ == "__main__":
    main()
