"""
L47 实战案例：浏览器指纹组合哈希机理与会话一致性校验本地教学靶场（严守合规！）

运行方式（在仓库根目录）：
    .venv/Scripts/python.exe 02_js_reverse/cases/L47_browser_fingerprint_canvas_audio_study_lab/mock_server_and_client.py

教学目标：
    1. 演示只读 Proxy 如何清晰打印前端指纹脚本读取了哪几个浏览器属性；
    2. 验证 Python 与 Node vm 沙箱根据同一组会话特征算出的 SHA-256 指纹 100% 一致；
    3. 演示本地服务端如何校验会话指纹一致性（指纹缺失或中途漂移 -> HTTP 403；保持一致 -> HTTP 200）。
"""

from __future__ import annotations

import hashlib
import json
import secrets
import sys
import threading
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

MODULE_ROOT = Path(__file__).resolve().parents[2]
if str(MODULE_ROOT) not in sys.path:
    sys.path.insert(0, str(MODULE_ROOT))

from toolkit.node_runner import NodeRunner

CASE_DIR = Path(__file__).resolve().parent
FP_STUDY_JS = CASE_DIR / "fingerprint_study.js"

STUDY_PROFILE = {
    "canvas_sig": "data:image/png;base64,STUDY_CANVAS_TOKEN_2026",
    "webgl_renderer": "Study Renderer (Educational)",
    "screen_width": 1920,
    "screen_height": 1080,
    "color_depth": 24,
    "timezone": "Asia/Shanghai",
    "language": "zh-CN",
}

MOCK_RECORDS = [
    {"id": "FP-01", "topic": "Canvas toDataURL 渲染特征哈希原理"},
    {"id": "FP-02", "topic": "Screen + Timezone + Language 会话一致性"},
    {"id": "FP-03", "topic": "只读 Proxy 属性观测与合规止损边界"},
]


def compute_study_fp_py(profile: dict[str, Any]) -> str:
    scr = f"{profile['screen_width']}x{profile['screen_height']}x{profile['color_depth']}"
    raw = "|".join(
        [
            str(profile["canvas_sig"]),
            str(profile["webgl_renderer"]),
            scr,
            str(profile["timezone"]),
            str(profile["language"]),
        ]
    )
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _make_handler(sessions: dict[str, str], lock: threading.Lock) -> type[BaseHTTPRequestHandler]:
    class _FpStudyHandler(BaseHTTPRequestHandler):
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
            length = int(self.headers.get("Content-Length", "0"))
            body = json.loads(self.rfile.read(length).decode("utf-8")) if length > 0 else {}

            if self.path == "/api/fp/register":
                fp_hash = str(body.get("fp_hash", ""))
                if len(fp_hash) != 64:
                    self._send_json(400, {"code": 400, "msg": "invalid fp_hash"})
                    return
                sid = f"fpsess_{secrets.token_hex(6)}"
                with lock:
                    sessions[sid] = fp_hash
                self._send_json(200, {"code": 0, "session_id": sid})
                return

            if self.path == "/api/fp/query":
                sid = self.headers.get("X-Session-Id", "")
                recv_fp = self.headers.get("X-Session-Fp", "")
                with lock:
                    expected_fp = sessions.get(sid)
                if not expected_fp or recv_fp != expected_fp:
                    self._send_json(403, {"code": 403, "msg": "session_fp_mismatch"})
                    return
                self._send_json(200, {"code": 0, "items": MOCK_RECORDS})
                return

            self._send_json(404, {"code": 404, "msg": "not found"})

    return _FpStudyHandler


def _post_local(url: str, body: dict[str, Any], headers: dict[str, str] | None = None) -> tuple[int, dict[str, Any]]:
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    req = urllib.request.Request(
        url,
        data=json.dumps(body).encode("utf-8"),
        headers={"Content-Type": "application/json", **(headers or {})},
        method="POST",
    )
    try:
        with opener.open(req, timeout=5) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as err:
        return err.code, json.loads(err.read().decode("utf-8"))


def main() -> None:
    sessions: dict[str, str] = {}
    lock = threading.Lock()
    server = ThreadingHTTPServer(("127.0.0.1", 0), _make_handler(sessions, lock))
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base_url = f"http://127.0.0.1:{port}"

    try:
        # 1) 在 Node 隔离 vm 沙箱中执行只读 Proxy 观测，并验证 Python == Node 指纹哈希 100% 一致
        node_fp = NodeRunner(FP_STUDY_JS).call("collectStudyFingerprint", STUDY_PROFILE)
        py_fp = compute_study_fp_py(STUDY_PROFILE)
        assert node_fp["fp_hash"] == py_fp
        assert node_fp["accessed_count"] >= 5

        # 2) 注册合法会话指纹
        st_reg, reg_resp = _post_local(f"{base_url}/api/fp/register", {"fp_hash": py_fp})
        assert st_reg == 200
        sid = reg_resp["session_id"]

        # 3) 负向验证：缺失或中途漂移的指纹被服务端判定为异常会话 -> HTTP 403
        drifted_fp = compute_study_fp_py({**STUDY_PROFILE, "timezone": "UTC"})
        bad_st, bad_resp = _post_local(
            f"{base_url}/api/fp/query",
            {},
            {"X-Session-Id": sid, "X-Session-Fp": drifted_fp},
        )
        assert bad_st == 403 and bad_resp.get("msg") == "session_fp_mismatch"

        # 4) 正向验证：保持会话指纹一致 -> HTTP 200
        ok_st, ok_resp = _post_local(
            f"{base_url}/api/fp/query",
            {},
            {"X-Session-Id": sid, "X-Session-Fp": node_fp["fp_hash"]},
        )
        assert ok_st == 200 and len(ok_resp["items"]) == 3

        print("[L47 浏览器指纹机理与会话一致性教学靶场] 验证 PASS（纯原理认知）")
        print(f"  Proxy 观测 : 捕获 {node_fp['accessed_count']} 项读取 -> {', '.join(node_fp['accessed_fields'])}")
        print(f"  双端一致性 : Python == Node vm fp_hash ({py_fp[:24]}...) PASS")
        print(f"  一致性校验 : 指纹漂移(切时区) -> HTTP {bad_st} ({bad_resp['msg']}) | 会话一致 -> HTTP {ok_st} ({len(ok_resp['items'])} 条)")
    finally:
        server.shutdown()
        server.server_close()


if __name__ == "__main__":
    main()
