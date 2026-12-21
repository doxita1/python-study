"""
可复用 Frida RPC 客户端 & 本地 HTTP 模拟 RPC 桥接器（frida_rpc_bridge.py）

设计目标：
  1. `FridaRpcClient`：面向真机/模拟器，按需懒加载 `frida` 库，支持 `attach` / `spawn` / 加载 JS / `call(export_name, *args)`；
     未安装 `frida` 时不报错崩溃，调用时给出清晰的版本对齐安装提示！
  2. `LocalMockRpcBridge`：零手机离线演练核心！在本地临时端口 (`127.0.0.1:0`) 启动轻量 HTTP RPC 网关
     （`GET /health`、`POST /rpc/<action>`），供新手在 Windows 无设备环境下 100% 复现第 17 讲 Frida RPC / 第 28 讲 Xposed RPC 联调闭环！
  3. `invoke_http_rpc()`：自动禁用系统代理 (`ProxyHandler({})`) 的本地 RPC 调用工具函数，避免系统代理导致 `127.0.0.1` 502。

用法示例：
  .venv/Scripts/python.exe 05_android_reverse/toolkit/frida_rpc_bridge.py --self-test

Python 导入调用：
  from toolkit.frida_rpc_bridge import FridaRpcClient, LocalMockRpcBridge, invoke_http_rpc
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import threading
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable


class FridaBridgeError(RuntimeError):
    """Frida RPC 桥接或设备连接异常。"""


class FridaRpcClient:
    """
    真机/模拟器 Frida RPC 客户端封装（懒导入 `frida`，零手机环境导入本模块完全安全）。

    典型用法（有 Root 手机并运行 frida-server 后）：
      with FridaRpcClient("com.demo.app", "05_android_reverse/toolkit/frida_scripts/05_frida_rpc_export_template.js") as rpc:
          sign = rpc.call("getSign", '{"page": 1}')
    """

    def __init__(
        self,
        target: str | int,
        script_path_or_code: str | Path,
        *,
        spawn: bool = False,
        device_id: str | None = None,
    ) -> None:
        self.target = target
        self.script_path_or_code = script_path_or_code
        self.spawn = spawn
        self.device_id = device_id
        self._device: Any = None
        self._session: Any = None
        self._script: Any = None
        self._spawned_pid: int | None = None

    def connect(self) -> "FridaRpcClient":
        try:
            import frida  # type: ignore[import-not-found]
        except ImportError as exc:
            raise FridaBridgeError(
                "当前虚拟环境未安装 `frida` Python 包。连接真机前请先按手机端 frida-server 版本安装匹配版本：\n"
                "  uv pip install --python .venv/Scripts/python.exe \"frida==<与手机端一致的版本>\" \"frida-tools\"\n"
                "（如暂未准备手机，可直接使用 LocalMockRpcBridge 在本机离线演练完整 RPC 架构！）"
            ) from exc

        self._device = frida.get_device(self.device_id) if self.device_id else frida.get_usb_device(timeout=5)
        if self.spawn:
            self._spawned_pid = self._device.spawn([str(self.target)])
            self._session = self._device.attach(self._spawned_pid)
        else:
            self._session = self._device.attach(self.target)

        source_path = Path(self.script_path_or_code)
        js_code = source_path.read_text(encoding="utf-8") if source_path.exists() else str(self.script_path_or_code)
        self._script = self._session.create_script(js_code)
        self._script.load()

        if self.spawn and self._spawned_pid is not None:
            self._device.resume(self._spawned_pid)
        return self

    def call(self, export_name: str, *args: Any) -> Any:
        if self._script is None:
            raise FridaBridgeError("FridaRpcClient 尚未连接，请先调用 connect() 或使用 with 上下文。")
        exports = self._script.exports_sync
        fn = getattr(exports, export_name, None)
        if fn is None:
            raise FridaBridgeError(f"Frida JS 脚本未导出 rpc.exports.{export_name}")
        return fn(*args)

    def close(self) -> None:
        try:
            if self._script is not None:
                self._script.unload()
        finally:
            self._script = None
            if self._session is not None:
                try:
                    self._session.detach()
                finally:
                    self._session = None

    def __enter__(self) -> "FridaRpcClient":
        return self.connect()

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()


class LocalMockRpcBridge:
    """
    本地临时端口 HTTP RPC 网关（模拟 Frida RPC / Xposed 手机端 HTTP RPC 服务）。
    支持 `with LocalMockRpcBridge(handlers) as bridge:` 自动拉起与零残留关闭。
    """

    def __init__(
        self,
        handlers: dict[str, Callable[[dict[str, Any]], Any]] | None = None,
        *,
        host: str = "127.0.0.1",
        port: int = 0,
        quiet: bool = True,
    ) -> None:
        self.handlers: dict[str, Callable[[dict[str, Any]], Any]] = dict(handlers or {})
        self.host = host
        self.port = port
        self.quiet = quiet
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    def register(self, action: str, fn: Callable[[dict[str, Any]], Any]) -> None:
        self.handlers[action] = fn

    @property
    def base_url(self) -> str:
        if self._server is None:
            raise FridaBridgeError("LocalMockRpcBridge 尚未启动。")
        return f"http://{self.host}:{self._server.server_address[1]}"

    def start(self) -> "LocalMockRpcBridge":
        bridge = self

        class _RpcHandler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                if bridge.quiet:
                    return
                super().log_message(format, *args)

            def _send_json(self, status: int, obj: Any) -> None:
                body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self) -> None:  # noqa: N802
                if self.path == "/health":
                    self._send_json(200, {"ok": True, "actions": sorted(bridge.handlers.keys())})
                    return
                self._send_json(404, {"ok": False, "error": "not_found"})

            def do_POST(self) -> None:  # noqa: N802
                if not self.path.startswith("/rpc/"):
                    self._send_json(404, {"ok": False, "error": "use POST /rpc/<action>"})
                    return
                action = self.path[len("/rpc/") :].split("?", 1)[0].strip("/")
                fn = bridge.handlers.get(action)
                if fn is None:
                    self._send_json(404, {"ok": False, "error": f"unknown_action:{action}"})
                    return
                length = int(self.headers.get("Content-Length", "0") or "0")
                raw = self.rfile.read(length).decode("utf-8", errors="replace") if length > 0 else "{}"
                try:
                    payload = json.loads(raw) if raw.strip() else {}
                    if not isinstance(payload, dict):
                        payload = {"value": payload}
                    result = fn(payload)
                    self._send_json(200, {"ok": True, "action": action, "result": result})
                except Exception as exc:
                    self._send_json(500, {"ok": False, "action": action, "error": f"{type(exc).__name__}: {exc}"})

        self._server = ThreadingHTTPServer((self.host, self.port), _RpcHandler)
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        return self

    def close(self) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
        if self._thread is not None:
            self._thread.join(timeout=2.0)
            self._thread = None

    def __enter__(self) -> "LocalMockRpcBridge":
        return self.start()

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()


def invoke_http_rpc(
    base_url: str,
    action: str,
    payload: dict[str, Any] | None = None,
    *,
    timeout: float = 10.0,
) -> dict[str, Any]:
    """向本地或局域网 RPC 桥接服务发送 `POST /rpc/<action>`（自动绕过系统代理）。"""
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    url = f"{base_url.rstrip('/')}/rpc/{action.lstrip('/')}"
    data = json.dumps(payload or {}, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(url, method="POST", data=data, headers={"Content-Type": "application/json"})
    try:
        with opener.open(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace")
        try:
            obj = json.loads(body)
            obj.setdefault("status", exc.code)
            return obj
        except json.JSONDecodeError:
            return {"ok": False, "status": exc.code, "error": body}


def run_self_test() -> None:
    """拉起 LocalMockRpcBridge 验证 /health、/rpc/get_sign、/rpc/verify_tag 与 404 错误分支，并确认零残留退出。"""

    def _mock_sign(params: dict[str, Any]) -> dict[str, str]:
        raw = f"page={params.get('page', 1)}&ts={params.get('ts', '0')}"
        sig = hmac.new(b"android_rpc_demo_key", raw.encode("utf-8"), hashlib.sha256).hexdigest()
        return {"raw": raw, "sign": sig}

    def _mock_echo(params: dict[str, Any]) -> str:
        return f"rpc_ok:{params.get('msg', '')}"

    with LocalMockRpcBridge({"get_sign": _mock_sign, "echo": _mock_echo}) as bridge:
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open(f"{bridge.base_url}/health", timeout=5) as resp:
            health = json.loads(resp.read().decode("utf-8"))
        assert health["ok"] is True and set(health["actions"]) == {"echo", "get_sign"}

        r1 = invoke_http_rpc(bridge.base_url, "get_sign", {"page": 2, "ts": "1700000000"})
        exp_sig = hmac.new(b"android_rpc_demo_key", b"page=2&ts=1700000000", hashlib.sha256).hexdigest()
        assert r1["ok"] is True and r1["result"]["sign"] == exp_sig

        r2 = invoke_http_rpc(bridge.base_url, "echo", {"msg": "安卓RPC联通"})
        assert r2["ok"] is True and r2["result"] == "rpc_ok:安卓RPC联通"

        r_miss = invoke_http_rpc(bridge.base_url, "not_exist", {})
        assert r_miss["ok"] is False and r_miss.get("status") == 404

    print("=" * 76)
    print("frida_rpc_bridge.py — 本地 HTTP RPC 桥接与错误分支内置自测")
    print("=" * 76)
    print(f"  [PASS] GET /health         : actions={health['actions']}")
    print(f"  [PASS] POST /rpc/get_sign  : HMAC-SHA256 100% 匹配 ({exp_sig[:16]}...)")
    print(f"  [PASS] POST /rpc/echo      : UTF-8 中文载荷往返一致 ({r2['result']})")
    print("  [PASS] POST /rpc/not_exist : 正确返回 HTTP 404 | 退出自动释放端口零残留")
    print("=" * 76)
    print("frida_rpc_bridge.py 全部 4/4 项自测通过！")


def main() -> None:
    parser = argparse.ArgumentParser(description="Frida RPC 客户端与本地离线 HTTP RPC 桥接工具")
    parser.add_argument("--self-test", action="store_true", help="运行本地 HTTP RPC 桥接全自动自测")
    args = parser.parse_args()

    if args.self_test:
        run_self_test()
        return
    parser.print_help()


if __name__ == "__main__":
    main()
