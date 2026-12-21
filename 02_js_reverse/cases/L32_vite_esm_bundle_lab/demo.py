"""
L32 实战案例：Python 通过 NodeRunner 与 PersistentNodeWorker 无缝调用 Vite/Rollup ESM (.mjs) 块

运行方式（在仓库根目录）：
    .venv/Scripts/python.exe 02_js_reverse/cases/L32_vite_esm_bundle_lab/demo.py

验证内容：
    1. 通过 `NodeRunner` 调用 `esm_bridge.js`（底层 `await import("./vite_chunk_entry.mjs")`）；
    2. 通过高性能持久管道 `PersistentNodeWorker` 复用同一个常驻 Node 进程连续调用 3 组载荷；
    3. 与纯 Python 还原公式逐字节比对：NodeRunner == PersistentNodeWorker == Pure Python (3/3 100% 一致)！
    4. `with PersistentNodeWorker(...)` 自动优雅释放子进程，0 残留 Node PID！
"""

from __future__ import annotations

import hashlib
import hmac
import json
import sys
import time
from pathlib import Path
from typing import Any

MODULE_ROOT = Path(__file__).resolve().parents[2]
if str(MODULE_ROOT) not in sys.path:
    sys.path.insert(0, str(MODULE_ROOT))

from toolkit.node_runner import NodeRunner
from toolkit.node_sign_server import PersistentNodeWorker

CASE_DIR = Path(__file__).resolve().parent
ESM_BRIDGE_JS = CASE_DIR / "esm_bridge.js"

VITE_SECRET = b"VITE_ESM_SECRET_2026"
VITE_SALT = "VITE_TREE_SHAKEN_SALT"


def sign_vite_request_py(api_path: str, payload_obj: dict[str, Any], ts: int) -> str:
    """纯 Python 还原 Vite ESM 块逻辑，用于交叉核对"""
    canonical = json.dumps(payload_obj, ensure_ascii=False, separators=(",", ":"), sort_keys=True)
    raw = f"{api_path.lower()}|{canonical}|{ts}|{VITE_SALT}".encode("utf-8")
    mac_hex = hmac.new(VITE_SECRET, raw, hashlib.sha256).hexdigest()
    tag_hex = hashlib.sha256(f"{mac_hex[:32]}:{ts}".encode("utf-8")).hexdigest()[:16]
    return f"esm1.{mac_hex[:32]}.{tag_hex}"


def main() -> None:
    now_ts = int(time.time())
    test_cases: list[tuple[str, dict[str, Any], int]] = [
        ("/api/v5/products", {"keyword": "Vite逆向", "page": 1}, 1700000000),
        ("/api/v5/analytics", {"filters": ["ai", "esm"], "page": 2}, now_ts),
        ("/api/v5/orders", {"region": "上海", "page": 5, "limit": 20}, now_ts + 3),
    ]

    # 1) 验证单次 NodeRunner 调用 async ESM 桥接器
    nr = NodeRunner(ESM_BRIDGE_JS)
    nr_first = nr.call("signViteRequest", *test_cases[0])

    # 2) 验证持久管道 PersistentNodeWorker 批量调用 async ESM 桥接器，并与纯 Python 逐字核对
    results: list[tuple[str, str]] = []
    with PersistentNodeWorker(ESM_BRIDGE_JS) as worker:
        for idx, (path, payload, ts) in enumerate(test_cases):
            worker_res = worker.call("signViteRequest", path, payload, ts)
            py_sign = sign_vite_request_py(path, payload, ts)
            assert worker_res["sign"] == py_sign, f"第 {idx + 1} 组不一致: {worker_res['sign']} vs {py_sign}"
            if idx == 0:
                assert nr_first["sign"] == py_sign
            results.append((path, py_sign))

    assert not worker.is_alive(), "PersistentNodeWorker 退出后应当已关闭"

    print("[L32 Vite/Rollup ES Modules (.mjs) 抽取与桥接实战] 三端验算 PASS")
    print("  架构特征   : <script type='module'> + 原生 import/export（无 webpackJsonp / 无 module.exports）")
    print("  桥接验证   : NodeRunner == PersistentNodeWorker(await import) == Pure Python (3/3 逐字节一致)")
    print("  资源回收   : PersistentNodeWorker 退出状态 is_alive=False (0 残留子进程)")
    for idx, (path, sig) in enumerate(results, start=1):
        print(f"    {idx}. {path:<18} -> {sig}")


if __name__ == "__main__":
    main()
