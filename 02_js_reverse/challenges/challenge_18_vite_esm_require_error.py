"""
闯关 18：Vite ES Module (`.mjs`) 直接 `require()` 报错（改用 `await import()` 桥接）

【真实接单场景】
  现代 Vue3 / React / Vite 站点打包出的都是 ES Module（`import` / `export` + 顶层 `await`）。
  新手直接拿 `NodeRunner("challenge_18_esm_helper.mjs").call("signVitePayload", ...)` 调它，
  底层 CommonJS `require()` 立刻炸出 `ERR_REQUIRE_ASYNC_MODULE` / `ERR_REQUIRE_ESM`！

【你的任务】
  修复 `buggy_sign()`，改用通过 `await import(pathToFileURL(...))` 封装好的桥接模块
  `challenge_18_esm_bridge.js`（导出异步函数 `signViaEsm`）来调用 Vite ESM 逻辑！
"""

from __future__ import annotations

import hashlib
import sys
from pathlib import Path
from typing import Any, Callable

CHALLENGE_DIR = Path(__file__).resolve().parent
MODULE_ROOT = CHALLENGE_DIR.parent
if str(MODULE_ROOT) not in sys.path:
    sys.path.insert(0, str(MODULE_ROOT))

from toolkit.node_runner import NodeRunner  # noqa: E402

CHALLENGE_ID = 18
TITLE = "Vite ES Module (.mjs) 直接 require() 报错与 await import() 桥接"
DIFFICULTY = "进阶"
RELATED_LAB = "../cases/L32_vite_esm_bundle_lab/README.md"

ESM_HELPER_PATH = CHALLENGE_DIR / "challenge_18_esm_helper.mjs"
ESM_BRIDGE_PATH = CHALLENGE_DIR / "challenge_18_esm_bridge.js"

SAMPLE_PARAMS = {"page": 2, "ts": 1700000000}
_EXPECTED_SIGN = hashlib.sha256(b"vite_esm_v2|page=2&ts=1700000000").hexdigest()

EXPECTED_SPEC: dict[str, Any] = {
    "esm_file": ESM_HELPER_PATH.name,
    "bridge_file": ESM_BRIDGE_PATH.name,
    "params": SAMPLE_PARAMS,
    "expected_sign": _EXPECTED_SIGN,
    "rule": "带顶层 await 的 ESM 模块不能用 CommonJS require() 直接加载，需通过 CJS 桥接文件用 `await import(pathToFileURL(...).href)` 异步导入。",
}

HINT = (
    "查看 `challenge_18_esm_helper.mjs`：它使用了 ES Module 语法与顶层 `await`，CommonJS `require()` 无法同步加载！\n"
    "  修复只需 2 行：改调用已写好 `await import()` 桥接的 `challenge_18_esm_bridge.js`：\n"
    "    runner = NodeRunner(ESM_BRIDGE_PATH)\n"
    "    return runner.call('signViaEsm', params)"
)


def buggy_sign(params: dict[str, Any]) -> dict[str, str]:
    """[含典型 Bug 的起手代码] 直接用 CommonJS NodeRunner require() 加载带顶层 await 的 .mjs！"""
    # Bug: NodeRunner 内部使用 require(filePath)，遇到顶层 await 的 .mjs 会抛 ERR_REQUIRE_ASYNC_MODULE
    runner = NodeRunner(ESM_HELPER_PATH)
    return runner.call("signVitePayload", params)


def fixed_sign(params: dict[str, Any]) -> dict[str, str]:
    """[参考答案] 通过 CJS `await import()` 桥接器异步加载 Vite `.mjs` 模块。"""
    runner = NodeRunner(ESM_BRIDGE_PATH)
    return runner.call("signViaEsm", params)


def verify(fn: Callable[..., Any]) -> dict[str, Any]:
    try:
        out = fn(SAMPLE_PARAMS)
    except Exception as exc:
        first_line = str(exc).splitlines()[0][:140]
        return {
            "passed": False,
            "expected": _EXPECTED_SIGN,
            "actual": None,
            "diff_label": "vite_esm_sign",
            "error": f"{type(exc).__name__}: {first_line}",
            "message": f"加载 Vite ESM 模块失败: {first_line}",
        }

    actual_sign = str(out.get("sign", "")) if isinstance(out, dict) else str(out)
    passed = actual_sign == _EXPECTED_SIGN
    return {
        "passed": passed,
        "expected": _EXPECTED_SIGN,
        "actual": actual_sign,
        "diff_label": "vite_esm_sign",
        "error": None,
        "message": (
            f"Vite .mjs 通过 await import() 桥接成功，SHA-256 100% 匹配 ({actual_sign[:16]}...)"
            if passed
            else "ESM 签名结果与预期不符"
        ),
    }


if __name__ == "__main__":
    print(f"=== Challenge {CHALLENGE_ID:02d}: {TITLE} ===")
    print("buggy_sign:", verify(buggy_sign)["message"])
    print("fixed_sign:", verify(fixed_sign)["message"])
