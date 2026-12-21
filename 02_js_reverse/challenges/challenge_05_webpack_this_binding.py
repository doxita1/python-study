"""
闯关 05：Webpack 扣取方法脱离 `this` 上下文（静默丢失 `this.salt` / `this.version`）

【真实接单场景】
  新手从 Webpack bundle 里扣出了一个签名模块，顺手把对象方法单独导出：
    `module.exports = { detachedSign: SignerService.sign }`
  调用时 Node 竟然完全不报错，但返回出来的签名发给接口永远 403！
  原因：`sign()` 内部依赖 `this.version` 与 `this.salt`，脱离所属对象调用后 `this` 指向了 `module.exports`，
  导致签名原料悄悄变成了 `"undefined|page=1&type=books|undefined"`！

【你的任务】
  修复 `buggy_sign()`，通过 `NodeRunner` 的点号对象路径 `"SignerService.sign"`（或已 `.bind` 的 `"boundSign"`）
  保留正确的 `this` 上下文。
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

CHALLENGE_ID = 5
TITLE = "Webpack 模块方法脱离 this 上下文（静默算出错误签名）"
DIFFICULTY = "进阶"
RELATED_LAB = "../cases/L4_webpack_bundle_lab/README.md"

JS_MODULE_PATH = CHALLENGE_DIR / "challenge_05_webpack_module.js"
SAMPLE_PAYLOAD = "page=1&type=books"
_EXPECTED_PREIMAGE = f"v5|{SAMPLE_PAYLOAD}|wp_ctx_salt_2026"
_EXPECTED_SIGN = hashlib.sha256(_EXPECTED_PREIMAGE.encode("utf-8")).hexdigest()

EXPECTED_SPEC: dict[str, Any] = {
    "js_file": JS_MODULE_PATH.name,
    "payload": SAMPLE_PAYLOAD,
    "expected_preimage": _EXPECTED_PREIMAGE,
    "expected_sign": _EXPECTED_SIGN,
    "rule": "调用对象方法时必须保留 receiver (this)：使用 runner.call('SignerService.sign', payload) 或 JS 侧 .bind(SignerService)。",
}

HINT = (
    "打开 `challenge_05_webpack_module.js` 可以看到 `sign()` 依赖 `this.version` 和 `this.salt`。\n"
    "  `runner.call('detachedSign', payload)` 调用的是脱离对象的裸函数，导致 `this.version` 变成 `undefined`！\n"
    "  修复方式（二选一）：\n"
    "    方式 A：改用点号路径 `runner.call('SignerService.sign', payload)`（NodeRunner 会自动绑定 ctx=SignerService）；\n"
    "    方式 B：调用在 JS 里已显式 `.bind(SignerService)` 封装好的 `runner.call('boundSign', payload)`。"
)


def buggy_sign(payload: str) -> dict[str, str]:
    """[含典型 Bug 的起手代码] 调用了丢失 this 上下文的 detachedSign！"""
    runner = NodeRunner(JS_MODULE_PATH)
    # Bug: detachedSign 脱离了 SignerService 对象，this.version 与 this.salt 全部变成 undefined
    return runner.call("detachedSign", payload)


def fixed_sign(payload: str) -> dict[str, str]:
    """[参考答案] 通过对象点号路径保留 this = SignerService 上下文。"""
    runner = NodeRunner(JS_MODULE_PATH)
    return runner.call("SignerService.sign", payload)


def verify(fn: Callable[..., Any]) -> dict[str, Any]:
    """验证 NodeRunner 调用的 Webpack 模块签名与预期 100% 一致。"""
    try:
        out = fn(SAMPLE_PAYLOAD)
    except Exception as exc:
        return {
            "passed": False,
            "expected": _EXPECTED_SIGN,
            "actual": None,
            "diff_label": "webpack_sign",
            "error": f"{type(exc).__name__}: {exc}",
            "message": f"NodeRunner 调用报错: {type(exc).__name__}: {exc}",
        }

    if isinstance(out, dict):
        actual_preimage = str(out.get("preimage", ""))
        actual_sign = str(out.get("sign", ""))
        if actual_preimage != _EXPECTED_PREIMAGE:
            return {
                "passed": False,
                "expected": _EXPECTED_PREIMAGE,
                "actual": actual_preimage,
                "diff_label": "webpack_preimage",
                "error": None,
                "message": "签名原料中 this.version / this.salt 丢失（出现 undefined）",
            }
        if actual_sign != _EXPECTED_SIGN:
            return {
                "passed": False,
                "expected": _EXPECTED_SIGN,
                "actual": actual_sign,
                "diff_label": "webpack_sign",
                "error": None,
                "message": "签名结果与预期不符",
            }
        return {
            "passed": True,
            "expected": _EXPECTED_SIGN,
            "actual": actual_sign,
            "diff_label": "webpack_sign",
            "error": None,
            "message": f"this 上下文完整保留，SHA-256 签名 100% 匹配 ({actual_sign[:16]}...)",
        }

    actual_sign = str(out)
    passed = actual_sign == _EXPECTED_SIGN
    return {
        "passed": passed,
        "expected": _EXPECTED_SIGN,
        "actual": actual_sign,
        "diff_label": "webpack_sign",
        "error": None,
        "message": "签名匹配" if passed else "签名与预期不符",
    }


if __name__ == "__main__":
    print(f"=== Challenge {CHALLENGE_ID:02d}: {TITLE} ===")
    print("buggy_sign:", verify(buggy_sign)["message"])
    print("fixed_sign:", verify(fixed_sign)["message"])
