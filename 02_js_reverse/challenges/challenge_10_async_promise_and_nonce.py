"""
闯关 10：异步 Promise 漏 `await`（`[object Promise]`）+ Nonce 防重放复用陷阱

【真实接单场景】
  现代网站用 `crypto.subtle.digest` 或 WASM 异步生成签名，同时接口对每次请求校验唯一 `nonce` 防重放：
    1) 新手在 JS 封装层忘了 `await`，结果签出来的字段竟然是字面量 `"[object Promise]"`！
    2) 请求第 1 页和第 2 页时硬编码复用了同一个 `nonce`，第 2 页直接被服务端 `HTTP 409 Replay Detected` 拦截！

【你的任务】
  修复 `buggy_fetch_two_pages()`：
    1) 直接通过 `NodeRunner` / `PersistentNodeWorker` 调用真正的异步函数 `"signAsync"`（内置支持 await Promise）；
    2) 为每一页请求生成全新随机 `nonce`（如 `secrets.token_hex(8)`），杜绝重放冲突。
"""

from __future__ import annotations

import hashlib
import secrets
import sys
from pathlib import Path
from typing import Any, Callable

CHALLENGE_DIR = Path(__file__).resolve().parent
MODULE_ROOT = CHALLENGE_DIR.parent
if str(MODULE_ROOT) not in sys.path:
    sys.path.insert(0, str(MODULE_ROOT))

from toolkit.node_sign_server import PersistentNodeWorker  # noqa: E402

CHALLENGE_ID = 10
TITLE = "异步 Promise 漏 await ([object Promise]) + Nonce 防重放复用"
DIFFICULTY = "进阶"
RELATED_LAB = "../cases/L19_jwt_nonce_replay_lab/README.md"

JS_SIGNER_PATH = CHALLENGE_DIR / "challenge_10_async_signer.js"
SALT = "async_nonce_salt_2026"
DEMO_TS = 1700000000


def _server_expected_sign(page: int, nonce: str, ts: int) -> str:
    preimage = f"page={page}&nonce={nonce}&ts={ts}&salt={SALT}"
    return hashlib.sha256(preimage.encode("utf-8")).hexdigest()


EXPECTED_SPEC: dict[str, Any] = {
    "js_file": JS_SIGNER_PATH.name,
    "pages": [1, 2],
    "rule": "1) 调用导出异步函数 'signAsync'（NodeRunner / PersistentNodeWorker 会自动 await Promise）；2) 每次请求生成唯一 nonce，禁止跨请求复用。",
}

HINT = (
    "排查 2 个现代异步接口高频坑：\n"
    "  1. 看到签名变成 `'[object Promise]'`，说明 JS 侧漏了 `await`！请直接调用真正的 async 函数 `'signAsync'`（`PersistentNodeWorker` 与 `NodeRunner` 均原生 await Promise）；\n"
    "  2. 防重放接口要求每次请求的 `nonce` 唯一，循环内用 `secrets.token_hex(8)` 为每页生成新 nonce。"
)


def buggy_fetch_two_pages() -> list[dict[str, Any]]:
    """[含 2 处典型 Bug 的起手代码] 调用了漏 await 的同步包装函数，且 2 页复用了同一个 nonce！"""
    fixed_nonce = "reused_nonce_001"  # Bug 2: 两页请求复用同一个 nonce，触发防重放 409！
    results: list[dict[str, Any]] = []
    with PersistentNodeWorker(JS_SIGNER_PATH) as worker:
        for page in (1, 2):
            # Bug 1: 调用了漏 await 的 buggySyncWrapper，返回 sign="[object Promise]"
            results.append(worker.call("buggySyncWrapper", page, fixed_nonce, DEMO_TS))
    return results


def fixed_fetch_two_pages() -> list[dict[str, Any]]:
    """[参考答案] 调用真正 async 函数 signAsync + 每页生成全新唯一 nonce。"""
    results: list[dict[str, Any]] = []
    with PersistentNodeWorker(JS_SIGNER_PATH) as worker:
        for page in (1, 2):
            fresh_nonce = secrets.token_hex(8)
            results.append(worker.call("signAsync", page, fresh_nonce, DEMO_TS))
    return results


def verify(fn: Callable[..., Any]) -> dict[str, Any]:
    try:
        items = fn()
    except Exception as exc:
        return {
            "passed": False,
            "expected": "<64-hex SHA256 + unique nonces>",
            "actual": None,
            "diff_label": "async_sign",
            "error": f"{type(exc).__name__}: {exc}",
            "message": f"异步签名执行失败: {type(exc).__name__}: {exc}",
        }

    if not isinstance(items, list) or len(items) != 2:
        return {
            "passed": False,
            "expected": "2 signed page records",
            "actual": str(type(items)),
            "diff_label": "async_sign",
            "error": None,
            "message": "返回值必须为包含第 1、2 页结果的列表",
        }

    p1, p2 = items[0], items[1]
    exp1 = _server_expected_sign(p1["page"], str(p1["nonce"]), int(p1["ts"]))
    exp2 = _server_expected_sign(p2["page"], str(p2["nonce"]), int(p2["ts"]))

    if str(p1.get("sign")) != exp1:
        return {
            "passed": False,
            "expected": exp1,
            "actual": str(p1.get("sign")),
            "diff_label": "page1_async_sign",
            "error": None,
            "message": f"第 1 页签名错误（疑似漏 await 得到 {p1.get('sign')!r}）",
        }

    if str(p2.get("sign")) != exp2:
        return {
            "passed": False,
            "expected": exp2,
            "actual": str(p2.get("sign")),
            "diff_label": "page2_async_sign",
            "error": None,
            "message": "第 2 页签名与预期不符",
        }

    if not p1.get("nonce") or p1.get("nonce") == p2.get("nonce"):
        return {
            "passed": False,
            "expected": "distinct_nonce_for_page_2",
            "actual": str(p2.get("nonce")),
            "diff_label": "nonce_replay",
            "error": None,
            "message": f"检测到 Nonce 重放冲突：第 1 页与第 2 页复用了相同 nonce={p1.get('nonce')!r}！",
        }

    return {
        "passed": True,
        "expected": exp1,
        "actual": str(p1["sign"]),
        "diff_label": "async_sign",
        "error": None,
        "message": f"2 页异步 WebCrypto 签名全部通过且 Nonce 唯一 ({p1['nonce'][:8]} != {p2['nonce'][:8]})",
    }


if __name__ == "__main__":
    print(f"=== Challenge {CHALLENGE_ID:02d}: {TITLE} ===")
    print("buggy_fetch_two_pages:", verify(buggy_fetch_two_pages)["message"])
    print("fixed_fetch_two_pages:", verify(fixed_fetch_two_pages)["message"])
