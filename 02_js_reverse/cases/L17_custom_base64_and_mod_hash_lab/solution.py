"""
L17 实战双策略解法（solution.py）：
  - 策略 A（改码表 -> 3 行纯 Python `str.maketrans` 极速还原自定义 Base64）
  - 策略 B（改哈希底层初始向量 -> 先用 `diff_debugger` 确诊魔改，再 5 行 `NodeRunner` 直接调用扣出的 JS！）

记住商业逆向黄金口诀：
    「改码表可 3 行纯 Python 手写还原；改哈希/分组底层常量直接扣 JS 跑 NodeRunner！」

直接运行自测：
    .venv/Scripts/python.exe 02_js_reverse/cases/L17_custom_base64_and_mod_hash_lab/solution.py
"""

from __future__ import annotations

import base64
import hashlib
import json
import sys
from pathlib import Path
from typing import Any

CASE_DIR = Path(__file__).resolve().parent
JS_REVERSE_ROOT = CASE_DIR.parents[1]
if str(JS_REVERSE_ROOT) not in sys.path:
    sys.path.insert(0, str(JS_REVERSE_ROOT))

from toolkit.diff_debugger import diagnose_diff
from toolkit.node_runner import NodeRunner

TARGET_JS = CASE_DIR / "custom_algo_target.js"

# ============================================================================
# 策略 A：自定义 Base64 码表 —— 仅需 3 行 str.maketrans 纯 Python 零成本还原！
# ============================================================================
STD_B64_TABLE = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
CUSTOM_B64_TABLE = "zyxwvutsrqponmlkjihgfedcba9876543210ZYXWVUTSRQPONMLKJIHGFEDCBA-_"

_ENCODE_TRANS = str.maketrans(STD_B64_TABLE, CUSTOM_B64_TABLE)
_DECODE_TRANS = str.maketrans(CUSTOM_B64_TABLE, STD_B64_TABLE)


def custom_b64_encode(text: str) -> str:
    std_b64 = base64.b64encode(text.encode("utf-8")).decode("ascii")
    return std_b64.translate(_ENCODE_TRANS)


def custom_b64_decode(custom_b64: str) -> str:
    std_b64 = custom_b64.translate(_DECODE_TRANS)
    return base64.b64decode(std_b64.encode("ascii")).decode("utf-8")


# ============================================================================
# 策略 B：魔改 IV MD5 —— 不浪费时间手写位运算，直接用 NodeRunner 调原 JS！
# ============================================================================
_NODE_RUNNER = NodeRunner(TARGET_JS)


def node_modified_md5(message: str) -> str:
    return str(_NODE_RUNNER.call("modifiedMd5Hex", message))


def build_hybrid_request(params: dict[str, Any]) -> dict[str, str]:
    """混合最佳工程实践：自定义 Base64 用纯 Python maketrans，魔改 MD5 走 NodeRunner。"""
    compact_json = json.dumps(params, ensure_ascii=False, separators=(",", ":"))
    payload = custom_b64_encode(compact_json)
    sign = node_modified_md5(f"{payload}|L17_MOD_SALT")
    return {"payload": payload, "sign": sign}


def diagnose_md5_modification(sample_input: str = "123456") -> dict[str, Any]:
    """用 10 秒基准测试 + toolkit/diff_debugger.py 确诊目标 MD5 是否被魔改。"""
    std_md5 = hashlib.md5(sample_input.encode("utf-8")).hexdigest()
    mod_md5 = node_modified_md5(sample_input)
    report = diagnose_diff(expected=mod_md5, actual=std_md5, label="MD5_baseline_check")
    return {
        "input": sample_input,
        "std_md5": std_md5,
        "mod_md5": mod_md5,
        "diff_report": report,
    }


if __name__ == "__main__":
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")

    # 1) 验证策略 A：纯 Python custom_b64 与 JS 100% 一致
    sample_params = {"page": 1, "keyword": "吉林产权魔改测试", "ts": 1700000000}
    hybrid_req = build_hybrid_request(sample_params)
    js_req = _NODE_RUNNER.call("buildProtectedPayload", sample_params)
    assert hybrid_req == js_req, f"混合输出与原 JS 不一致: {hybrid_req} vs {js_req}"
    assert json.loads(custom_b64_decode(hybrid_req["payload"])) == sample_params

    # 2) 验证策略 B：diff_debugger 精准抓出标准 hashlib.md5 与魔改 MD5 的同长全分歧
    diag = diagnose_md5_modification("123456")
    assert not diag["diff_report"]["matched"]
    top_code = diag["diff_report"]["issues"][0]["code"]

    print("[L17 solution.py] 双策略验算 PASS")
    print(f"  策略 A (maketrans) : Py自定义Base64 == JS自定义Base64 (len={len(hybrid_req['payload'])})")
    print(
        f"  策略 B (魔改确诊)  : hashlib.md5('123456')={diag['std_md5'][:12]}... != 魔改={diag['mod_md5'][:12]}... "
        f"(diff_debugger 命中: {top_code})"
    )
    print(f"  混合请求对照       : hybrid_req == target_js -> 100% 逐字节一致 (sign={hybrid_req['sign']})")
