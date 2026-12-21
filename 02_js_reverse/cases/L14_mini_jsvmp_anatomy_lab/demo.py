"""
L14 实战案例：JSVMP 插桩日志还原 + 纯 Python 5 行重写等价验证

运行方式（在仓库根目录）：
    .venv/Scripts/python.exe 02_js_reverse/cases/L14_mini_jsvmp_anatomy_lab/demo.py

学习目标：
    1. 用 NodeRunner 运行完全黑盒的 Mini-JSVMP 虚拟机脚本；
    2. 运行 opcode_tracer.js 通过插桩数据流日志 30 秒看清隐藏的签名公式；
    3. 用 5 行纯 Python 还原公式，跨 3 组载荷证明与 JSVMP 输出 100% 逐字节一致！
"""

from __future__ import annotations

import hashlib
import sys
import time
from pathlib import Path

MODULE_ROOT = Path(__file__).resolve().parents[2]
if str(MODULE_ROOT) not in sys.path:
    sys.path.insert(0, str(MODULE_ROOT))

from toolkit.node_runner import NodeRunner

CASE_DIR = Path(__file__).resolve().parent
JSVMP_TARGET_JS = CASE_DIR / "mini_jsvmp_target.js"
OPCODE_TRACER_JS = CASE_DIR / "opcode_tracer.js"


def restore_jsvmp_sign_py(api_path: str, page: int, ts: int) -> str:
    """根据插桩日志提炼出的 5 行纯 Python 还原公式（完全脱离 JSVMP 虚拟机！）"""
    raw = f"vmp_v1:{api_path}|{page}|{ts}|JSVMP_KEY_2026"
    digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()
    part1 = digest[:16]
    part2 = bytes(b ^ 0x5A for b in bytes.fromhex(digest[16:32])).hex().upper()
    return f"vm1.{part1}.{part2}"


def main() -> None:
    vm_runner = NodeRunner(JSVMP_TARGET_JS)
    tracer_runner = NodeRunner(OPCODE_TRACER_JS)

    # 1) 对基准样例做一次插桩追踪，直观看到隐藏公式如何一步步显形
    trace = tracer_runner.call("traceJsvmpExecution", "/api/v3/report", 1, 1700000000)

    # 2) 跨 3 组不同业务参数对比：黑盒 JSVMP 输出 == 5 行纯 Python 还原输出
    now_ts = int(time.time())
    cases = [
        ("/api/v3/report", 1, 1700000000),
        ("/api/v3/market/rank", 2, now_ts),
        ("/api/v3/company/detail", 7, now_ts + 5),
    ]
    verified_tokens: list[tuple[tuple[str, int, int], str]] = []
    for path, page, ts in cases:
        vm_token = vm_runner.call("signWithJsvmp", path, page, ts)
        py_token = restore_jsvmp_sign_py(path, page, ts)
        if vm_token != py_token:
            raise AssertionError(f"JSVMP 与纯 Python 还原不一致: vm={vm_token} vs py={py_token}")
        verified_tokens.append(((path, page, ts), py_token))

    print("[L14 Mini-JSVMP 字节码解剖与插桩还原 | Python -> Node] 验证 PASS")
    print(f"  插桩追踪统计 : 共 {trace['total_steps']} 步 VM 指令，提炼 {len(trace['milestones'])} 个关键数据流节点:")
    for m in trace["milestones"]:
        val_preview = m["value"] if len(m["value"]) <= 48 else m["value"][:44] + "..."
        print(f"    - {m['stage']}: {val_preview}")
    print(f"  纯Python验证 : 3/3 组跨参数测试 JSVMP == 纯Python(5行) 100% 一致 (基准={verified_tokens[0][1]})")


if __name__ == "__main__":
    main()
