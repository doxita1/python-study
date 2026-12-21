"""
L23 教学验证脚本：前端 4 类反调试防御机制认知与隔离沙箱安全观测实战（demo.py）

运行方式（在仓库根目录）：
    .venv/Scripts/python.exe 02_js_reverse/cases/L23_anti_debug_study_lab/demo.py

本脚本 100% 本地隔离运行（零常驻定时器、零副作用）：
    1. 通过 NodeRunner 运行 `anti_debug_patterns.js` 获取基准业务输出；
    2. 通过 NodeRunner 运行 `safe_observer.js` 在隔离 VM 沙箱内安全观测全部 4 类模式：
       - 定时循环 debugger
       - Function("debugger") 动态构造
       - Date.now() 耗时差探测
       - console.log 对象 getter 探测
    3. 断言 4/4 模式全部准确检出，且目标业务签名与基准输出 100% 一致！
"""

from __future__ import annotations

import sys
from pathlib import Path

CASE_DIR = Path(__file__).resolve().parent
JS_REVERSE_ROOT = CASE_DIR.parents[1]
if str(JS_REVERSE_ROOT) not in sys.path:
    sys.path.insert(0, str(JS_REVERSE_ROOT))

from toolkit.node_runner import NodeRunner

PATTERNS_JS = CASE_DIR / "anti_debug_patterns.js"
OBSERVER_JS = CASE_DIR / "safe_observer.js"


def main() -> None:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")

    patterns_runner = NodeRunner(PATTERNS_JS)
    observer_runner = NodeRunner(OBSERVER_JS)

    page = 2
    ts = 1700001234
    baseline = patterns_runner.call("runTargetBaseline", page, ts)
    report = observer_runner.call("observeAllPatterns", page, ts)

    if not report["allDetected"]:
        raise AssertionError(f"未能检出全部 4 类反调试模式: {report['results']}")
    if not report["allTokensMatch"] or report["baselineToken"] != baseline["token"]:
        raise AssertionError("观测期间业务签名基准值发生变化！")

    print("[L23 反调试防御机制认知与安全观测实战] PASS")
    print(f"  基准业务验算 : baseline == observed ({baseline['token']}) | 检出率=4/4 | 零残留定时器")
    for idx, row in enumerate(report["results"], start=1):
        print(f"  {idx}. [{row['id']:<29}] {row['signal']}")


if __name__ == "__main__":
    main()
