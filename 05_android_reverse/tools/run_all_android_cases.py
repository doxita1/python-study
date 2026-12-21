"""
05_android_reverse 全量实战案例自动发现与一键回归运行器（run_all_android_cases.py）

功能：
  自动按自然编号顺序扫描 `05_android_reverse/cases/A*` 目录（优先运行 `mock_server_and_client.py`，
  其次 `demo.py`），逐一执行并打印统一汇总报表（PASS / SKIP / FAIL / 耗时）。

用法示例：
  .venv/Scripts/python.exe 05_android_reverse/tools/run_all_android_cases.py --list
  .venv/Scripts/python.exe 05_android_reverse/tools/run_all_android_cases.py
  .venv/Scripts/python.exe 05_android_reverse/tools/run_all_android_cases.py --only A1,A3,A5
"""

from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path

MODULE_ROOT = Path(__file__).resolve().parent.parent
CASES_DIR = MODULE_ROOT / "cases"
CASE_RE = re.compile(r"^A(\d+)_", re.IGNORECASE)


@dataclass
class AndroidCase:
    level: int
    tag: str
    dir_name: str
    runner_path: Path | None


def discover_cases() -> list[AndroidCase]:
    if not CASES_DIR.exists():
        return []
    found: list[AndroidCase] = []
    for d in CASES_DIR.iterdir():
        if not d.is_dir():
            continue
        m = CASE_RE.match(d.name)
        if not m:
            continue
        lvl = int(m.group(1))
        runner: Path | None = None
        for cand in ("mock_server_and_client.py", "demo.py"):
            p = d / cand
            if p.exists():
                runner = p
                break
        found.append(AndroidCase(level=lvl, tag=f"A{lvl}", dir_name=d.name, runner_path=runner))
    found.sort(key=lambda c: c.level)
    return found


def run_one(case: AndroidCase, timeout: float) -> tuple[str, float, str]:
    if case.runner_path is None:
        return "SKIP", 0.0, "未找到 mock_server_and_client.py 或 demo.py"

    env = os.environ.copy()
    env["PYTHONUTF8"] = "1"
    env["PYTHONIOENCODING"] = "utf-8"

    t0 = time.perf_counter()
    try:
        proc = subprocess.run(
            [sys.executable, str(case.runner_path)],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            cwd=str(MODULE_ROOT.parent),
            env=env,
            timeout=timeout,
        )
        elapsed = time.perf_counter() - t0
        if proc.returncode == 0:
            lines = [ln.strip() for ln in proc.stdout.splitlines() if ln.strip()]
            note = lines[-1][:70] if lines else "OK"
            return "PASS", elapsed, note
        err_lines = [ln.strip() for ln in (proc.stderr or proc.stdout).splitlines() if ln.strip()]
        note = err_lines[-1][:90] if err_lines else f"exit={proc.returncode}"
        return "FAIL", elapsed, note
    except subprocess.TimeoutExpired:
        return "FAIL", time.perf_counter() - t0, f"TIMEOUT (>{timeout:.0f}s)"


def main() -> None:
    parser = argparse.ArgumentParser(description="05_android_reverse 实战案例自动一键回归运行器")
    parser.add_argument("--list", action="store_true", help="列出全部已发现的 A1..AN 实战案例")
    parser.add_argument("--only", help="只运行指定案例，逗号分隔（如 A1,A2,A5）")
    parser.add_argument("--timeout", type=float, default=30.0, help="单个案例超时秒数（默认 30s）")
    args = parser.parse_args()

    cases = discover_cases()
    if args.only:
        wanted = {tok.strip().upper() for tok in args.only.split(",") if tok.strip()}
        cases = [c for c in cases if c.tag.upper() in wanted or c.dir_name.upper() in wanted]

    if args.list:
        print(f"共发现 {len(cases)} 个安卓逆向实战案例 (05_android_reverse/cases/):")
        for c in cases:
            runner_name = c.runner_path.name if c.runner_path else "<missing>"
            print(f"  {c.tag:<4} | {c.dir_name:<48} | {runner_name}")
        return

    if not cases:
        print("未发现任何匹配的 A* 实战案例。")
        sys.exit(1)

    print("=" * 84)
    print(f"05_android_reverse 实战案例回归运行器 | 目标数: {len(cases)} | 超时: {args.timeout:.0f}s")
    print("=" * 84)

    passed = skipped = failed = 0
    t_total = time.perf_counter()
    for c in cases:
        status, elapsed, note = run_one(c, args.timeout)
        if status == "PASS":
            passed += 1
        elif status == "SKIP":
            skipped += 1
        else:
            failed += 1
        print(f"  [{status:<4}] {c.tag:<4} {c.dir_name:<44} ({elapsed:>4.2f}s) | {note}")

    total_time = time.perf_counter() - t_total
    print("=" * 84)
    print(f"汇总: PASS={passed} | SKIP={skipped} | FAIL={failed} | TOTAL={len(cases)} | 总耗时 {total_time:.2f}s")
    if failed > 0:
        sys.exit(1)


if __name__ == "__main__":
    main()
