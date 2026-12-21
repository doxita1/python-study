"""
全案例自动一键回归运行器（run_all_cases.py）

自动按自然数字顺序（L1, L2, ..., L11, ...）发现 `02_js_reverse/cases/L*` 下的全部实战案例，
识别各案例主运行脚本（优先 `mock_server_and_client.py`，否则 `demo.py`），逐一执行并输出汇总表。

用法示例：
  .venv/Scripts/python.exe 02_js_reverse/tools/run_all_cases.py --list
  .venv/Scripts/python.exe 02_js_reverse/tools/run_all_cases.py
  .venv/Scripts/python.exe 02_js_reverse/tools/run_all_cases.py --only L1,L3,L6
  .venv/Scripts/python.exe 02_js_reverse/tools/run_all_cases.py --skip-network
  .venv/Scripts/python.exe 02_js_reverse/tools/run_all_cases.py --timeout 45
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
LEVEL_RE = re.compile(r"^L(\d+)", re.IGNORECASE)


@dataclass(frozen=True)
class CaseEntry:
    level_num: int
    level_tag: str
    folder_name: str
    case_dir: Path
    runner_script: Path
    requires_network: bool


def _detect_requires_network(case_dir: Path, runner_script: Path) -> bool:
    """判断案例是否访问公网靶场（如 scrape.center），以便离线时用 --skip-network 跳过。"""
    if runner_script.name == "mock_server_and_client.py":
        return False
    if "lab" in case_dir.name.lower():
        return False
    try:
        content = runner_script.read_text(encoding="utf-8", errors="ignore")
        if "scrape.center" in content:
            return True
    except OSError:
        pass
    return False


def discover_cases() -> list[CaseEntry]:
    entries: list[CaseEntry] = []
    if not CASES_DIR.exists():
        return entries

    for child in CASES_DIR.iterdir():
        if not child.is_dir():
            continue
        match = LEVEL_RE.match(child.name)
        if not match:
            continue

        level_num = int(match.group(1))
        level_tag = f"L{level_num}"

        mock_script = child / "mock_server_and_client.py"
        demo_script = child / "demo.py"
        if mock_script.exists():
            runner = mock_script
        elif demo_script.exists():
            runner = demo_script
        else:
            continue

        entries.append(
            CaseEntry(
                level_num=level_num,
                level_tag=level_tag,
                folder_name=child.name,
                case_dir=child,
                runner_script=runner,
                requires_network=_detect_requires_network(child, runner),
            )
        )

    entries.sort(key=lambda e: (e.level_num, e.folder_name))
    return entries


def filter_cases(cases: list[CaseEntry], only_raw: str | None) -> list[CaseEntry]:
    if not only_raw:
        return cases
    tokens = {tok.strip().lower() for tok in only_raw.split(",") if tok.strip()}
    selected: list[CaseEntry] = []
    for c in cases:
        if c.level_tag.lower() in tokens or c.folder_name.lower() in tokens:
            selected.append(c)
    return selected


def run_single_case(entry: CaseEntry, timeout: float) -> tuple[str, float, str]:
    """执行单个案例，返回 (status, elapsed_sec, detail_msg)。"""
    env = os.environ.copy()
    env["PYTHONUTF8"] = "1"
    env["PYTHONIOENCODING"] = "utf-8"

    start = time.perf_counter()
    try:
        proc = subprocess.run(
            [sys.executable, str(entry.runner_script)],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            cwd=str(entry.case_dir),
            env=env,
            timeout=timeout,
        )
        elapsed = time.perf_counter() - start
        if proc.returncode == 0:
            lines = [ln.strip() for ln in proc.stdout.splitlines() if ln.strip()]
            tail = lines[-1][:90] if lines else "exit 0"
            return "PASS", elapsed, tail
        err = (proc.stderr or proc.stdout).strip()
        err_lines = [ln.strip() for ln in err.splitlines() if ln.strip()]
        snippet = " | ".join(err_lines[-3:])[:180]
        return f"FAIL({proc.returncode})", elapsed, snippet
    except subprocess.TimeoutExpired:
        elapsed = time.perf_counter() - start
        return "TIMEOUT", elapsed, f"超过 {timeout:.0f}s 超时中止"
    except Exception as exc:
        elapsed = time.perf_counter() - start
        return "ERROR", elapsed, str(exc)[:180]


def print_case_list(cases: list[CaseEntry]) -> None:
    print("=" * 84)
    print(f"已发现 {len(cases)} 个阶梯案例（02_js_reverse/cases/L*）")
    print("=" * 84)
    print(f"  {'Level':<6} {'Case Directory':<34} {'Mode':<8} {'Primary Runner'}")
    print("  " + "-" * 78)
    for c in cases:
        mode = "live" if c.requires_network else "local"
        print(f"  {c.level_tag:<6} {c.folder_name:<34} {mode:<8} {c.runner_script.name}")
    print("=" * 84)


def main() -> None:
    parser = argparse.ArgumentParser(description="全案例自动一键回归运行器（按 L1..LN 顺序）")
    parser.add_argument("--list", action="store_true", help="仅列出发现的全部案例与运行入口，不执行")
    parser.add_argument("--only", help="仅运行指定案例（逗号分隔，如 L1,L3,L6 或完整目录名）")
    parser.add_argument(
        "--skip-network",
        action="store_true",
        help="跳过需要访问公网靶场的案例（如 scrape.center），仅运行本地自包含实验",
    )
    parser.add_argument("--timeout", type=float, default=30.0, help="单个案例超时秒数（默认 30）")
    parser.add_argument("--verbose", action="store_true", help="通过时也显示末行摘要输出")
    args = parser.parse_args()

    all_cases = discover_cases()
    if args.list:
        print_case_list(all_cases)
        return

    selected = filter_cases(all_cases, args.only)
    if not selected:
        print("[!!] 未匹配到任何可运行的案例，请先运行 --list 查看可用案例名称。")
        sys.exit(1)

    print("=" * 88)
    print(
        f"02_js_reverse 全案例回归运行器 | 目标: {len(selected)} 个案例 | "
        f"skip_network={args.skip_network} | timeout={args.timeout:.0f}s"
    )
    print("=" * 88)
    print(f"  {'Case':<34} {'Mode':<7} {'Elapsed':>8}  {'Status'}")
    print("  " + "-" * 82)

    passed = 0
    skipped = 0
    failed = 0
    failure_notes: list[tuple[str, str]] = []

    for entry in selected:
        mode = "live" if entry.requires_network else "local"
        if args.skip_network and entry.requires_network:
            skipped += 1
            print(f"  {entry.folder_name:<34} {mode:<7} {'0.00s':>8}  SKIP (offline mode)")
            continue

        status, elapsed, detail = run_single_case(entry, timeout=args.timeout)
        if status == "PASS":
            passed += 1
            extra = f" | {detail}" if args.verbose else ""
            print(f"  {entry.folder_name:<34} {mode:<7} {elapsed:>7.2f}s  PASS{extra}")
        else:
            failed += 1
            print(f"  {entry.folder_name:<34} {mode:<7} {elapsed:>7.2f}s  {status}")
            failure_notes.append((entry.folder_name, detail))

    print("=" * 88)
    print(f"汇总: PASS={passed} | SKIP={skipped} | FAIL={failed} | TOTAL={len(selected)}")
    if failure_notes:
        print("\n失败详情（仅打印末 3 行关键信息）：")
        for name, msg in failure_notes:
            print(f"  - {name}: {msg}")
        sys.exit(1)

    print("全部已执行案例 100% PASS！")


if __name__ == "__main__":
    main()
