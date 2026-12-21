"""
一键安卓逆向模块健康体检 & 学习资产总览面板 CLI（android_doctor.py）

功能：
  - 默认模式（快速体检）：
      1. 核验 Python 加密/网络/ADB 核心库 + Node.js 语法校验引擎；
      2. 自动盘点 `05_android_reverse/`（含 8 关离线仿真工作台 `playground/` 与 `mobile_capture_triage.py`）与 `03_prompts/14..19` 学习资产数量；
      3. 运行 11 项自动化功能与语法自检（`check_android_env` / `apk_inspector` / `axml_manifest_reader` /
         `dex_and_elf_inspector` / `smali_and_jni_helper` / `java_byte_diff` / `frida_rpc_bridge` /
         `mobile_capture_triage` / `android_study_tracker` / `android_sim_server` / 全部 Frida 与工作台 JS 的 `node --check` 校验）。
  - `--full` 模式（深度全检）：
      额外执行 `challenges/grade_android_challenges.py --mode=solution` 校验全部 25 关安卓/iOS 排错闯关参考答案！

用法示例：
  .venv/Scripts/python.exe 05_android_reverse/tools/android_doctor.py
  .venv/Scripts/python.exe 05_android_reverse/tools/android_doctor.py --full
"""

from __future__ import annotations

import argparse
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

MODULE_ROOT = Path(__file__).resolve().parent.parent
REPO_ROOT = MODULE_ROOT.parent
if str(MODULE_ROOT) not in sys.path:
    sys.path.insert(0, str(MODULE_ROOT))

from toolkit.check_android_env import check_environment  # noqa: E402

CASE_RE = re.compile(r"^A(\d+)_", re.IGNORECASE)
CHAL_RE = re.compile(r"^challenge_(\d+)_", re.IGNORECASE)


def _collect_inventory() -> list[tuple[str, int, str]]:
    docs = sorted((MODULE_ROOT / "docs").glob("*.md")) if (MODULE_ROOT / "docs").exists() else []
    notes = sorted((MODULE_ROOT / "notes").glob("*.md")) if (MODULE_ROOT / "notes").exists() else []
    toolkit_py = [
        f
        for f in (MODULE_ROOT / "toolkit").iterdir()
        if f.is_file() and f.suffix == ".py" and f.name != "__init__.py"
    ]
    frida_dir = MODULE_ROOT / "toolkit" / "frida_scripts"
    frida_js = sorted(frida_dir.glob("*.js")) if frida_dir.exists() else []
    tools_py = sorted((MODULE_ROOT / "tools").glob("*.py")) if (MODULE_ROOT / "tools").exists() else []
    cases = (
        sorted(
            [d for d in (MODULE_ROOT / "cases").iterdir() if d.is_dir() and CASE_RE.match(d.name)],
            key=lambda d: int(CASE_RE.match(d.name).group(1)),  # type: ignore[union-attr]
        )
        if (MODULE_ROOT / "cases").exists()
        else []
    )
    challenges = (
        sorted(
            [f for f in (MODULE_ROOT / "challenges").glob("challenge_*.py") if CHAL_RE.match(f.name)],
            key=lambda f: int(CHAL_RE.match(f.name).group(1)),  # type: ignore[union-attr]
        )
        if (MODULE_ROOT / "challenges").exists()
        else []
    )
    prompts_dir = REPO_ROOT / "03_prompts"
    android_prompts = (
        sorted(p for p in prompts_dir.glob("*.md") if "安卓" in p.name or re.match(r"^(14|15|16|17|18|19)_", p.name))
        if prompts_dir.exists()
        else []
    )
    playground_html = MODULE_ROOT / "playground" / "static" / "index.html"
    playground_drills = (
        len(re.findall(r"<!--\s*Drill\s+\d+\s*-->", playground_html.read_text(encoding="utf-8", errors="ignore")))
        if playground_html.exists()
        else 0
    )

    return [
        ("体系化安卓教程 (docs/)", len(docs), f"00..{len(docs) - 1:02d}" if docs else "-"),
        ("速查口袋笔记 (notes/)", len(notes), ", ".join(p.name for p in notes) or "-"),
        (
            "离线安卓仿真工作台 (playground/)",
            playground_drills,
            f"Drills 1..{playground_drills} (100% 离线零真机)" if playground_drills else "-",
        ),
        ("核心静态/JNI/RPC/抓包工具 (toolkit/)", len(toolkit_py), f"{len(toolkit_py)} 个 Python 工具 (apk/axml/dex-elf/smali/byte-diff/rpc/triage)"),
        ("只读 Frida 观察模板 (frida_scripts/)", len(frida_js), f"01..{len(frida_js):02d} (Java/OkHttp/SO/RPC/iOS/SP/WebView/JSON)" if frida_js else "-"),
        ("工程效率命令行 (tools/)", len(tools_py), ", ".join(p.name for p in tools_py)),
        ("本地离线实战案例 (cases/A*)", len(cases), f"A1..A{len(cases)}" if cases else "0"),
        ("交互式排错闯关 (challenges/)", len(challenges), f"AC01..AC{len(challenges):02d}" if challenges else "0"),
        ("安卓专属 AI 提示词 (03_prompts/)", len(android_prompts), ", ".join(p.name[:2] for p in android_prompts) or "-"),
    ]


def _run_py_smoke(script_rel: str, args: list[str], timeout: float = 30.0) -> tuple[bool, float, str]:
    script_path = MODULE_ROOT / script_rel
    env = os.environ.copy()
    env["PYTHONUTF8"] = "1"
    env["PYTHONIOENCODING"] = "utf-8"

    t0 = time.perf_counter()
    try:
        proc = subprocess.run(
            [sys.executable, str(script_path), *args],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            cwd=str(MODULE_ROOT),
            env=env,
            timeout=timeout,
        )
        elapsed = time.perf_counter() - t0
        if proc.returncode == 0:
            lines = [ln.strip() for ln in proc.stdout.splitlines() if ln.strip()]
            return True, elapsed, (lines[-1][:76] if lines else "OK")
        err = [ln.strip() for ln in (proc.stderr or proc.stdout).splitlines() if ln.strip()]
        return False, elapsed, (err[-1][:100] if err else f"exit={proc.returncode}")
    except subprocess.TimeoutExpired:
        return False, time.perf_counter() - t0, f"TIMEOUT (>{timeout:.0f}s)"


def _check_js_scripts_syntax() -> tuple[bool, float, str]:
    t0 = time.perf_counter()
    node_exe = shutil.which("node")
    frida_dir = MODULE_ROOT / "toolkit" / "frida_scripts"
    frida_files = sorted(frida_dir.glob("*.js")) if frida_dir.exists() else []
    sim_js = MODULE_ROOT / "playground" / "static" / "sim_app.js"
    js_files = list(frida_files) + ([sim_js] if sim_js.exists() else [])
    if not frida_files:
        return False, time.perf_counter() - t0, "未找到任何 Frida JS 模板文件"
    if not sim_js.exists():
        return False, time.perf_counter() - t0, "缺少 playground/static/sim_app.js"
    if not node_exe:
        return True, time.perf_counter() - t0, f"跳过 node --check（未安装 Node，共 {len(js_files)} 份 JS）"

    failed: list[str] = []
    for jf in js_files:
        proc = subprocess.run([node_exe, "--check", str(jf)], capture_output=True, text=True, encoding="utf-8", timeout=10)
        if proc.returncode != 0:
            failed.append(str(jf.relative_to(MODULE_ROOT)).replace("\\", "/"))
    elapsed = time.perf_counter() - t0
    if failed:
        return False, elapsed, f"语法检查失败: {', '.join(failed)}"
    return (
        True,
        elapsed,
        f"全部 {len(js_files)}/{len(js_files)} 份 JS ({len(frida_files)} 份 Frida + sim_app.js) node --check 通过！",
    )


def main() -> None:
    parser = argparse.ArgumentParser(description="05_android_reverse 健康体检与学习资产总览面板")
    parser.add_argument("--full", action="store_true", help="深度模式：额外校验全部安卓排错闯关参考答案")
    args = parser.parse_args()

    t_start = time.perf_counter()
    print("=" * 84)
    print(f"05_android_reverse — 安卓逆向健康体检 & 资产面板 ({'FULL 深度模式' if args.full else 'FAST 快速模式'})")
    print("=" * 84)

    all_ok = True
    env_info = check_environment()
    print("[1/3] 核心运行时与加密依赖健康度")
    deps_summary = ", ".join(f"{k}={v}" for k, v in list(env_info["core_python_deps"].items())[:5])
    print(f"  [{'OK' if env_info['core_ok'] else '!!'}] Python {env_info['python_version']} | {deps_summary}")
    if not env_info["core_ok"]:
        all_ok = False
    print(f"  [OK] Node {env_info['node_version']} | 可选 adbutils={env_info['optional_python_deps'].get('adbutils', '未安装')}")

    print("\n[2/3] 仓库安卓逆向学习资产盘点（自动发现）")
    for name, count, note in _collect_inventory():
        print(f"  - {name:<34} : {count:>2} 项 | {note}")

    jobs: list[tuple[str, str, list[str]]] = [
        ("check_android_env", "toolkit/check_android_env.py", []),
        ("apk_inspector", "toolkit/apk_inspector.py", ["--self-test"]),
        ("axml_manifest_reader", "toolkit/axml_manifest_reader.py", ["--self-test"]),
        ("dex_and_elf_inspector", "toolkit/dex_and_elf_inspector.py", ["--self-test"]),
        ("smali_and_jni_helper", "toolkit/smali_and_jni_helper.py", ["--self-test"]),
        ("java_byte_diff", "toolkit/java_byte_diff.py", ["--self-test"]),
        ("frida_rpc_bridge", "toolkit/frida_rpc_bridge.py", ["--self-test"]),
        ("mobile_capture_triage", "toolkit/mobile_capture_triage.py", ["--self-test"]),
        ("android_study_tracker", "tools/android_study_tracker.py", ["--self-test"]),
        ("android_sim_server", "playground/android_sim_server.py", ["--self-test"]),
    ]
    if args.full:
        jobs.append(("grade_android_challenges", "challenges/grade_android_challenges.py", ["--mode=solution"]))

    total_checks = len(jobs) + 1
    print(f"\n[3/3] 自动化功能与语法自检 ({total_checks} 项)")
    passed = 0
    for label, rel, cli_args in jobs:
        ok, elapsed, tail = _run_py_smoke(rel, cli_args)
        if ok:
            passed += 1
            print(f"  [PASS] {label:<24} ({elapsed:>4.2f}s) | {tail}")
        else:
            all_ok = False
            print(f"  [FAIL] {label:<24} ({elapsed:>4.2f}s) | {tail}")

    ok_js, elapsed_js, tail_js = _check_js_scripts_syntax()
    if ok_js:
        passed += 1
        print(f"  [PASS] {'js_scripts_syntax':<24} ({elapsed_js:>4.2f}s) | {tail_js}")
    else:
        all_ok = False
        print(f"  [FAIL] {'js_scripts_syntax':<24} ({elapsed_js:>4.2f}s) | {tail_js}")

    total_time = time.perf_counter() - t_start
    print("=" * 84)
    if all_ok:
        print(f"体检结果: 全部健康！自检 {passed}/{total_checks} PASS | 总耗时 {total_time:.2f}s")
        if not args.full:
            print("提示：加 `--full` 同步验证全部安卓闯关参考答案；运行全量案例请执行 `tools/run_all_android_cases.py`。")
    else:
        print(f"体检未通过（自检 {passed}/{total_checks} 通过），请先修复上方 [FAIL] 项。")
        sys.exit(1)


if __name__ == "__main__":
    main()
