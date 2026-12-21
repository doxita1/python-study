"""
一键全仓库 JS 逆向健康体检 & 学习资产总览面板 CLI（reverse_doctor.py）

功能：
  - 默认模式（快速体检，通常 < 5 秒）：
      1. 核验 Python 加密库 + Node.js / npm + 7 个核心 npm 包；
      2. 自动盘点全仓库学习资产数量（文档 / 速查笔记 / 离线 F12 靶场 / 工具脚本 / 标准算法 / L1–LN 实战实验室 / 排错闯关 / AI 提示词）；
      3. 运行 8 个核心工具与靶场快速自检（`crypto_identifier` / `diff_debugger` / `curl_to_spec` / `har_analyzer` / `cipher_trial` / `ast_workbench` / `node_sign_server` / `playground_server`）。
  - `--full` 模式（深度全检）：
      额外执行 `algorithms/test_all_algorithms.py`（5 组 Python vs Node 跨语言算法验算）与
      `challenges/grade_challenges.py --mode=solution`（全部 30 关交互式闯关参考答案验算）。

用法示例：
  .venv/Scripts/python.exe 02_js_reverse/tools/reverse_doctor.py
  .venv/Scripts/python.exe 02_js_reverse/tools/reverse_doctor.py --full
"""

from __future__ import annotations

import argparse
import importlib
import importlib.metadata
import json
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

MODULE_ROOT = Path(__file__).resolve().parent.parent
REPO_ROOT = MODULE_ROOT.parent

PYTHON_DEPS = [
    ("Crypto", "pycryptodome"),
    ("cryptography", "cryptography"),
    ("gmssl", "gmssl"),
    ("dotenv", "python-dotenv"),
]

NODE_DEPS = [
    "crypto-js",
    "sm-crypto",
    "node-forge",
    "@babel/parser",
    "@babel/traverse",
    "@babel/generator",
    "@babel/types",
]

LEVEL_RE = re.compile(r"^L(\d+)_", re.IGNORECASE)


def _check_python_env() -> tuple[bool, list[str], str]:
    missing: list[str] = []
    versions: list[str] = []
    for mod_name, dist_name in PYTHON_DEPS:
        try:
            mod = importlib.import_module(mod_name)
            ver = getattr(mod, "__version__", None)
            if not ver:
                try:
                    ver = importlib.metadata.version(dist_name)
                except importlib.metadata.PackageNotFoundError:
                    ver = "OK"
            versions.append(f"{mod_name}={ver}")
        except Exception:
            missing.append(mod_name)
    py_ver = sys.version.split()[0]
    summary = f"Python {py_ver} | " + ", ".join(versions)
    return len(missing) == 0, missing, summary


def _check_node_env() -> tuple[bool, list[str], str]:
    node_exe = shutil.which("node")
    npm_exe = shutil.which("npm")
    if not node_exe or not npm_exe:
        return False, ["node/npm"], "未检测到 Node.js 或 npm"

    node_ver = subprocess.run(
        [node_exe, "-v"], capture_output=True, text=True, encoding="utf-8", timeout=10
    ).stdout.strip()
    npm_ver = subprocess.run(
        [npm_exe, "-v"], capture_output=True, text=True, encoding="utf-8", timeout=10
    ).stdout.strip()

    check_js = (
        "const pkgs = "
        + json.dumps(NODE_DEPS)
        + "; const miss = [];"
        "for (const p of pkgs) { try { require(p + '/package.json'); } catch (_) { miss.push(p); } }"
        "console.log(JSON.stringify(miss));"
    )
    env = os.environ.copy()
    nm = MODULE_ROOT / "node_modules"
    env["NODE_PATH"] = str(nm) + (os.pathsep + env["NODE_PATH"] if env.get("NODE_PATH") else "")
    proc = subprocess.run(
        [node_exe, "-e", check_js],
        capture_output=True,
        text=True,
        encoding="utf-8",
        cwd=str(MODULE_ROOT),
        env=env,
        timeout=10,
    )
    if proc.returncode != 0:
        return False, NODE_DEPS, f"Node {node_ver} 包检查异常"
    missing = json.loads(proc.stdout.strip() or "[]")
    ok_cnt = len(NODE_DEPS) - len(missing)
    return len(missing) == 0, missing, f"Node {node_ver} / npm {npm_ver} | {ok_cnt}/{len(NODE_DEPS)} npm 包就绪"


def _collect_inventory() -> list[tuple[str, int, str]]:
    docs = sorted((MODULE_ROOT / "docs").glob("*.md")) if (MODULE_ROOT / "docs").exists() else []
    notes = sorted((MODULE_ROOT / "notes").glob("*.md")) if (MODULE_ROOT / "notes").exists() else []
    toolkit_files = [
        f
        for f in (MODULE_ROOT / "toolkit").iterdir()
        if f.is_file() and f.suffix in (".py", ".js") and f.name != "__init__.py"
    ]
    tool_files = [
        f for f in (MODULE_ROOT / "tools").iterdir() if f.is_file() and f.suffix == ".py"
    ]
    algo_pairs = sorted((MODULE_ROOT / "algorithms").glob("0*.py"))
    cases = sorted(
        [
            d
            for d in (MODULE_ROOT / "cases").iterdir()
            if d.is_dir() and LEVEL_RE.match(d.name)
        ],
        key=lambda d: int(LEVEL_RE.match(d.name).group(1)),  # type: ignore[union-attr]
    )
    challenges = (
        sorted((MODULE_ROOT / "challenges").glob("challenge_*.py"))
        if (MODULE_ROOT / "challenges").exists()
        else []
    )
    prompts_dir = REPO_ROOT / "03_prompts"
    prompts = (
        sorted(p for p in prompts_dir.glob("*.md") if re.match(r"^\d+_", p.name))
        if prompts_dir.exists()
        else []
    )
    pg_html = MODULE_ROOT / "playground" / "static" / "index.html"
    pg_drills = (
        len(re.findall(r'id="btnDrill\d+"', pg_html.read_text(encoding="utf-8", errors="ignore")))
        if pg_html.exists()
        else 0
    )

    case_range = f"L1..L{len(cases)}" if cases else "0"
    chal_range = f"C01..C{len(challenges):02d}" if challenges else "0"
    return [
        ("体系化教程与手册 (docs/)", len(docs), f"00..{len(docs) - 1:02d}" if docs else "-"),
        ("速查口袋笔记 (notes/)", len(notes), ", ".join(p.name for p in notes) or "-"),
        ("离线 F12 靶场 (playground/)", pg_drills, f"Drills 1..{pg_drills} (100% 离线零 CDN)" if pg_drills else "-"),
        ("核心脚手架工具 (toolkit/)", len(toolkit_files), "node_runner / har_analyzer / cipher_trial / ast_workbench / ..."),
        ("工程效率命令行 (tools/)", len(tool_files), ", ".join(p.name for p in tool_files)),
        ("标准加解密对照 (algorithms/)", len(algo_pairs), "Base64 / Hash / AES-DES / RSA / SM2-SM3-SM4 (Py+JS)"),
        ("可运行阶梯案例 (cases/L*)", len(cases), case_range),
        ("交互式排错闯关 (challenges/)", len(challenges), chal_range),
        ("AI 协同提示词库 (03_prompts/)", len(prompts), f"00..{len(prompts) - 1:02d}" if prompts else "-"),
    ]


def _run_smoke(label: str, script_rel: str, args: list[str], timeout: float = 30.0) -> tuple[bool, float, str]:
    script_path = MODULE_ROOT / script_rel
    env = os.environ.copy()
    env["PYTHONUTF8"] = "1"
    env["PYTHONIOENCODING"] = "utf-8"

    runner = (shutil.which("node") or "node") if script_path.suffix in (".js", ".mjs") else sys.executable

    t0 = time.perf_counter()
    try:
        proc = subprocess.run(
            [runner, str(script_path), *args],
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
            tail = lines[-1][:76] if lines else "OK"
            return True, elapsed, tail
        err = (proc.stderr or proc.stdout).strip().splitlines()
        return False, elapsed, (err[-1] if err else f"exit={proc.returncode}")[:120]
    except subprocess.TimeoutExpired:
        return False, time.perf_counter() - t0, f"TIMEOUT (>{timeout:.0f}s)"


def main() -> None:
    parser = argparse.ArgumentParser(description="一键全仓库 JS 逆向健康体检 & 学习资产总览面板")
    parser.add_argument(
        "--full",
        action="store_true",
        help="深度体检模式：额外运行 5 组跨语言算法验算 + 全量闯关参考答案验证",
    )
    args = parser.parse_args()

    t_start = time.perf_counter()
    print("=" * 82)
    print(f"02_js_reverse — JS 逆向健康体检 & 学习资产面板 ({'FULL 深度模式' if args.full else 'FAST 快速模式'})")
    print("=" * 82)

    all_ok = True

    # 1. 环境健康检查
    print("[1/3] 运行时与加密依赖健康度")
    py_ok, py_miss, py_summary = _check_python_env()
    node_ok, node_miss, node_summary = _check_node_env()
    print(f"  [{'OK' if py_ok else '!!'}] {py_summary}")
    if py_miss:
        print(f"       缺失 Python 库: {', '.join(py_miss)}")
        all_ok = False
    print(f"  [{'OK' if node_ok else '!!'}] {node_summary}")
    if node_miss:
        print(f"       缺失 npm 依赖 : {', '.join(node_miss)}")
        all_ok = False

    # 2. 学习资产自动盘点
    print("\n[2/3] 仓库 JS 逆向学习资产盘点（自动发现）")
    inventory = _collect_inventory()
    for name, count, note in inventory:
        print(f"  - {name:<30} : {count:>2} 项 | {note}")

    # 3. 核心工具与验算套件自检
    smoke_jobs: list[tuple[str, str, list[str]]] = [
        ("crypto_identifier", "toolkit/crypto_identifier.py", ["--self-test"]),
        ("diff_debugger", "toolkit/diff_debugger.py", ["--self-test"]),
        ("curl_to_spec", "toolkit/curl_to_spec.py", ["--self-test"]),
        ("har_analyzer", "toolkit/har_analyzer.py", ["--self-test"]),
        ("cipher_trial", "toolkit/cipher_trial.py", ["--self-test"]),
        ("ast_workbench", "toolkit/ast_workbench.js", ["--self-test"]),
        ("node_sign_server", "toolkit/node_sign_server.py", ["--self-test"]),
        ("playground_server", "playground/playground_server.py", ["--self-test"]),
    ]
    if args.full:
        smoke_jobs.extend(
            [
                ("test_all_algorithms", "algorithms/test_all_algorithms.py", []),
                ("grade_challenges", "challenges/grade_challenges.py", ["--mode=solution"]),
            ]
        )

    print(f"\n[3/3] 自动化功能自检 ({len(smoke_jobs)} 项)")
    passed = 0
    for label, rel, cli_args in smoke_jobs:
        ok, elapsed, tail = _run_smoke(label, rel, cli_args)
        if ok:
            passed += 1
            print(f"  [PASS] {label:<20} ({elapsed:>4.2f}s) | {tail}")
        else:
            all_ok = False
            print(f"  [FAIL] {label:<20} ({elapsed:>4.2f}s) | {tail}")

    total_time = time.perf_counter() - t_start
    print("=" * 82)
    if all_ok:
        print(
            f"体检结果: 全部健康！自检 {passed}/{len(smoke_jobs)} PASS | 总耗时 {total_time:.2f}s"
        )
        if not args.full:
            print("提示：需要加测全量算法对照与全部闯关，请加 `--full`；回归全部案例请运行 `tools/run_all_cases.py`。")
    else:
        print(f"体检未通过（自检 {passed}/{len(smoke_jobs)} 通过），请按上方 [!!]/[FAIL] 项修复后重试。")
        sys.exit(1)


if __name__ == "__main__":
    main()
