"""
一键安卓逆向环境自检脚本（check_android_env.py）

检查项：
  1. Python 核心加密与网络库（pycryptodome / cryptography / gmssl / requests / aiohttp / dotenv / openpyxl）；
  2. 可选真机辅助库（adbutils / frida — 未安装仅作友好提示，不影响本机离线学习与退出码）；
  3. Node.js（用于 `node --check` 语法校验全部 Frida JS 观察脚本）；
  4. 系统可选 CLI 工具（adb / java / jadx / apktool / frida — 未装时提示通过 `setup_android_oss_tools.py` 安装到外部目录）；
  5. 环境变量 `ANDROID_TOOLS_ROOT` 外部工具目录检查 + `smali_and_jni_helper` 冒烟验证。

用法：
  .venv/Scripts/python.exe 05_android_reverse/toolkit/check_android_env.py
"""

from __future__ import annotations

import importlib
import importlib.metadata
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

MODULE_ROOT = Path(__file__).resolve().parent.parent
if str(MODULE_ROOT) not in sys.path:
    sys.path.insert(0, str(MODULE_ROOT))

from toolkit.smali_and_jni_helper import java_to_jni  # noqa: E402

CORE_PY_DEPS = [
    ("Crypto", "pycryptodome"),
    ("cryptography", "cryptography"),
    ("gmssl", "gmssl"),
    ("requests", "requests"),
    ("aiohttp", "aiohttp"),
    ("dotenv", "python-dotenv"),
    ("openpyxl", "openpyxl"),
]

OPTIONAL_PY_DEPS = [
    ("adbutils", "adbutils"),
    ("frida", "frida"),
]

OPTIONAL_CLI_TOOLS = [
    ("adb", "Android Platform-Tools（连手机/模拟器执行 adb 命令）"),
    ("java", "JDK 8/11/17（运行 JADX / APKTool / Unidbg 必需）"),
    ("jadx", "JADX GUI/CLI（反编译 APK 为可读 Java 源码）"),
    ("apktool", "APKTool（解包 AndroidManifest.xml 与 Smali）"),
    ("frida", "Frida CLI（配合真机/模拟器动态 Hook，需与手机 frida-server 版本一致）"),
]


def _probe_py_dep(mod_name: str, dist_name: str) -> tuple[bool, str]:
    try:
        mod = importlib.import_module(mod_name)
        ver = getattr(mod, "__version__", None)
        if not ver:
            try:
                ver = importlib.metadata.version(dist_name)
            except importlib.metadata.PackageNotFoundError:
                ver = "installed"
        return True, str(ver)
    except Exception:
        return False, "未安装"


def check_environment() -> dict[str, Any]:
    """执行安卓逆向核心 + 可选设备工具环境体检并返回结构化字典。"""
    core_ok = True
    core_results: dict[str, str] = {}
    missing_core: list[str] = []
    for mod_name, dist_name in CORE_PY_DEPS:
        ok, ver = _probe_py_dep(mod_name, dist_name)
        core_results[dist_name] = ver
        if not ok:
            core_ok = False
            missing_core.append(dist_name)

    optional_py: dict[str, str] = {}
    for mod_name, dist_name in OPTIONAL_PY_DEPS:
        _, ver = _probe_py_dep(mod_name, dist_name)
        optional_py[dist_name] = ver

    node_exe = shutil.which("node")
    node_ver = "未安装"
    if node_exe:
        try:
            node_ver = subprocess.run(
                [node_exe, "-v"], capture_output=True, text=True, encoding="utf-8", timeout=5
            ).stdout.strip()
        except Exception:
            node_ver = "已找到(读取版本失败)"

    cli_status: dict[str, bool] = {}
    for tool_name, _desc in OPTIONAL_CLI_TOOLS:
        cli_status[tool_name] = bool(shutil.which(tool_name))

    # 外部工具根目录（通过 ANDROID_TOOLS_ROOT 环境变量读取，代码绝不硬编码盘符）
    tools_root_env = os.getenv("ANDROID_TOOLS_ROOT", "").strip()
    tools_root_exists = bool(tools_root_env and Path(tools_root_env).exists())

    smoke_ok = java_to_jni("byte[]") == "[B" and java_to_jni("String") == "Ljava/lang/String;"
    if not smoke_ok:
        core_ok = False

    return {
        "core_ok": core_ok,
        "python_version": sys.version.split()[0],
        "core_python_deps": core_results,
        "missing_core_deps": missing_core,
        "optional_python_deps": optional_py,
        "node_version": node_ver,
        "optional_cli_tools": cli_status,
        "android_tools_root_configured": bool(tools_root_env),
        "android_tools_root_exists": tools_root_exists,
        "smali_smoke_ok": smoke_ok,
    }


def main() -> None:
    res = check_environment()
    print("=" * 78)
    print("05_android_reverse — 安卓逆向环境一键体检（check_android_env.py）")
    print("=" * 78)
    print(f"[1/4] Python 运行时与核心加密库 (Python {res['python_version']})")
    for pkg, ver in res["core_python_deps"].items():
        tag = "OK" if ver != "未安装" else "!!"
        print(f"  [{tag}] {pkg:<16}: {ver}")
    for pkg, ver in res["optional_python_deps"].items():
        tag = "OK" if ver != "未安装" else "可选"
        print(f"  [{tag}] {pkg:<16}: {ver}（连接真机/模拟器时按需安装）")

    print(f"\n[2/4] Node.js 语法校验引擎 (用于校验 Frida JS 脚本)")
    node_tag = "OK" if res["node_version"] != "未安装" else "提示"
    print(f"  [{node_tag}] node            : {res['node_version']}")

    print("\n[3/4] 系统真机/反编译 CLI 工具（无手机离线学习阶段均为可选！）")
    for tool_name, desc in OPTIONAL_CLI_TOOLS:
        found = res["optional_cli_tools"][tool_name]
        tag = "OK" if found else "可选"
        print(f"  [{tag}] {tool_name:<10} | {'已就绪' if found else '未在 PATH 中'} — {desc}")

    print("\n[4/4] 外部工具目录 (ANDROID_TOOLS_ROOT) 与内核冒烟")
    if res["android_tools_root_configured"]:
        status = "目录已存在" if res["android_tools_root_exists"] else "环境变量已设，目录待创建"
        print(f"  [OK] ANDROID_TOOLS_ROOT 已配置 ({status})")
    else:
        print("  [提示] 未设置 ANDROID_TOOLS_ROOT（如需拉取外部开源工具，请配置到仓库外部软件目录并运行 setup_android_oss_tools.py）")
    print(f"  [{'OK' if res['smali_smoke_ok'] else '!!'}] smali_and_jni_helper 冒烟 : {'PASS' if res['smali_smoke_ok'] else 'FAIL'}")

    print("=" * 78)
    if res["core_ok"]:
        print("环境体检通过！所有离线实验 (A1–A8) 与排错闯关 (AC01–AC05) 均可直接运行。")
        if not all(res["optional_cli_tools"].values()):
            print("提示：后续连接真机/模拟器时，可运行 `tools/setup_android_oss_tools.py --list` 获取外部工具安装指引。")
    else:
        print(f"[FAIL] 缺少核心 Python 依赖: {', '.join(res['missing_core_deps'])}")
        print("请执行: uv pip install --python .venv/Scripts/python.exe -r 05_android_reverse/requirements.txt")
        sys.exit(1)


if __name__ == "__main__":
    main()
