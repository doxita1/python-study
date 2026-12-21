"""
成熟 GitHub 安卓逆向开源工具检查与外部目录安装器（setup_android_oss_tools.py）

核心工程红线：
  1. 严禁把大型二进制（JADX / APKTool / Unidbg / Android SDK / 模拟器）或含 `.git` 的第三方开源仓库写入本 git 仓库内部！
  2. 所有外部工具统一通过环境变量 `ANDROID_TOOLS_ROOT` 或 `--dest <仓库外部目录>` 存放在独立软件目录（如 `<外部软件目录>/android_reverse_tools`）。
  3. 仅收录严格合规、用于学习与只读分析的官方开源项目，严禁收录脱壳攻击、外挂或绕过工具。

用法示例：
  .venv/Scripts/python.exe 05_android_reverse/tools/setup_android_oss_tools.py --list --check
  .venv/Scripts/python.exe 05_android_reverse/tools/setup_android_oss_tools.py --check --local-dir "<本地资料目录>/爬虫基础工具"
  $env:ANDROID_TOOLS_ROOT = "<外部软件目录>/android_reverse_tools"
  .venv/Scripts/python.exe 05_android_reverse/tools/setup_android_oss_tools.py --install-scripts r0tracer --dry-run
"""

from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

MODULE_ROOT = Path(__file__).resolve().parent.parent
REPO_ROOT = MODULE_ROOT.parent

# 官方开源桌面/CLI 工具清单（体积大或需按平台选包，给出权威官方发布页与外部目录建议）
OFFICIAL_RELEASE_TOOLS: list[dict[str, str]] = [
    {
        "name": "jadx",
        "category": "静态反编译 (APK -> Java)",
        "url": "https://github.com/skylot/jadx/releases",
        "subdir": "jadx",
        "note": "下载 jadx-gui-*-with-jre-win.zip 解压到外部目录即可免配 JDK 直接打开 APK",
    },
    {
        "name": "apktool",
        "category": "解包/Smali 与 Manifest",
        "url": "https://github.com/iBotPeaches/Apktool/releases",
        "subdir": "apktool",
        "note": "配合 JDK 使用，反编译资源文件与原始 Smali 指令",
    },
    {
        "name": "platform-tools (adb)",
        "category": "Android 调试桥",
        "url": "https://developer.android.com/tools/releases/platform-tools",
        "subdir": "platform-tools",
        "note": "解压后将目录加入 PATH，提供 adb devices / pull / push / forward",
    },
    {
        "name": "frida-server",
        "category": "真机/模拟器动态观测服务端",
        "url": "https://github.com/frida/frida/releases",
        "subdir": "frida-server",
        "note": "必须与电脑端 `pip show frida` 主次版本完全一致，且按手机架构选 android-arm64 或 x86_64",
    },
    {
        "name": "unidbg",
        "category": "ARM32/ARM64 SO 模拟执行引擎",
        "url": "https://github.com/zhkl0228/unidbg",
        "subdir": "unidbg",
        "note": "Java Maven 项目，用于脱离真机黑盒调用加密 SO（配套本仓库 cases/A6）",
    },
    {
        "name": "LSPosed",
        "category": "现代 Xposed 模块框架",
        "url": "https://github.com/LSPosed/LSPosed/releases",
        "subdir": "lsposed",
        "note": "配合 Zygisk 运行持久化学习模块与局域网 RPC（配套本仓库 cases/A7）",
    },
    {
        "name": "Reqable / Charles",
        "category": "移动端 HTTP/HTTPS 抓包工具",
        "url": "https://reqable.com/",
        "subdir": "capture",
        "note": "本地资料目录已自带 Charles 便携版与安装包，也可按需选用 Reqable",
    },
]

# 可一键 `git clone --depth 1` 到外部目录的轻量只读观察脚本仓库
CLONEABLE_SCRIPT_REPOS: dict[str, dict[str, str]] = {
    "r0tracer": {
        "repo": "https://github.com/r0ysue/r0tracer.git",
        "desc": "轻量级 Frida Java 类与方法只读追踪教学脚本（适合配合第 11–15 讲学习）",
    },
    "jnitrace": {
        "repo": "https://github.com/chame1eon/jnitrace.git",
        "desc": "开源 JNI API 调用只读追踪工具（适合配合第 18–21 讲学习 Native SO JNI 交互）",
    },
}


def _resolve_external_dest(dest_arg: str | None) -> Path | None:
    raw = (dest_arg or os.getenv("ANDROID_TOOLS_ROOT", "")).strip()
    if not raw:
        return None
    dest = Path(raw).resolve()
    try:
        dest.relative_to(REPO_ROOT.resolve())
        raise ValueError(
            "安全拒绝：外部工具目录绝不能位于本 git 仓库内部！请通过 `--dest` 或 `ANDROID_TOOLS_ROOT` 指定仓库外部目录。"
        )
    except ValueError as exc:
        if "安全拒绝" in str(exc):
            raise
    return dest


def print_catalog(dest: Path | None) -> None:
    print("=" * 82)
    print("05_android_reverse — 成熟安卓逆向开源工具清单（统一存放于仓库外部目录）")
    print("=" * 82)
    print("[A] 官方桌面与真机二进制工具（按需前往官方 Release 下载至外部目录）")
    for item in OFFICIAL_RELEASE_TOOLS:
        state = ""
        if dest is not None:
            exists = (dest / item["subdir"]).exists()
            state = " [已存在]" if exists else " [未下载]"
        print(f"  - {item['name']:<22}{state} | {item['category']}")
        print(f"      官方地址: {item['url']}")
        print(f"      说明    : {item['note']}")

    print("\n[B] 轻量教学观测脚本仓库（支持 `--install-scripts <名称>` 一键拉取到外部目录）")
    for name, info in CLONEABLE_SCRIPT_REPOS.items():
        state = ""
        if dest is not None:
            state = " [已拉取]" if (dest / name).exists() else " [未拉取]"
        print(f"  - {name:<12}{state} | {info['desc']}")
        print(f"      仓库: {info['repo']}")
    print("=" * 82)


def run_check(dest: Path | None, local_dir: str | None) -> None:
    print("[环境与本地资料快速核验]")
    for cmd in ("git", "node", "adb", "java", "jadx", "apktool", "frida"):
        found = shutil.which(cmd)
        print(f"  - CLI {cmd:<8}: {'已就绪' if found else '未在 PATH 中（按需安装）'}")

    if dest is not None:
        print(f"  - 外部目录   : 已配置 ({'存在' if dest.exists() else '待创建'})")
    else:
        print("  - 外部目录   : 未设置 ANDROID_TOOLS_ROOT（安装脚本前请先通过环境变量或 --dest 指定仓库外部目录）")

    if local_dir:
        ld = Path(local_dir)
        if ld.exists():
            items = sorted(p.name for p in ld.iterdir())
            print(f"  - 本地资料扫描: 发现 {len(items)} 项现有安装包/样本（避免重复下载）: {', '.join(items[:8])}")
        else:
            print("  - 本地资料扫描: 指定路径不存在，已跳过")


def install_scripts(names: list[str], dest: Path, dry_run: bool) -> None:
    git_exe = shutil.which("git")
    if not git_exe and not dry_run:
        raise RuntimeError("未检测到 git，请先安装 Git。")

    if not dry_run:
        dest.mkdir(parents=True, exist_ok=True)

    for name in names:
        if name not in CLONEABLE_SCRIPT_REPOS:
            raise ValueError(f"未知可拉取脚本名: {name!r}（可选: {', '.join(CLONEABLE_SCRIPT_REPOS.keys())}）")
        target = dest / name
        repo_url = CLONEABLE_SCRIPT_REPOS[name]["repo"]
        if target.exists():
            print(f"  [SKIP] {name} 已存在于外部目录，跳过重复拉取。")
            continue
        cmd = ["git", "clone", "--depth", "1", repo_url, str(target)]
        if dry_run:
            print(f"  [DRY-RUN] 将执行: git clone --depth 1 {repo_url} <ANDROID_TOOLS_ROOT>/{name}")
            continue
        print(f"  [CLONE] 正在拉取 {name} ...")
        proc = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", timeout=120)
        if proc.returncode != 0:
            raise RuntimeError(f"拉取 {name} 失败: {(proc.stderr or proc.stdout).strip()}")
        print(f"  [OK] {name} 已安装到外部目录！")


def main() -> None:
    parser = argparse.ArgumentParser(description="安卓逆向成熟开源工具清单检查与外部目录安装器")
    parser.add_argument("--list", action="store_true", help="列出全部推荐开源安卓逆向工具与官方地址")
    parser.add_argument("--check", action="store_true", help="检查本机 CLI 就绪度与外部目录状态")
    parser.add_argument("--local-dir", help="可选：扫描已有本地工具归档目录（防重复下载）")
    parser.add_argument("--dest", help="外部安装目标目录（严禁指向 git 仓库内部；默认读 ANDROID_TOOLS_ROOT）")
    parser.add_argument("--install-scripts", nargs="+", help="拉取轻量观测脚本仓库到外部目录（如 r0tracer）")
    parser.add_argument("--dry-run", action="store_true", help="仅预览拉取命令，不执行网络下载")
    args = parser.parse_args()

    dest = _resolve_external_dest(args.dest)
    ran = False
    if args.list or (not args.check and not args.install_scripts):
        print_catalog(dest)
        ran = True
    if args.check:
        run_check(dest, args.local_dir)
        ran = True
    if args.install_scripts:
        if dest is None:
            print("[ERROR] 请通过 `--dest <仓库外部目录>` 或环境变量 `ANDROID_TOOLS_ROOT` 指定外部安装目录！", file=sys.stderr)
            sys.exit(1)
        install_scripts(args.install_scripts, dest, dry_run=args.dry_run)
        ran = True
    if not ran:
        parser.print_help()


if __name__ == "__main__":
    main()
