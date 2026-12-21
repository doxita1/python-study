"""
成熟 GitHub 开源 JS 逆向与 AST 工具管理器（setup_oss_tools.py）

设计原则：
1. 严禁把外部 GitHub 仓库克隆到本仓库内部（避免嵌套 .git 污染仓库与增大体积）；
2. 所有外部开源工具统一安装到环境变量 `OSS_TOOLS_ROOT`（或 `--dest`）指定的独立目录，
   未设置时默认回退到仓库同级目录 `../js_reverse_tools/`（零硬编码盘符）；
3. 支持 `--local-dir` 扫描本机已有资料目录（如已下载的 decodeObfuscator / sk-rpc），避免重复下载；
4. 仅收录合法、公开、聚焦 AST 反混淆 / 代码美化 / 调试辅助的开源项目，不收录任何验证码破解或风控绕过工具。

用法示例：
  python 02_js_reverse/tools/setup_oss_tools.py --list
  python 02_js_reverse/tools/setup_oss_tools.py --check
  python 02_js_reverse/tools/setup_oss_tools.py --install webcrack --dry-run
  python 02_js_reverse/tools/setup_oss_tools.py --install decodeObfuscator --dest /path/to/js_reverse_tools
"""

from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

MODULE_ROOT = Path(__file__).resolve().parent.parent
REPO_ROOT = MODULE_ROOT.parent

try:
    from dotenv import load_dotenv

    for env_candidate in (MODULE_ROOT / ".env", REPO_ROOT / ".env"):
        if env_candidate.exists():
            load_dotenv(env_candidate, override=False)
except Exception:
    pass


@dataclass(frozen=True)
class OssToolSpec:
    name: str
    category: str
    install_type: str  # "git" | "npm"
    source: str  # Git URL or npm package name
    homepage: str
    description: str
    beginner_tip: str
    local_aliases: tuple[str, ...] = ()


TOOL_CATALOG: tuple[OssToolSpec, ...] = (
    OssToolSpec(
        name="decodeObfuscator",
        category="AST反混淆",
        install_type="git",
        source="https://github.com/Tsaiboss/decodeObfuscator.git",
        homepage="https://github.com/Tsaiboss/decodeObfuscator",
        description="经典开源 OB 混淆一键 AST 还原脚本（基于 Babel）",
        beginner_tip="把混淆代码放入 input/demo.js 后执行 node main.js 即可得到初步可读代码",
        local_aliases=("decodeObfuscator", "decodeObfuscator-main", "decodeObfuscator-main.zip"),
    ),
    OssToolSpec(
        name="webcrack",
        category="AST反混淆+拆包",
        install_type="npm",
        source="webcrack",
        homepage="https://github.com/j4k0xb/webcrack",
        description="现代开源 JS 反混淆 + Webpack / Browserify 一键拆包 CLI 工具",
        beginner_tip="遇到 obfuscator.io 或 Webpack 大包时，先用 webcrack 解混淆并拆出独立模块文件",
        local_aliases=("webcrack",),
    ),
    OssToolSpec(
        name="synchrony",
        category="AST反混淆",
        install_type="npm",
        source="deobfuscator",
        homepage="https://github.com/relative/synchrony",
        description="针对 javascript-obfuscator 常见混淆模式的自动 AST 清理器",
        beginner_tip="与 webcrack 互补，适合快速清理字符串数组与控制流平坦化",
        local_aliases=("synchrony",),
    ),
    OssToolSpec(
        name="v_jstools",
        category="浏览器调试扩展",
        install_type="git",
        source="https://github.com/cilame/v_jstools.git",
        homepage="https://github.com/cilame/v_jstools",
        description="开源 Chrome 调试辅助插件（代码格式化、常用 AST 还原与调试辅助）",
        beginner_tip="克隆后在 Chrome 扩展管理页开启开发者模式 -> 加载已解压的扩展程序即可",
        local_aliases=("v_jstools", "v_jstools-main"),
    ),
    OssToolSpec(
        name="js-beautify",
        category="代码格式化",
        install_type="npm",
        source="js-beautify",
        homepage="https://github.com/beautifier/js-beautify",
        description="经典开源 JS / JSON / HTML / CSS 命令行格式化工具",
        beginner_tip="压缩成一行的超大 JS 文件可先用 js-beautify 格式化后再交由人工或 AI 局部阅读",
        local_aliases=("js-beautify",),
    ),
    OssToolSpec(
        name="sekiro-open",
        category="RPC原理学习",
        install_type="git",
        source="https://github.com/yint-tech/sekiro-open.git",
        homepage="https://github.com/yint-tech/sekiro-open",
        description="开源 RPC 远程调用学习框架（浏览器内建环境调用原理参考）",
        beginner_tip="复杂逻辑不想手写补环境时，可用来学习浏览器 WebSocket RPC 桥接架构",
        local_aliases=("sekiro-open", "sk-rpc", "sk-rpc.zip"),
    ),
)

TOOL_BY_NAME = {t.name: t for t in TOOL_CATALOG}


def resolve_dest_root(cli_dest: str | None) -> Path:
    raw = (cli_dest or os.getenv("OSS_TOOLS_ROOT", "")).strip()
    if raw:
        return Path(raw).expanduser().resolve()
    # 零硬编码盘符回退方案：放到当前仓库的同级目录 ../js_reverse_tools/
    return (REPO_ROOT.parent / "js_reverse_tools").resolve()


def ensure_outside_repo(dest: Path) -> None:
    repo_resolved = REPO_ROOT.resolve()
    dest_resolved = dest.resolve()
    if dest_resolved == repo_resolved or repo_resolved in dest_resolved.parents:
        raise SystemExit(
            f"[拒绝操作] 目标目录位于当前 Git 仓库内部: {dest_resolved}\n"
            "为防止嵌套 .git 污染仓库，请通过 --dest 或环境变量 OSS_TOOLS_ROOT 指定仓库外部目录！"
        )


def is_tool_installed(spec: OssToolSpec, dest_root: Path) -> tuple[bool, Path]:
    if spec.install_type == "git":
        target_dir = dest_root / spec.name
        return target_dir.exists() and any(target_dir.iterdir()), target_dir
    npm_pkg_dir = dest_root / "npm_tools" / "node_modules" / spec.source
    return npm_pkg_dir.exists(), npm_pkg_dir


def scan_local_dir(local_dir: Path) -> dict[str, list[str]]:
    hits: dict[str, list[str]] = {}
    if not local_dir.exists():
        return hits
    entries = {p.name.lower(): p.name for p in local_dir.iterdir()}
    for spec in TOOL_CATALOG:
        matched = [entries[a.lower()] for a in spec.local_aliases if a.lower() in entries]
        if matched:
            hits[spec.name] = matched
    return hits


def cmd_list(dest_root: Path) -> None:
    print("=" * 84)
    print("成熟 GitHub 开源 JS 逆向与 AST 工具清单")
    print(f"目标外部目录 (OSS_TOOLS_ROOT): {dest_root}")
    print("=" * 84)
    for spec in TOOL_CATALOG:
        installed, path = is_tool_installed(spec, dest_root)
        status = "已安装" if installed else "未安装"
        print(f"- {spec.name:<18} [{spec.category}] ({spec.install_type}) | 状态: {status}")
        print(f"    简介: {spec.description}")
        print(f"    主页: {spec.homepage}")
        print(f"    建议: {spec.beginner_tip}")
        if installed:
            print(f"    路径: {path}")
    print("=" * 84)
    print("安装示例:")
    print("  python 02_js_reverse/tools/setup_oss_tools.py --install webcrack --dry-run")
    print("  python 02_js_reverse/tools/setup_oss_tools.py --install decodeObfuscator")


def cmd_check(dest_root: Path, local_dir_arg: str | None) -> None:
    print("=" * 76)
    print("外部开源工具环境检查")
    print("=" * 76)
    print(f"git  可执行文件 : {shutil.which('git') or '未检测到'}")
    print(f"node 可执行文件 : {shutil.which('node') or '未检测到'}")
    print(f"npm  可执行文件 : {shutil.which('npm') or '未检测到'}")
    print(f"外部安装根目录  : {dest_root} (存在: {dest_root.exists()})")

    print("\n已安装状态：")
    for spec in TOOL_CATALOG:
        installed, path = is_tool_installed(spec, dest_root)
        mark = "[OK]" if installed else "[--]"
        print(f"  {mark} {spec.name:<18} -> {path if installed else '未安装'}")

    local_raw = (local_dir_arg or os.getenv("LOCAL_REVERSE_TOOLS_DIR", "")).strip()
    if local_raw:
        local_path = Path(local_raw).expanduser().resolve()
        print(f"\n扫描已有本地资料目录: {local_path}")
        if not local_path.exists():
            print("  [WARN] 指定目录不存在")
        else:
            hits = scan_local_dir(local_path)
            if hits:
                for tool_name, files in hits.items():
                    print(f"  [FOUND] {tool_name:<18} 已存在本地副本: {', '.join(files)}")
            else:
                print("  [INFO] 未匹配到已知别名文件")
            extras = sorted(p.name for p in local_path.iterdir())
            print(f"  目录全部条目 ({len(extras)} 项): {', '.join(extras)}")
    else:
        print("\n[提示] 若你本机已有工具压缩包目录，可用 --local-dir <路径> 或设置 LOCAL_REVERSE_TOOLS_DIR 检查避免重复下载。")
    print("=" * 76)


def cmd_install(targets: list[str], dest_root: Path, dry_run: bool) -> None:
    ensure_outside_repo(dest_root)

    if "all" in targets:
        specs = list(TOOL_CATALOG)
    else:
        specs = []
        for name in targets:
            if name not in TOOL_BY_NAME:
                valid = ", ".join(TOOL_BY_NAME.keys())
                raise SystemExit(f"未知工具名称: {name}\n可选名称: {valid}, all")
            specs.append(TOOL_BY_NAME[name])

    git_exe = shutil.which("git")
    npm_exe = shutil.which("npm")

    print(f"目标外部安装目录: {dest_root} {'(DRY-RUN 预览模式)' if dry_run else ''}")
    if not dry_run:
        dest_root.mkdir(parents=True, exist_ok=True)

    for spec in specs:
        installed, path = is_tool_installed(spec, dest_root)
        if installed:
            print(f"[SKIP] {spec.name} 已存在: {path}")
            continue

        if spec.install_type == "git":
            if not git_exe and not dry_run:
                raise SystemExit("未检测到 git，无法克隆 GitHub 仓库。")
            cmd = [git_exe or "git", "clone", "--depth", "1", spec.source, str(dest_root / spec.name)]
            if dry_run:
                print(f"[DRY-RUN] 将执行: {' '.join(cmd)}")
                continue
            print(f"[RUN] 正在克隆 {spec.name} ...")
            proc = subprocess.run(cmd, check=False)
            if proc.returncode != 0:
                print(f"[FAIL] 克隆 {spec.name} 失败 (exit={proc.returncode})，可检查网络/代理配置后重试。")
                sys.exit(proc.returncode)
            print(f"[OK] {spec.name} 已安装到: {dest_root / spec.name}")
        else:
            if not npm_exe and not dry_run:
                raise SystemExit("未检测到 npm，无法安装 Node CLI 工具。")
            npm_dir = dest_root / "npm_tools"
            cmd = [
                npm_exe or "npm",
                "install",
                "--prefix",
                str(npm_dir),
                "--no-audit",
                "--no-fund",
                spec.source,
            ]
            if dry_run:
                print(f"[DRY-RUN] 将执行: {' '.join(cmd)}")
                continue
            npm_dir.mkdir(parents=True, exist_ok=True)
            print(f"[RUN] 正在安装 npm 工具 {spec.name} ({spec.source}) ...")
            proc = subprocess.run(cmd, check=False)
            if proc.returncode != 0:
                print(f"[FAIL] 安装 {spec.name} 失败 (exit={proc.returncode})。")
                sys.exit(proc.returncode)
            print(f"[OK] {spec.name} 已安装到: {npm_dir / 'node_modules' / spec.source}")


def main() -> None:
    parser = argparse.ArgumentParser(
        description="检查并安装成熟开源 GitHub JS 逆向/AST 工具到仓库外部目录"
    )
    parser.add_argument("--list", action="store_true", help="列出所有内置推荐的开源工具清单")
    parser.add_argument("--check", action="store_true", help="检查本机环境与已安装状态")
    parser.add_argument(
        "--install",
        nargs="+",
        metavar="TOOL",
        help="安装指定工具名（可填多个或 all），安装到 --dest / OSS_TOOLS_ROOT",
    )
    parser.add_argument(
        "--dest",
        default=None,
        help="外部安装目录（默认读取环境变量 OSS_TOOLS_ROOT，再回退到仓库同级 ../js_reverse_tools）",
    )
    parser.add_argument(
        "--local-dir",
        default=None,
        help="配合 --check 扫描本机已有压缩包/资料工具目录，避免重复下载",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="配合 --install 仅打印将要执行的命令，不实际下载",
    )
    args = parser.parse_args()

    dest_root = resolve_dest_root(args.dest)

    if args.install:
        cmd_install(args.install, dest_root, dry_run=args.dry_run)
    elif args.check:
        cmd_check(dest_root, args.local_dir)
    else:
        cmd_list(dest_root)


if __name__ == "__main__":
    main()
