"""
02_js_reverse 模块环境一键体检脚本（Python 加密库 + Node.js + npm 依赖 + node_runner 冒烟测试）

用法：
  .venv/Scripts/python.exe 02_js_reverse/toolkit/check_js_env.py
"""

from __future__ import annotations

import importlib
import importlib.metadata
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

MODULE_ROOT = Path(__file__).resolve().parent.parent
if str(MODULE_ROOT) not in sys.path:
    sys.path.insert(0, str(MODULE_ROOT))

from toolkit.node_runner import NodeRunner, eval_js  # noqa: E402

PYTHON_CRYPTO_MODULES = [
    ("hashlib", None, "标准库 MD5 / SHA1 / SHA256 / SHA512"),
    ("hmac", None, "标准库 HMAC 消息认证码"),
    ("base64", None, "标准库 Base64 / URL-Safe Base64"),
    ("Crypto", "pycryptodome", "pycryptodome（AES / DES / 3DES / RSA）"),
    ("cryptography", "cryptography", "现代密码学底层库"),
    ("gmssl", "gmssl", "国密算法 SM2 / SM3 / SM4"),
    ("dotenv", "python-dotenv", ".env 环境变量加载"),
]

REQUIRED_NODE_PACKAGES = [
    ("crypto-js", "前端最常见 MD5 / SHA / HMAC / AES / DES 加密库"),
    ("sm-crypto", "前端最常见国密 SM2 / SM3 / SM4 库"),
    ("node-forge", "纯 JS RSA / X.509 / 加密算法库"),
    ("@babel/parser", "Babel AST 解析器"),
    ("@babel/traverse", "Babel AST 树遍历器"),
    ("@babel/generator", "Babel AST 代码生成器"),
    ("@babel/types", "Babel AST 节点构造工具"),
]


def _run_cmd(args: list[str], cwd: Path | None = None) -> tuple[int, str, str]:
    proc = subprocess.run(
        args,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        cwd=str(cwd) if cwd else None,
        timeout=15,
    )
    return proc.returncode, proc.stdout.strip(), proc.stderr.strip()


def _check_node_package(node_exe: str, pkg_name: str) -> tuple[bool, str]:
    script = (
        f"const p = require({json.dumps(pkg_name + '/package.json')});"
        "console.log(p.version || 'OK');"
    )
    env = os.environ.copy()
    nm = MODULE_ROOT / "node_modules"
    env["NODE_PATH"] = str(nm) + (os.pathsep + env["NODE_PATH"] if env.get("NODE_PATH") else "")
    proc = subprocess.run(
        [node_exe, "-e", script],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        cwd=str(MODULE_ROOT),
        env=env,
        timeout=10,
    )
    if proc.returncode == 0:
        return True, proc.stdout.strip() or "OK"
    return False, "MISSING"


def main() -> None:
    print("=" * 72)
    print("02_js_reverse — JS 逆向与算法环境一键体检")
    print("=" * 72)
    print(f"Python 解释器 : {sys.executable}")
    print(f"Python 版本   : {sys.version.split()[0]}")

    errors: list[str] = []

    print("\n[1/4] 检查 Python 加密与辅助库...")
    for mod_name, dist_name, desc in PYTHON_CRYPTO_MODULES:
        try:
            mod = importlib.import_module(mod_name)
            ver = getattr(mod, "__version__", None)
            if not ver and dist_name:
                try:
                    ver = importlib.metadata.version(dist_name)
                except importlib.metadata.PackageNotFoundError:
                    ver = "OK"
            ver = ver or "builtin"
            print(f"  [OK] {mod_name:<15} {str(ver):<12} | {desc}")
        except Exception as exc:
            print(f"  [!!] {mod_name:<15} MISSING      | {desc} ({exc})")
            errors.append(f"Python 缺失模块: {mod_name}")

    print("\n[2/4] 检查 Node.js 与 npm 运行时...")
    node_exe = shutil.which("node")
    npm_exe = shutil.which("npm")
    if node_exe:
        rc, out, _ = _run_cmd([node_exe, "-v"])
        print(f"  [OK] node            {out if rc == 0 else 'ERROR':<12} | {node_exe}")
    else:
        print("  [!!] node            MISSING      | 请先安装 Node.js (建议 LTS v18+)")
        errors.append("未检测到 Node.js")

    if npm_exe:
        rc, out, _ = _run_cmd([npm_exe, "-v"])
        print(f"  [OK] npm             {out if rc == 0 else 'ERROR':<12} | {npm_exe}")
    else:
        print("  [!!] npm             MISSING      | 未检测到 npm")
        errors.append("未检测到 npm")

    print("\n[3/4] 检查 02_js_reverse/node_modules 依赖...")
    if node_exe:
        for pkg_name, desc in REQUIRED_NODE_PACKAGES:
            ok, ver = _check_node_package(node_exe, pkg_name)
            if ok:
                print(f"  [OK] {pkg_name:<18} {ver:<10} | {desc}")
            else:
                print(f"  [!!] {pkg_name:<18} MISSING    | {desc}")
                errors.append(f"npm 缺失依赖: {pkg_name}")
    else:
        print("  [--] 跳过（Node.js 未就绪）")

    print("\n[4/4] 运行 node_runner 双向通信与 Webpack 模板冒烟测试...")
    if node_exe and not any(e.startswith("npm 缺失") for e in errors):
        try:
            eval_res = eval_js("({ ok: true, msg: 'UTF-8 中文正常', calc: 6 * 7 })")
            assert eval_res["ok"] is True and eval_res["calc"] == 42
            print(f"  [OK] eval_js 冒烟通过         | 返回: {eval_res}")

            webpack_tpl = MODULE_ROOT / "toolkit" / "webpack_loader_template.js"
            runner = NodeRunner(webpack_tpl)
            wp_res = runner.call("signDemo", {"page": 1, "ts": 1700000000})
            assert isinstance(wp_res, dict) and len(wp_res.get("sign", "")) == 32
            print(f"  [OK] NodeRunner.call 冒烟通过  | sign={wp_res['sign']}")
        except Exception as exc:
            print(f"  [!!] node_runner 冒烟失败      | {exc}")
            errors.append(f"node_runner 冒烟失败: {exc}")
    else:
        print("  [--] 跳过（请先完成 Node.js 与 npm install）")

    oss_root = os.getenv("OSS_TOOLS_ROOT", "").strip()
    print("\n[附] 外部开源工具目录环境变量 (OSS_TOOLS_ROOT):")
    if oss_root:
        print(f"  [INFO] OSS_TOOLS_ROOT = {oss_root} (存在: {Path(oss_root).exists()})")
    else:
        print("  [INFO] 尚未设置 OSS_TOOLS_ROOT（可选，需要拉取 GitHub 工具时运行 python 02_js_reverse/tools/setup_oss_tools.py --list）")

    print("=" * 72)
    if errors:
        print(f"体检未通过，共发现 {len(errors)} 项问题：")
        for item in errors:
            print(f"  - {item}")
        print("\n修复命令参考：")
        print("  Python 依赖: uv pip install --python .venv/Scripts/python.exe -r 02_js_reverse/requirements.txt")
        print("  Node 依赖  : cd 02_js_reverse; npm install")
        sys.exit(1)

    print("全部核心检查项通过！Python + Node.js JS 逆向与算法对照环境已就绪。")


if __name__ == "__main__":
    main()
