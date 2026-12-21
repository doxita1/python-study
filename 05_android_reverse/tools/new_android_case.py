"""
5 秒新建安卓逆向实战案例脚手架 CLI（new_android_case.py）

功能：
  在 `05_android_reverse/cases/<name>/` 一键生成标准三件套（README.md + 模式配套逆向模板 + 可本地运行的 mock_server_and_client.py），
  支持 `--dry-run` 仅预览不写入磁盘，方便快速记录新的 App 逆向项目。

支持模式 (`--mode`):
  - `java_sign`      : Java 层参数签名/加解密还原（含 DecompiledSign.java 模板）
  - `frida_rpc`      : Frida RPC 主动调用桥接（含 rpc_export.js 模板）
  - `so_native`      : Native SO JNI 函数分析（含 native_pseudo.c 模板）
  - `unidbg_service` : Unidbg 模拟执行 HTTP 微服务（含 UnidbgRunner.java 模板）

用法示例：
  .venv/Scripts/python.exe 05_android_reverse/tools/new_android_case.py --dry-run
  .venv/Scripts/python.exe 05_android_reverse/tools/new_android_case.py --name A9_demo_app --mode java_sign --dry-run
  .venv/Scripts/python.exe 05_android_reverse/tools/new_android_case.py --name A9_demo_app --mode frida_rpc
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

MODULE_ROOT = Path(__file__).resolve().parent.parent
CASES_DIR = MODULE_ROOT / "cases"
VALID_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{1,63}$")

MODE_TEMPLATES: dict[str, tuple[str, str]] = {
    "java_sign": (
        "DecompiledSign.java",
        """// JADX 反编译目标签名类摘录模板（仅保留 30~80 行核心逻辑）
package com.example.target;

import java.security.MessageDigest;

public class DecompiledSign {
    public static String sign(String params, long ts) {
        // TODO: 替换为 JADX 中定位到的真实签名逻辑
        return params + "|" + ts;
    }
}
""",
    ),
    "frida_rpc": (
        "rpc_export.js",
        """// Frida RPC 主动调用导出模板（node --check 可校验）
"use strict";

if (typeof rpc !== "undefined") {
  rpc.exports = {
    getsign: function (payloadJson) {
      return new Promise(function (resolve) {
        Java.perform(function () {
          resolve("TODO_SIGN:" + String(payloadJson));
        });
      });
    },
  };
}
""",
    ),
    "so_native": (
        "native_pseudo.c",
        """/* IDA / Ghidra 反编译 Native SO 伪代码笔记模板 */
#include <stdint.h>

/* ARM64 JNI: x0=JNIEnv*, x1=jclass, x2=jstring input, x3=jlong ts */
uint32_t native_mix_u32(const uint8_t *buf, int len) {
    uint32_t acc = 0x13572468U;
    for (int i = 0; i < len; i++) {
        acc = (acc * 31U) ^ buf[i];
    }
    return acc;
}
""",
    ),
    "unidbg_service": (
        "UnidbgRunner.java",
        """// Unidbg 64 位模拟执行骨架（仅作教学结构参考）
public class UnidbgRunner {
    public static void main(String[] args) {
        System.out.println("TODO: 初始化 AndroidEmulatorBuilder.for64Bit() 并加载目标 libsign.so");
    }
}
""",
    ),
}


def _build_readme(name: str, mode: str, artifact_file: str) -> str:
    return f"""# {name}（模式：`{mode}`）

> 由 `05_android_reverse/tools/new_android_case.py` 生成的标准安卓逆向案例模板。

## 一、核心文件清单

- [`{artifact_file}`](./{artifact_file})：逆向分析摘录 / 配套模板代码
- [`mock_server_and_client.py`](./mock_server_and_client.py)：本地可独立运行的签名还原与服务端验证脚本

## 二、运行验证

```powershell
.venv/Scripts/python.exe 05_android_reverse/cases/{name}/mock_server_and_client.py
```
"""


def _build_runner_py(name: str, mode: str) -> str:
    return f'''"""
{name} — 本地可运行安卓逆向演练骨架（模式：{mode}）。
"""

from __future__ import annotations

import hashlib


def compute_sign(page: int, ts: str) -> str:
    raw = f"case={name}|mode={mode}|page={{page}}|ts={{ts}}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def main() -> None:
    sig = compute_sign(1, "1700000000")
    assert len(sig) == 64
    print(f"[PASS] {name} ({mode}) demo sign = {{sig[:16]}}...")


if __name__ == "__main__":
    main()
'''


def create_case(name: str, mode: str, dry_run: bool = False) -> list[Path]:
    if not VALID_NAME_RE.match(name):
        raise ValueError(f"案例目录名不合法: {name!r}（仅允许字母/数字/下划线/短横线）")
    if mode not in MODE_TEMPLATES:
        raise ValueError(f"不支持的模式: {mode!r}")

    case_dir = CASES_DIR / name
    artifact_name, artifact_content = MODE_TEMPLATES[mode]
    planned: dict[Path, str] = {
        case_dir / "README.md": _build_readme(name, mode, artifact_name),
        case_dir / artifact_name: artifact_content,
        case_dir / "mock_server_and_client.py": _build_runner_py(name, mode),
    }

    if dry_run:
        print(f"[DRY-RUN] 计划创建安卓逆向案例: {case_dir.relative_to(MODULE_ROOT.parent)} (mode={mode})")
        for p, body in planned.items():
            print(f"  - {p.relative_to(MODULE_ROOT.parent)} ({len(body)} chars)")
        return list(planned.keys())

    if case_dir.exists():
        raise FileExistsError(f"目标案例目录已存在: {case_dir}")

    case_dir.mkdir(parents=True, exist_ok=False)
    for p, body in planned.items():
        p.write_text(body, encoding="utf-8")
    print(f"[OK] 已创建安卓逆向案例: {case_dir.relative_to(MODULE_ROOT.parent)} ({len(planned)} 个文件)")
    return list(planned.keys())


def main() -> None:
    parser = argparse.ArgumentParser(description="5 秒新建安卓逆向实战案例标准脚手架 CLI")
    parser.add_argument("positional_name", nargs="?", help="案例目录名（如 A9_demo_sign_lab）")
    parser.add_argument("--name", dest="opt_name", help="案例目录名（与位置参数二选一）")
    parser.add_argument(
        "--mode",
        choices=sorted(MODE_TEMPLATES.keys()),
        default="java_sign",
        help="案例模板模式（默认 java_sign）",
    )
    parser.add_argument("--dry-run", action="store_true", help="仅预览将创建的文件，不写入磁盘")
    args = parser.parse_args()

    case_name = args.opt_name or args.positional_name or ("A99_dryrun_preview_lab" if args.dry_run else None)
    if not case_name:
        parser.print_help()
        sys.exit(1)

    create_case(case_name, args.mode, dry_run=args.dry_run)


if __name__ == "__main__":
    main()
