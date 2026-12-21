"""
5 秒新建 JS 逆向实战案例脚手架（new_case.py）

自动在 `02_js_reverse/cases/<case_name>/` 下生成标准 3 件套：
  - README.md : 抓包现象、参数定位、加密链路记录与复现命令模板
  - sign.js   : 可独立运行且兼容 toolkit/node_runner.py 的签名/解密 JS 模板
  - demo.py   : 调用 sign.js 或纯 Python 还原并自动验证结果的脚本

用法示例：
  python 02_js_reverse/tools/new_case.py demo_site
  python 02_js_reverse/tools/new_case.py demo_site --mode webpack
  python 02_js_reverse/tools/new_case.py demo_site --mode python
  python 02_js_reverse/tools/new_case.py demo_site --dry-run
"""

from __future__ import annotations

import argparse
import re
from pathlib import Path

MODULE_ROOT = Path(__file__).resolve().parent.parent
CASES_DIR = MODULE_ROOT / "cases"


README_TEMPLATE = """# 案例：{case_name}

> 案例模式：`{mode}` | 目标说明：{target_label}

## 1. 抓包现象与加密参数定位

- **目标接口**：`{target_label}`（TODO: 填写具体接口路径，严禁粘贴个人 Cookie 或敏感凭证）
- **加密字段**：`sign` / `token`（TODO: 替换为实际字段名，标注在 Query / Header / Body）
- **定位方式**：F12 Network -> Initiator / `Ctrl+Shift+F` / XHR 断点 / `DevHooks`

## 2. 加密链路分析

1. 入参组装：TODO（例如按键名排序拼接 `a=1&b=2` + 时间戳）
2. 算法类型：TODO（例如标准 SHA-256 / AES-CBC / Webpack 模块扣取）
3. 输出格式：TODO（例如 32 位小写 Hex / Base64）

## 3. 快速运行与验算

```powershell
# 1) 测试 JS 侧输出（仅 node / webpack 模式）
node 02_js_reverse/cases/{case_name}/sign.js

# 2) 运行 Python 端联调脚本
.venv/Scripts/python.exe 02_js_reverse/cases/{case_name}/demo.py
```

## 4. 合规提醒

- 本案例仅用于公开接口参数分析与个人学习记录；
- 严禁写入真实登录态 Cookie、Token 或编写验证码破解/人机校验绕过代码。
"""

SIGN_JS_NODE_TEMPLATE = """/**
 * 案例签名脚本：{case_name}（Node.js 独立可运行 + 兼容 toolkit/node_runner.py）
 *
 * 直接测试：
 *   node sign.js
 */

"use strict";

const crypto = require("crypto");

/**
 * TODO: 替换为从浏览器 F12 扣取并精简后的核心签名/加密函数
 * @param {object} params - 待签名参数对象
 * @returns {{ sign: string, payload: string }}
 */
function sign(params = {}) {
  const keys = Object.keys(params).sort();
  const payload = keys.map((k) => `${k}=${params[k]}`).join("&");
  const digest = crypto.createHash("sha256").update(payload, "utf8").digest("hex");
  return {
    payload,
    sign: digest,
  };
}

module.exports = {
  sign,
};

if (require.main === module) {
  const demo = sign({ page: 1, ts: 1700000000 });
  console.log("[{case_name}/sign.js] 示例输出:", JSON.stringify(demo));
}
"""

SIGN_JS_WEBPACK_TEMPLATE = """/**
 * 案例签名脚本：{case_name}（Webpack 加载器最小模板）
 *
 * 直接测试：
 *   node sign.js
 */

"use strict";

const window = globalThis;

!(function (modules) {
  const installedModules = {};

  function __webpack_require__(moduleId) {
    if (installedModules[moduleId]) {
      return installedModules[moduleId].exports;
    }
    const module = (installedModules[moduleId] = {
      i: moduleId,
      l: false,
      exports: {},
    });
    if (!modules[moduleId]) {
      throw new Error(`缺少依赖模块: ${moduleId}`);
    }
    modules[moduleId].call(module.exports, module, module.exports, __webpack_require__);
    module.l = true;
    return module.exports;
  }

  window.__export_module = __webpack_require__;
})({
  // TODO: 将 F12 扣出的目标模块及其依赖子模块贴到这里
  main_signer: function (module, exports) {
    const crypto = require("crypto");
    exports.sign = function (params = {}) {
      const payload = Object.keys(params)
        .sort()
        .map((k) => `${k}=${params[k]}`)
        .join("&");
      return {
        payload,
        sign: crypto.createHash("md5").update(payload, "utf8").digest("hex"),
      };
    };
  },
});

const targetMod = window.__export_module("main_signer");

function sign(params) {
  return targetMod.sign(params);
}

module.exports = {
  sign,
};

if (require.main === module) {
  const demo = sign({ page: 1, ts: 1700000000 });
  console.log("[{case_name}/sign.js] Webpack 模板输出:", JSON.stringify(demo));
}
"""

DEMO_PY_NODE_TEMPLATE = '''"""
案例联调验证脚本：{case_name}（通过 toolkit/node_runner.py 调用同目录 sign.js）

用法：
  .venv/Scripts/python.exe 02_js_reverse/cases/{case_name}/demo.py
"""

from __future__ import annotations

import sys
from pathlib import Path

CASE_DIR = Path(__file__).resolve().parent
MODULE_ROOT = CASE_DIR.parent.parent
if str(MODULE_ROOT) not in sys.path:
    sys.path.insert(0, str(MODULE_ROOT))

from toolkit.node_runner import NodeRunner  # noqa: E402


def main() -> None:
    runner = NodeRunner(CASE_DIR / "sign.js")
    sample_params = {{"page": 1, "ts": 1700000000}}
    result = runner.call("sign", sample_params)

    print("=== 案例 {case_name} 联调输出 ===")
    print("输入参数:", sample_params)
    print("JS 返回 :", result)
    # TODO: 将 result["sign"] 填入 requests / curl_cffi 请求并校验返回状态码


if __name__ == "__main__":
    main()
'''

DEMO_PY_PURE_TEMPLATE = '''"""
案例联调验证脚本：{case_name}（纯 Python 标准算法还原模式）

用法：
  .venv/Scripts/python.exe 02_js_reverse/cases/{case_name}/demo.py
"""

from __future__ import annotations

import hashlib
from typing import Any


def build_sign(params: dict[str, Any]) -> dict[str, str]:
    """TODO: 替换为实际还原的纯 Python 签名/加密算法"""
    payload = "&".join(f"{{k}}={{params[k]}}" for k in sorted(params))
    digest = hashlib.sha256(payload.encode("utf-8")).hexdigest()
    return {{"payload": payload, "sign": digest}}


def main() -> None:
    sample_params = {{"page": 1, "ts": 1700000000}}
    result = build_sign(sample_params)
    print("=== 案例 {case_name} 纯 Python 输出 ===")
    print("输入参数:", sample_params)
    print("计算结果:", result)


if __name__ == "__main__":
    main()
'''


def sanitize_slug(raw_name: str) -> str:
    slug = re.sub(r"[^a-zA-Z0-9_-]", "_", raw_name).strip("_-")
    if not slug:
        raise SystemExit("案例名不能为空，请使用英文字母、数字、下划线或连字符（如 demo_site）。")
    return slug


def build_case_files(case_name: str, mode: str, target_label: str) -> dict[str, str]:
    files: dict[str, str] = {
        "README.md": README_TEMPLATE.format(
            case_name=case_name,
            mode=mode,
            target_label=target_label,
        )
    }
    if mode == "python":
        files["demo.py"] = DEMO_PY_PURE_TEMPLATE.format(case_name=case_name)
    elif mode == "webpack":
        files["sign.js"] = SIGN_JS_WEBPACK_TEMPLATE.replace("{case_name}", case_name)
        files["demo.py"] = DEMO_PY_NODE_TEMPLATE.format(case_name=case_name)
    else:
        files["sign.js"] = SIGN_JS_NODE_TEMPLATE.replace("{case_name}", case_name)
        files["demo.py"] = DEMO_PY_NODE_TEMPLATE.format(case_name=case_name)
    return files


def main() -> None:
    parser = argparse.ArgumentParser(
        description="5 秒新建 02_js_reverse/cases/<name>/ 实战案例脚手架"
    )
    parser.add_argument("name", help="案例目录名（纯英文/数字/下划线，如 demo_api_sign）")
    parser.add_argument(
        "--mode",
        choices=["node", "webpack", "python"],
        default="node",
        help="模板模式：node（默认，Node 子进程调用）| webpack（Webpack 扣模块）| python（纯 Python 算法）",
    )
    parser.add_argument(
        "--target",
        default="https://example.com/api/list",
        help="目标接口说明占位文本（写入 README.md）",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="仅预览将要创建的文件清单，不写入磁盘",
    )
    parser.add_argument(
        "--force",
        action="store_true",
        help="若目标目录已存在，强制覆盖同名模板文件（默认拒绝覆盖）",
    )
    args = parser.parse_args()

    case_name = sanitize_slug(args.name)
    case_dir = CASES_DIR / case_name
    files = build_case_files(case_name, args.mode, args.target)

    if args.dry_run:
        print(f"[DRY-RUN] 计划创建目录: {case_dir}")
        print(f"          模板模式    : {args.mode}")
        for filename, content in files.items():
            print(f"  - {case_dir / filename} ({len(content.encode('utf-8'))} bytes)")
        return

    if case_dir.exists() and not args.force:
        raise SystemExit(
            f"目标案例目录已存在，为防误覆盖已中止: {case_dir}\n"
            "如需覆盖，请显式传入 --force。"
        )

    case_dir.mkdir(parents=True, exist_ok=True)
    for filename, content in files.items():
        (case_dir / filename).write_text(content, encoding="utf-8")

    print(f"[OK] 已生成新逆向案例: {case_dir}")
    print(f"     模式: {args.mode} | 文件: {', '.join(files.keys())}")
    print("下一步：")
    if "sign.js" in files:
        print(f"  1. node 02_js_reverse/cases/{case_name}/sign.js")
        print(f"  2. .venv/Scripts/python.exe 02_js_reverse/cases/{case_name}/demo.py")
    else:
        print(f"  1. .venv/Scripts/python.exe 02_js_reverse/cases/{case_name}/demo.py")


if __name__ == "__main__":
    main()
