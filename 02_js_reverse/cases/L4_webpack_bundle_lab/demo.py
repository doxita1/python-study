"""
L4 实战案例：Python 通过 Node.js 子进程调用抠取的 Webpack 加载器

运行方式（在仓库根目录）：
    .venv/Scripts/python.exe 02_js_reverse/cases/L4_webpack_bundle_lab/demo.py

学习目标：
    1. 面对非标准魔改加密 + Webpack 多模块依赖，不必硬手写 Python 还原；
    2. 通过 UTF-8 JSON 子进程桥接（替代已弃用的 PyExecJS）稳定调用 extracted_loader.js；
    3. 自动对比原包 target_webpack_bundle.js 的基准输出，确认抠取的加载器 100% 还原！
"""

from __future__ import annotations

import json
import re
import subprocess
import time
from pathlib import Path
from typing import Any

CASE_DIR = Path(__file__).resolve().parent
TARGET_BUNDLE = CASE_DIR / "target_webpack_bundle.js"
EXTRACTED_LOADER = CASE_DIR / "extracted_loader.js"


def call_webpack_signer(params: dict[str, Any]) -> dict[str, Any]:
    """用 UTF-8 JSON 协议调用抠出的 Webpack 加载器脚本"""
    proc = subprocess.run(
        ["node", str(EXTRACTED_LOADER), "--json", json.dumps(params, ensure_ascii=False)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=10,
        check=True,
    )
    return json.loads(proc.stdout)


def get_reference_token_from_original_bundle() -> str:
    """运行原始打包文件，读取其闭包内基准样本的 x_token 用于一致性验算"""
    proc = subprocess.run(
        ["node", str(TARGET_BUNDLE)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=10,
        check=True,
    )
    match = re.search(r"x_token\s*:\s*(\S+)", proc.stdout)
    if not match:
        raise RuntimeError("未能从原始 Webpack 包输出中提取基准 x_token")
    return match.group(1)


def main() -> None:
    # 1) 与原始 Webpack 包逐字验算基准样本
    baseline_params = {"keyword": "爬虫接单", "page": 1, "ts": 1700000000}
    ref_token = get_reference_token_from_original_bundle()
    extracted_res = call_webpack_signer(baseline_params)
    if extracted_res["x_token"] != ref_token:
        raise AssertionError(
            f"抠取加载器输出与原包不一致！extracted={extracted_res['x_token']} vs ref={ref_token}"
        )

    # 2) 批量生成多页动态签名（模拟真实采集翻页）
    now_ts = int(time.time())
    test_tasks = [
        {"keyword": "Python爬虫", "page": 1, "ts": now_ts},
        {"keyword": "Python爬虫", "page": 2, "ts": now_ts + 1},
        {"keyword": "招投标采集", "page": 3, "ts": now_ts + 2},
    ]
    signed_rows = [(task, call_webpack_signer(task)) for task in test_tasks]

    print("[L4 Webpack 加载器实战 | Python -> Node] 全流程验算 PASS")
    print(f"  原包基准对照 : extracted_loader == target_webpack_bundle -> PASS")
    print(f"  基准 x_token : {ref_token}")
    print(f"  动态翻页生成 : 共生成 {len(signed_rows)} 组非标准魔改签名:")
    for idx, (task, res) in enumerate(signed_rows, start=1):
        print(
            f"    {idx}. kw={task['keyword']} | page={task['page']} | "
            f"digest={res['digest']} | x_token={res['x_token'][:32]}..."
        )


if __name__ == "__main__":
    main()
