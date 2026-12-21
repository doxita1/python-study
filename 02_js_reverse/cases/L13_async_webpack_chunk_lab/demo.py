"""
L13 实战案例：Python 调用多 Chunk Webpack 自动模块收集器并验证 100% 一致性

运行方式（在仓库根目录）：
    .venv/Scripts/python.exe 02_js_reverse/cases/L13_async_webpack_chunk_lab/demo.py

学习目标：
    1. 对比完整 24 模块多 Chunk 应用 vs 自动收集裁剪后的 4 模块极简独立包；
    2. 跨 3 组不同接口路径/中文关键词/页码验证签名 100% 逐字节一致；
    3. 体会第 18 讲「清空缓存 c={} + 加载器收集 Hook」在大型 Vue/政企站上的效率飞跃！
"""

from __future__ import annotations

import sys
import time
from pathlib import Path

MODULE_ROOT = Path(__file__).resolve().parents[2]
if str(MODULE_ROOT) not in sys.path:
    sys.path.insert(0, str(MODULE_ROOT))

from toolkit.node_runner import NodeRunner

CASE_DIR = Path(__file__).resolve().parent
FULL_APP_JS = CASE_DIR / "runtime_and_chunks.js"
EXTRACTOR_JS = CASE_DIR / "auto_extract_demo.js"


def main() -> None:
    now_ts = int(time.time())
    test_payloads = [
        {"endpoint": "/api/notice/list", "keyword": "政采公告", "page": 1, "ts": 1700000000},
        {"endpoint": "/api/medicare/drug", "keyword": "医保目录", "page": 2, "ts": now_ts},
        {"endpoint": "/api/subsidy/open", "keyword": "农机补贴", "page": 5, "ts": now_ts + 3},
    ]

    full_runner = NodeRunner(FULL_APP_JS)
    ext_runner = NodeRunner(EXTRACTOR_JS)

    report = ext_runner.call("extractAndVerify", test_payloads)
    assert report["all_matched"] is True, "自动裁剪包内部比对失败"

    # 额外独立用 full_runner 再校验第 1 条，确认与独立进程原包完全一致
    standalone_full = full_runner.call("signWithFullApp", test_payloads[0])
    assert standalone_full["sign"] == report["comparisons"][0]["extracted_sign"]

    prune_pct = report["pruned_modules"] / report["total_modules"] * 100
    print("[L13 多Chunk异步Webpack + 自动模块收集器 | Python -> Node] 全流程验算 PASS")
    print(
        f"  自动裁剪成效 : {report['total_modules']} -> {report['extracted_modules']} 个模块 "
        f"(剔除 {report['pruned_modules']} 个噪音模块，瘦身 {prune_pct:.1f}%)"
    )
    print(f"  最小依赖链   : {' -> '.join(report['extracted_ids'])}")
    print(f"  沙箱校验结果 : 3/3 组跨接口载荷 100% 逐字节一致 (极简包 {report['minimal_code_bytes']} bytes):")
    for idx, item in enumerate(report["comparisons"], start=1):
        p = item["params"]
        print(f"    {idx}. {p['endpoint']} | kw={p['keyword']} | p={p['page']} -> {item['extracted_sign'][:38]}...")


if __name__ == "__main__":
    main()
