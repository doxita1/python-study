"""
L9 实战验证脚本：OB 混淆 + 控制流平坦化 -> 5-Pass Babel AST 自动还原 -> 双端逐字节等价验算

运行方式（在仓库根目录）：
    .venv/Scripts/python.exe 02_js_reverse/cases/L9_ob_ast_deobfuscation_lab/demo.py

本脚本自动完成：
    1. 通过 toolkit/node_runner.py 调用 deobf_pipeline.js，将 obfuscated_target.js 还原到系统临时目录；
    2. 校验还原后的代码已彻底清除 OB 字符串数组、花指令代理对象与 while-switch 状态机；
    3. 分别用 NodeRunner 执行“混淆原版”与“AST 还原版”，对比 4 组多语言/乱序参数，证明签名 100% 逐字节一致；
    4. 退出时自动清理系统临时文件，不在仓库目录残留任何垃圾文件。
"""

from __future__ import annotations

import json
import sys
import tempfile
from pathlib import Path
from typing import Any

CASE_DIR = Path(__file__).resolve().parent
JS_REVERSE_ROOT = CASE_DIR.parents[1]
if str(JS_REVERSE_ROOT) not in sys.path:
    sys.path.insert(0, str(JS_REVERSE_ROOT))

from toolkit.node_runner import NodeRunner

OBFUSCATED_JS = CASE_DIR / "obfuscated_target.js"
PIPELINE_JS = CASE_DIR / "deobf_pipeline.js"


def main() -> None:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")

    test_payloads: list[dict[str, Any]] = [
        {"page": 1, "keyword": "python", "ts": 1700000000},
        {"ts": 1700000123, "keyword": "AST反混淆实战", "page": 3, "category": "reverse"},
        {"z": 9, "a": 1, "m": "hello_world", "ts": 1700000999},
        {"page": 10, "limit": 20, "ts": 1712345678},
    ]

    with tempfile.TemporaryDirectory(prefix="l9_ob_ast_") as tmp_dir:
        deobf_out = Path(tmp_dir) / "deobfuscated_target.js"

        # 1) 调用 Babel 5-Pass 流水线还原混淆代码到临时目录
        pipeline_runner = NodeRunner(PIPELINE_JS)
        res = pipeline_runner.call("deobfuscateFile", str(OBFUSCATED_JS), str(deobf_out))
        stats = res["stats"]
        clean_code = res["code"]

        # 2) 结构化断言：确认核心混淆特征均已被彻底剥离
        forbidden_tokens = ["_0x3a91", "_0x4f20", "_0x5c11", "while (", "switch (", "fake_dead_branch"]
        still_present = [tok for tok in forbidden_tokens if tok in clean_code]
        if still_present:
            raise AssertionError(f"反混淆不彻底，仍残留特征: {still_present}")
        if 'createHash("sha256")' not in clean_code:
            raise AssertionError("未在还原代码中看到明文 createHash(\"sha256\") 调用！")

        # 3) 用 NodeRunner 并行验算“混淆原版” vs “AST 还原版”
        orig_runner = NodeRunner(OBFUSCATED_JS)
        clean_runner = NodeRunner(deobf_out)

        samples: list[tuple[dict[str, Any], dict[str, Any]]] = []
        for payload in test_payloads:
            orig_out = orig_runner.call("signPayload", payload)
            clean_out = clean_runner.call("signPayload", payload)
            if json.dumps(orig_out, sort_keys=True) != json.dumps(clean_out, sort_keys=True):
                raise AssertionError(
                    f"签名不一致！payload={payload}\n  orig ={orig_out}\n  clean={clean_out}"
                )
            samples.append((payload, clean_out))

    # 4) 输出简洁战报（5~10 行）
    print("[L9 OB 混淆 + 控制流平坦化 AST 还原实战] PASS")
    print(
        f"  规模压缩   : 代码行数 {stats['linesBefore']} -> {stats['linesAfter']} | "
        f"AST 节点 {stats['astNodesBefore']} -> {stats['astNodesAfter']}"
    )
    print(
        f"  5-Pass统计 : 字符串解码={stats['stringsDecoded']} | 代理内联={stats['proxiesInlined']} | "
        f"常量折叠={stats['constantsFolded']} | 点号化={stats['membersSimplified']} | "
        f"平坦化还原={stats['switchFlattened']} | 死代码清理={stats['deadNodesRemoved']}"
    )
    print(f"  等价性验算 : {len(samples)}/{len(test_payloads)} 组多形态参数 100% 逐字节一致 (orig == deobf)")
    print(f"  首条签名例 : {samples[0][1]['sign']} | canonical={samples[0][1]['canonical']} | label={samples[0][1]['label']}")
    print(f"  中文参数例 : {samples[1][1]['sign']} | checksum={samples[1][1]['checksum']}")


if __name__ == "__main__":
    main()
