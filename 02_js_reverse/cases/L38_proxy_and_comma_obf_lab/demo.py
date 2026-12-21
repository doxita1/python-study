"""
L38 实战案例：Python 通过 NodeRunner 验证「Proxy 动态键名 + 逗号表达式 AST 展开」100% 等价性

运行方式（在仓库根目录）：
    .venv/Scripts/python.exe 02_js_reverse/cases/L38_proxy_and_comma_obf_lab/demo.py

验证流程（零仓库脏文件，反混淆成品仅写入 tempfile.TemporaryDirectory 并在退出后自动销毁）：
    1. 调用 ast_comma_unroller.js 完成 Proxy 常量替换 + SequenceExpression 彻底展开；
    2. 断言 SequenceExpression 数量由 N -> 0，且源码中已显式还原出真实盐值与密钥；
    3. 跨 3 组业务载荷分别运行原混淆脚本与 AST 展开脚本，断言 3/3 签名 100% 逐字节一致！
"""

from __future__ import annotations

import sys
import tempfile
import time
from pathlib import Path

MODULE_ROOT = Path(__file__).resolve().parents[2]
if str(MODULE_ROOT) not in sys.path:
    sys.path.insert(0, str(MODULE_ROOT))

from toolkit.node_runner import NodeRunner

CASE_DIR = Path(__file__).resolve().parent
TARGET_JS = CASE_DIR / "comma_proxy_target.js"
UNROLLER_JS = CASE_DIR / "ast_comma_unroller.js"


def main() -> None:
    unroller = NodeRunner(UNROLLER_JS)
    deobf = unroller.call("runDefaultDeobfuscation")
    stats = deobf["stats"]
    clean_code: str = deobf["code"]

    assert stats["seq_before"] >= 3, f"预期原代码含多个逗号表达式，实际为 {stats['seq_before']}"
    assert stats["seq_after"] == 0, f"预期展开后逗号表达式归零，实际残留 {stats['seq_after']}"
    assert stats["proxy_resolved"] >= 4
    assert "PRX_SALT_2026" in clean_code and "COMMA_KEY_V38" in clean_code

    now_ts = int(time.time())
    test_cases = [
        ("User_007", 2, 1700000000),   # 触发 head 分支 (page <= 3)
        ("VIP_888", 5, now_ts),        # 触发 deep 分支 (page > 3)
        ("Crawler_Pro", 10, now_ts + 4),
    ]

    orig_runner = NodeRunner(TARGET_JS)
    verified: list[tuple[tuple[str, int, int], dict[str, str]]] = []

    with tempfile.TemporaryDirectory(prefix="l38_ast_") as tmpdir:
        clean_js_path = Path(tmpdir) / "deobfuscated_clean.js"
        clean_js_path.write_text(clean_code, encoding="utf-8")
        clean_runner = NodeRunner(clean_js_path)

        for uid, page, ts in test_cases:
            orig_res = orig_runner.call("signOrder", uid, page, ts)
            clean_res = clean_runner.call("signOrder", uid, page, ts)
            if orig_res != clean_res:
                raise AssertionError(f"AST 展开前后输出不一致: orig={orig_res} vs clean={clean_res}")
            verified.append(((uid, page, ts), clean_res))

    print("[L38 Proxy 动态键名 + 逗号表达式 AST 还原实战 | Python -> Node] 验证 PASS")
    print(
        f"  AST 指标   : SequenceExpression {stats['seq_before']} -> {stats['seq_after']} "
        f"| Proxy 动态属性常量化 {stats['proxy_resolved']} 处"
    )
    print("  隐藏密钥显形: 已自动还原明文盐 'PRX_SALT_2026' 与密钥 'COMMA_KEY_V38' (0 仓库脏文件)")
    print(f"  等价性验算 : {len(verified)}/{len(verified)} 组载荷(含 head/deep 双分支) 100% 逐字节一致:")
    for idx, ((uid, page, _), res) in enumerate(verified, start=1):
        print(f"    {idx}. uid={uid:<11} | page={page:<2} | tier={res['tier']:<4} -> {res['sign']}")


if __name__ == "__main__":
    main()
