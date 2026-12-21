"""
标准加解密算法 Python vs Node.js 100% 自动化一致性验证套件（test_all_algorithms.py）

功能：
  1. 依次运行 01~05 全部 `.py` 与 `.js` 对照模板；
  2. 逐字段严格断言所有确定性输出（Base64/Hex/URL/MD5/SHA/HMAC/AES/DES/3DES/RSA-SHA256签名/SM3/SM4）100% 一致；
  3. 对随机填充的非对称加密（RSA PKCS#1 v1.5、RSA-OAEP、SM2 C1C3C2）执行双向交叉解密验证
     （Python 加密 -> Node.js 解密还原原文，且 Node.js 加密 -> Python 解密还原原文）！

运行方式：
  .venv/Scripts/python.exe 02_js_reverse/algorithms/test_all_algorithms.py
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

ALGO_DIR = Path(__file__).resolve().parent
MODULE_ROOT = ALGO_DIR.parent

PAIRS = [
    ("01_encoding_base64_url", "编码算法（Base64 / URL-Safe / 魔改码表 / Hex / URL）"),
    ("02_hash_md5_sha_hmac", "哈希摘要与 HMAC（MD5 / SHA1 / SHA256 / SHA512 / HMAC）"),
    ("03_symmetric_aes_des", "对称加密（AES-128/256 CBC/ECB / DES / 3DES）"),
    ("04_asymmetric_rsa", "非对称加密与签名（RSA PKCS1v15 / OAEP / SHA256 签名）"),
    ("05_guomi_sm2_sm3_sm4", "国密算法（SM2 C1C3C2 / SM3 / SM4 ECB & CBC）"),
]

# 非对称加密含随机填充字节，密文每次随机变化，通过双向交叉解密验证而非密文逐字相等
RANDOMIZED_CIPHER_KEYS = {
    "rsa_pkcs1v15_cipher_b64",
    "rsa_oaep_sha256_cipher_b64",
    "sm2_cipher_c1c3c2_hex",
}


def _node_env() -> dict[str, str]:
    env = os.environ.copy()
    nm = MODULE_ROOT / "node_modules"
    if nm.exists():
        existing = env.get("NODE_PATH", "")
        env["NODE_PATH"] = str(nm) + (os.pathsep + existing if existing else "")
    return env


def _run_json(cmd: list[str], *, stdin_obj: Any = None, env: dict[str, str] | None = None) -> dict[str, Any]:
    proc = subprocess.run(
        cmd,
        input=json.dumps(stdin_obj, ensure_ascii=False) if stdin_obj is not None else None,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        cwd=str(MODULE_ROOT),
        env=env,
        timeout=20,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"命令执行失败 ({' '.join(cmd)}):\nSTDERR:\n{proc.stderr.strip()}\nSTDOUT:\n{proc.stdout.strip()}"
        )
    return json.loads(proc.stdout.strip())


def verify_pair(stem: str, title: str, node_exe: str) -> tuple[bool, str]:
    py_file = ALGO_DIR / f"{stem}.py"
    js_file = ALGO_DIR / f"{stem}.js"
    node_env = _node_env()

    py_out = _run_json([sys.executable, str(py_file), "--json"])
    js_out = _run_json([node_exe, str(js_file), "--json"], env=node_env)

    py_keys = set(py_out.keys())
    js_keys = set(js_out.keys())
    if py_keys != js_keys:
        return False, f"输出字段集合不一致: py独有={py_keys - js_keys}, js独有={js_keys - py_keys}"

    checked_det = 0
    for key in sorted(py_keys):
        if key in RANDOMIZED_CIPHER_KEYS:
            if not py_out[key] or not js_out[key]:
                return False, f"字段 {key} 为空"
            continue
        if py_out[key] != js_out[key]:
            return False, f"字段 `{key}` 不一致!\n    Python: {py_out[key]!r}\n    Node  : {js_out[key]!r}"
        checked_det += 1

    extra_note = ""

    # 非对称加密执行双向交叉解密 & 交叉验签
    if stem == "04_asymmetric_rsa":
        py_cross = _run_json([sys.executable, str(py_file), "--verify-cross"], stdin_obj=js_out)
        js_cross = _run_json([node_exe, str(js_file), "--verify-cross"], stdin_obj=py_out, env=node_env)
        expected_pt = py_out["rsa_pkcs1v15_self_decrypted"]
        assert py_cross["sign_valid"] is True, "Python 验签 Node RSA-SHA256 失败"
        assert js_cross["sign_valid"] is True, "Node 验签 Python RSA-SHA256 失败"
        assert py_cross["pkcs1v15_decrypted"] == expected_pt, "Python 解密 Node PKCS1v15 失败"
        assert py_cross["oaep_decrypted"] == expected_pt, "Python 解密 Node OAEP 失败"
        assert js_cross["pkcs1v15_decrypted"] == expected_pt, "Node 解密 Python PKCS1v15 失败"
        assert js_cross["oaep_decrypted"] == expected_pt, "Node 解密 Python OAEP 失败"
        extra_note = " + 双向交叉验签与加解密通过"

    elif stem == "05_guomi_sm2_sm3_sm4":
        py_cross = _run_json([sys.executable, str(py_file), "--verify-cross"], stdin_obj=js_out)
        js_cross = _run_json([node_exe, str(js_file), "--verify-cross"], stdin_obj=py_out, env=node_env)
        expected_pt = py_out["sm2_self_decrypted"]
        assert py_cross["sm2_cross_decrypted"] == expected_pt, "Python gmssl 解密 Node sm-crypto SM2 失败"
        assert js_cross["sm2_cross_decrypted"] == expected_pt, "Node sm-crypto 解密 Python gmssl SM2 失败"
        extra_note = " + SM2 双向交叉解密通过"

    return True, f"{checked_det} 项确定性结果 100% 一致{extra_note}"


def main() -> None:
    node_exe = shutil.which("node")
    if not node_exe:
        print("[!!] 未检测到 Node.js，请先安装 Node.js 后重试。")
        sys.exit(1)

    print("=" * 78)
    print("02_js_reverse/algorithms — Python vs Node.js 全量算法一致性自动化验算")
    print("=" * 78)

    passed = 0
    failed = 0
    for stem, title in PAIRS:
        try:
            ok, detail = verify_pair(stem, title, node_exe)
        except Exception as exc:
            ok, detail = False, str(exc)

        if ok:
            passed += 1
            print(f"  [PASS] {stem:<24} | {detail}")
        else:
            failed += 1
            print(f"  [FAIL] {stem:<24} | {title}")
            print(f"         详情: {detail}")

    print("=" * 78)
    if failed:
        print(f"验算未通过：{passed} 通过 / {failed} 失败")
        sys.exit(1)

    print(f"全部 {passed}/{len(PAIRS)} 组算法对照验算通过！Python 与 Node.js 输出 100% 匹配。")


if __name__ == "__main__":
    main()
