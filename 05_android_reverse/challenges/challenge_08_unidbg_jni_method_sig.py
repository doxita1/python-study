"""
安卓闯关 AC08：Unidbg `callStaticJniMethodObject` JNI 方法签名写错触发 `NoSuchMethodError` 陷阱

【真实 Unidbg 实战高频坑】
  在 Java 源码 / JADX 中目标 Native 方法声明为：
    public static String signPayload(String url, long ts, byte[] body)

  新手在 Unidbg 里调用 `signerClass.callStaticJniMethodObject(emulator, "signPayload(Ljava/lang/String;I[B)V", ...)`，
  因为两个低级笔误直接抛出 `NoSuchMethodError` / `NullPointerException`：
    1. 把 `long` 误写成 `I`（int）而非 `J`（long）；
    2. 把返回值 `String` 误写成 `V`（void）而非 `Ljava/lang/String;`！

【运行调试】
  .venv/Scripts/python.exe 05_android_reverse/challenges/grade_android_challenges.py --challenge 8 --mode=buggy --show-hint
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any, Callable

CHALLENGE_DIR = Path(__file__).resolve().parent
MODULE_ROOT = CHALLENGE_DIR.parent
if str(MODULE_ROOT) not in sys.path:
    sys.path.insert(0, str(MODULE_ROOT))

from toolkit.smali_and_jni_helper import parse_method_sig  # noqa: E402

CHALLENGE_ID = 8
TITLE = "Unidbg JNI 方法签名描述错误 (long->J 与 String 返回值) 触发 NoSuchMethodError"
DIFFICULTY = "进阶"
RELATED_LAB = "../cases/A6_unidbg_emulation_http_service_lab/README.md"

TARGET_JAVA_DECL = "public static String signPayload(String url, long ts, byte[] body)"
_EXPECTED_SIG = "(Ljava/lang/String;J[B)Ljava/lang/String;"
_EXPECTED_PARAMS_JAVA = ["java.lang.String", "long", "byte[]"]
_EXPECTED_RETURN_JAVA = "java.lang.String"

HINT = (
    "排查 2 个 Unidbg JNI 签名常见笔误（可用 `toolkit/smali_and_jni_helper.py` 1 秒校验）：\n"
    "  1. 参数 2 是 64 位 `long`，JNI 描述符必须是 `J`（绝不是 `I`）；\n"
    "  2. 返回值是 `String`，括号外必须写完整的对象描述符 `Ljava/lang/String;`（不能漏末尾分号，也不能写成 `V`）！"
)


def buggy_jni_sig() -> str:
    """[含 2 处 Bug 起手代码] 把 long 误写成 I，且返回值误写成 V。"""
    return "(Ljava/lang/String;I[B)V"


def fixed_jni_sig() -> str:
    """[参考答案] 精确对齐 `public static String signPayload(String, long, byte[])`。"""
    return "(Ljava/lang/String;J[B)Ljava/lang/String;"


def verify(fn: Callable[[], str]) -> dict[str, Any]:
    try:
        sig = fn()
        parsed = parse_method_sig(sig, is_static=True)
    except Exception as exc:
        return {
            "passed": False,
            "expected": _EXPECTED_SIG,
            "actual": None,
            "error": f"{type(exc).__name__}: {exc}",
            "message": f"JNI 方法签名语法非法: {type(exc).__name__}: {exc}",
        }

    if parsed["params_java"] != _EXPECTED_PARAMS_JAVA or parsed["return_java"] != _EXPECTED_RETURN_JAVA:
        return {
            "passed": False,
            "expected": _EXPECTED_SIG,
            "actual": sig,
            "error": None,
            "message": (
                f"解析结果不匹配 (params={parsed['params_java']}, ret={parsed['return_java']})，"
                "将在 Unidbg 触发 NoSuchMethodError"
            ),
        }
    return {
        "passed": True,
        "expected": _EXPECTED_SIG,
        "actual": sig,
        "error": None,
        "message": f"smali_and_jni_helper 校验通过 -> {sig}",
    }
