"""
安卓闯关 AC03：Smali / JNI 类型描述符与 Frida `overload(...)` 数组写法陷阱

【真实安卓逆向高频坑】
  JADX 里看到目标签名方法声明如下：
    public static byte[] sign(String token, long ts, String[] tags)

  新手写 Frida `.overload(...)` 和 JNI / Unidbg 方法签名时，经常把数组照着 Java 源码写成
  `"java.lang.String[]"`、把 `long` 写成 `I`（其实 `I` 是 `int`，`long` 才是 `J`！），
  或者把返回类型 `byte[]` 原样照抄，导致 Frida 直接报 `Error: sign(): argument types do not match any of:`！

【运行调试】
  .venv/Scripts/python.exe 05_android_reverse/challenges/grade_android_challenges.py --challenge 3 --mode=buggy --show-hint
"""

from __future__ import annotations

from typing import Any, Callable

CHALLENGE_ID = 3
TITLE = "Smali / JNI 方法描述符与 Frida overload 数组类型写法"
DIFFICULTY = "进阶"
RELATED_LAB = "../cases/A5_native_so_jni_register_natives_lab/README.md"

TARGET_JAVA_DECL = "public static byte[] sign(String token, long ts, String[] tags)"

_EXPECTED_FRIDA_OVERLOADS = ["java.lang.String", "long", "[Ljava.lang.String;"]
_EXPECTED_JNI_SIG = "(Ljava/lang/String;J[Ljava/lang/String;)[B"

HINT = (
    "排查 3 个核心 JNI / Frida 语法规则：\n"
    "  1. Frida `.overload(...)` 对**非数组引用类型**用点号（'java.lang.String'），\n"
    "     但对**对象数组**必须用 JVM 内部描述符加前导 `[` 与末尾分号：`'[Ljava.lang.String;'`（绝不是 'java.lang.String[]'）！\n"
    "  2. JNI / Smali 里 `long` 的单字母代号是 `J`（`I` 是 int，`L...;` 被引用类型占了）；\n"
    "  3. 原始字节数组 `byte[]` 的 JNI 描述符是 `[B`，完整方法签名为 `(Ljava/lang/String;J[Ljava/lang/String;)[B`。"
)


def buggy_descriptors() -> dict[str, Any]:
    """[含 3 处典型 Bug 的起手代码] 照搬 Java 源码数组写法并混淆 long/int 的 JNI 字母。"""
    return {
        # Bug 1: 对象数组在 Frida overload 中不能写成 "java.lang.String[]"
        "frida_overloads": ["java.lang.String", "long", "java.lang.String[]"],
        # Bug 2 & 3: long 误写成 I，返回值 byte[] 未转为 [B
        "jni_signature": "(Ljava/lang/String;I[Ljava/lang/String;)byte[]",
    }


def fixed_descriptors() -> dict[str, Any]:
    """[参考答案] 标准 Frida overload 参数列表与 JNI / Smali 签名。"""
    return {
        "frida_overloads": ["java.lang.String", "long", "[Ljava.lang.String;"],
        "jni_signature": "(Ljava/lang/String;J[Ljava/lang/String;)[B",
    }


def verify(fn: Callable[[], dict[str, Any]]) -> dict[str, Any]:
    try:
        out = fn()
    except Exception as exc:
        return {
            "passed": False,
            "expected": _EXPECTED_JNI_SIG,
            "actual": None,
            "error": f"{type(exc).__name__}: {exc}",
            "message": f"执行抛出异常: {type(exc).__name__}: {exc}",
        }

    actual_overloads = out.get("frida_overloads")
    actual_jni = str(out.get("jni_signature", ""))
    if actual_overloads != _EXPECTED_FRIDA_OVERLOADS:
        return {
            "passed": False,
            "expected": str(_EXPECTED_FRIDA_OVERLOADS),
            "actual": str(actual_overloads),
            "error": None,
            "message": "Frida .overload(...) 数组类型写法错误（对象数组需使用 '[Ljava.lang.String;'）",
        }
    if actual_jni != _EXPECTED_JNI_SIG:
        return {
            "passed": False,
            "expected": _EXPECTED_JNI_SIG,
            "actual": actual_jni,
            "error": None,
            "message": "JNI / Smali 方法描述符错误（检查 long->J 与 byte[]->[B）",
        }
    return {
        "passed": True,
        "expected": _EXPECTED_JNI_SIG,
        "actual": actual_jni,
        "error": None,
        "message": f"Frida overload 与 JNI 签名 100% 对齐 ({actual_jni})",
    }
