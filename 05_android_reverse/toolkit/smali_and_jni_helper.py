"""
Smali / JNI 类型描述符转换与 ARM64 寄存器映射速查助手（smali_and_jni_helper.py）

解决安卓逆向新手 3 大高频查表痛点：
  1. Frida `.overload(...)` / JNI `RegisterNatives` 签名写错（`byte[]` -> `[B`，`String[]` -> `[Ljava/lang/String;`）；
  2. 看 Smali 时分不清 `p0`（实例方法里是 `this`，静态方法里才是第 1 个参数）和 `long/double` 占 2 个寄存器；
  3. 看 IDA/Ghidra ARM64 SO 时搞不清 `x0` / `x1` / `x2..x7` 分别对应哪个 JNI 参数！

用法示例：
  .venv/Scripts/python.exe 05_android_reverse/toolkit/smali_and_jni_helper.py --to-jni "byte[]"
  .venv/Scripts/python.exe 05_android_reverse/toolkit/smali_and_jni_helper.py --from-jni "[Ljava/lang/String;"
  .venv/Scripts/python.exe 05_android_reverse/toolkit/smali_and_jni_helper.py --method "(Ljava/lang/String;J[B)Ljava/lang/String;" --arm64
  .venv/Scripts/python.exe 05_android_reverse/toolkit/smali_and_jni_helper.py --self-test

Python 导入调用：
  from toolkit.smali_and_jni_helper import java_to_jni, jni_to_java, parse_method_sig, format_arm64_jni_args
"""

from __future__ import annotations

import argparse
import json
from typing import Any

JAVA_TO_JNI_PRIMITIVES: dict[str, str] = {
    "void": "V",
    "boolean": "Z",
    "byte": "B",
    "short": "S",
    "char": "C",
    "int": "I",
    "long": "J",
    "float": "F",
    "double": "D",
}

JNI_TO_JAVA_PRIMITIVES: dict[str, str] = {v: k for k, v in JAVA_TO_JNI_PRIMITIVES.items()}

SHORT_JAVA_ALIASES: dict[str, str] = {
    "String": "java.lang.String",
    "Object": "java.lang.Object",
    "Map": "java.util.Map",
    "HashMap": "java.util.HashMap",
    "List": "java.util.List",
    "ArrayList": "java.util.ArrayList",
    "Context": "android.content.Context",
    "ByteBuffer": "java.nio.ByteBuffer",
}

WIDE_JNI_TYPES = {"J", "D"}


def java_to_jni(type_name: str) -> str:
    """将 Java 类型名转换为 JNI / Smali 描述符（如 `byte[]` -> `[B`，`String` -> `Ljava/lang/String;`）。"""
    cleaned = type_name.strip()
    if not cleaned:
        raise ValueError("类型名不能为空。")

    dims = 0
    while cleaned.endswith("[]"):
        dims += 1
        cleaned = cleaned[:-2].strip()

    if cleaned in JAVA_TO_JNI_PRIMITIVES:
        base = JAVA_TO_JNI_PRIMITIVES[cleaned]
    else:
        full_cls = SHORT_JAVA_ALIASES.get(cleaned, cleaned)
        if full_cls.startswith("L") and full_cls.endswith(";"):
            base = full_cls
        else:
            base = f"L{full_cls.replace('.', '/')};"
    return ("[" * dims) + base


def jni_to_java(descriptor: str) -> str:
    """将 JNI / Smali 类型描述符转换为易读 Java 类型（如 `[B` -> `byte[]`，`Ljava/lang/String;` -> `java.lang.String`）。"""
    cleaned = descriptor.strip()
    if not cleaned:
        raise ValueError("JNI 描述符不能为空。")

    dims = 0
    while cleaned.startswith("["):
        dims += 1
        cleaned = cleaned[1:]

    if cleaned in JNI_TO_JAVA_PRIMITIVES:
        base = JNI_TO_JAVA_PRIMITIVES[cleaned]
    elif cleaned.startswith("L") and cleaned.endswith(";") and len(cleaned) > 2:
        base = cleaned[1:-1].replace("/", ".")
    else:
        raise ValueError(f"非法 JNI 类型描述符: {descriptor!r}")
    return base + ("[]" * dims)


def _jni_to_frida_overload_type(descriptor: str) -> str:
    """将单个参数 JNI 描述符转换为 Frida `.overload(...)` 所接受的精确字符串。"""
    if descriptor.startswith("["):
        return descriptor
    if descriptor in JNI_TO_JAVA_PRIMITIVES:
        return JNI_TO_JAVA_PRIMITIVES[descriptor]
    if descriptor.startswith("L") and descriptor.endswith(";"):
        return descriptor[1:-1].replace("/", ".")
    return descriptor


def _split_jni_params(param_part: str) -> list[str]:
    """把 JNI 方法签名括号内的参数串拆成独立类型描述符列表。"""
    out: list[str] = []
    idx = 0
    n = len(param_part)
    while idx < n:
        arr_prefix = ""
        while idx < n and param_part[idx] == "[":
            arr_prefix += "["
            idx += 1
        if idx >= n:
            raise ValueError(f"不完整的数组类型描述符: {param_part!r}")
        ch = param_part[idx]
        if ch in JNI_TO_JAVA_PRIMITIVES and ch != "V":
            out.append(arr_prefix + ch)
            idx += 1
        elif ch == "L":
            semi = param_part.find(";", idx)
            if semi == -1:
                raise ValueError(f"对象描述符缺少分号 ';': {param_part[idx:]!r}")
            out.append(arr_prefix + param_part[idx : semi + 1])
            idx = semi + 1
        else:
            raise ValueError(f"无法识别的 JNI 描述符字符 {ch!r} (位置 {idx})")
    return out


def parse_method_sig(sig: str, is_static: bool = False) -> dict[str, Any]:
    """
    解析完整 JNI / Smali 方法签名，返回参数列表、Frida `.overload(...)` 写法与 Smali `p0/p1...` 寄存器分配。
    """
    cleaned = sig.strip()
    if not cleaned.startswith("(") or ")" not in cleaned:
        raise ValueError(f"方法签名必须形如 '(参数...)返回值'，收到: {sig!r}")
    close_idx = cleaned.index(")")
    param_part = cleaned[1:close_idx]
    ret_part = cleaned[close_idx + 1 :]
    if not ret_part:
        raise ValueError("方法签名缺少返回值描述符。")

    params_jni = _split_jni_params(param_part)
    params_java = [jni_to_java(p) for p in params_jni]
    ret_java = jni_to_java(ret_part)
    frida_args = [_jni_to_frida_overload_type(p) for p in params_jni]
    frida_overload = ".overload(" + ", ".join(f'"{a}"' for a in frida_args) + ")"

    smali_regs: list[dict[str, str]] = []
    p_idx = 0
    if not is_static:
        smali_regs.append({"register": "p0", "role": "this (当前对象实例)", "jni": "this", "java": "this"})
        p_idx = 1

    for i, (pj, pjava) in enumerate(zip(params_jni, params_java)):
        if pj in WIDE_JNI_TYPES:
            reg_label = f"p{p_idx}, p{p_idx + 1} (64位宽类型占2个寄存器)"
            p_idx += 2
        else:
            reg_label = f"p{p_idx}"
            p_idx += 1
        smali_regs.append({"register": reg_label, "role": f"arg{i}", "jni": pj, "java": pjava})

    return {
        "signature": cleaned,
        "is_static": is_static,
        "params_jni": params_jni,
        "params_java": params_java,
        "return_jni": ret_part,
        "return_java": ret_java,
        "frida_overload": frida_overload,
        "smali_registers": smali_regs,
        "smali_note": "Smali 约定：`p0..pN` 为入参寄存器（非静态方法 `p0` 永远是 `this`），`v0..vN` 为函数内局部变量。",
    }


def format_arm64_jni_args(sig: str, is_static: bool = False) -> dict[str, Any]:
    """
    将 JNI 方法签名映射到 ARM64 (AArch64) 原生调用约定寄存器（`x0=JNIEnv*`, `x1=jobject/jclass`, `x2..x7`, `d0..d7`）。
    """
    parsed = parse_method_sig(sig, is_static=is_static)
    reg_map: list[dict[str, str]] = [
        {"register": "x0", "role": "JNIEnv*", "java_type": "JNIEnv*", "note": "JNI 环境指针（查 GetStringUTFChars 等）"},
        {
            "register": "x1",
            "role": "jclass" if is_static else "jobject (this)",
            "java_type": "jclass" if is_static else "jobject",
            "note": "静态方法为类引用，实例方法为当前对象",
        },
    ]

    gp_idx = 2  # x2..x7
    fp_idx = 0  # s0/d0..s7/d7
    stack_slot = 0

    for idx, (pj, pjava) in enumerate(zip(parsed["params_jni"], parsed["params_java"])):
        if pj == "F":
            reg = f"s{fp_idx}" if fp_idx < 8 else f"stack[+{stack_slot * 8}]"
            if fp_idx < 8:
                fp_idx += 1
            else:
                stack_slot += 1
            note = "32 位单精度浮点"
        elif pj == "D":
            reg = f"d{fp_idx}" if fp_idx < 8 else f"stack[+{stack_slot * 8}]"
            if fp_idx < 8:
                fp_idx += 1
            else:
                stack_slot += 1
            note = "64 位双精度浮点"
        else:
            if gp_idx <= 7:
                reg = f"x{gp_idx}" if pj in ("J",) or pj.startswith(("L", "[")) else f"w{gp_idx} (x{gp_idx}低32位)"
                gp_idx += 1
            else:
                reg = f"stack[+{stack_slot * 8}]"
                stack_slot += 1
            note = "JNI 引用指针" if pj.startswith(("L", "[")) else "整数/布尔参数"
        reg_map.append({"register": reg, "role": f"arg{idx}", "java_type": pjava, "note": note})

    ret_jni = parsed["return_jni"]
    if ret_jni == "V":
        ret_reg = "无返回值 (void)"
    elif ret_jni == "F":
        ret_reg = "s0"
    elif ret_jni == "D":
        ret_reg = "d0"
    elif ret_jni in ("J",) or ret_jni.startswith(("L", "[")):
        ret_reg = "x0"
    else:
        ret_reg = "w0 (x0低32位)"

    return {
        "signature": parsed["signature"],
        "is_static": is_static,
        "arm64_registers": reg_map,
        "return_register": ret_reg,
        "return_java": parsed["return_java"],
        "frida_overload": parsed["frida_overload"],
    }


def run_self_test() -> None:
    """运行 Smali / JNI 类型双向转换、Frida overload 与 ARM64 寄存器映射全自动自测。"""
    assert java_to_jni("String") == "Ljava/lang/String;"
    assert java_to_jni("byte[]") == "[B"
    assert java_to_jni("String[]") == "[Ljava/lang/String;"
    assert java_to_jni("int[][]") == "[[I"
    assert java_to_jni("com.demo.SignUtil") == "Lcom/demo/SignUtil;"

    assert jni_to_java("[B") == "byte[]"
    assert jni_to_java("[Ljava/lang/String;") == "java.lang.String[]"
    assert jni_to_java("J") == "long"

    sig = "(Ljava/lang/String;J[B)Ljava/lang/String;"
    m_inst = parse_method_sig(sig, is_static=False)
    assert m_inst["params_java"] == ["java.lang.String", "long", "byte[]"]
    assert m_inst["return_java"] == "java.lang.String"
    assert m_inst["frida_overload"] == '.overload("java.lang.String", "long", "[B")'
    # 实例方法 p0=this, p1=String, p2-p3=long(宽), p4=byte[]
    assert m_inst["smali_registers"][0]["register"] == "p0"
    assert m_inst["smali_registers"][2]["register"].startswith("p2, p3")
    assert m_inst["smali_registers"][3]["register"] == "p4"

    arm = format_arm64_jni_args(sig, is_static=True)
    assert arm["arm64_registers"][0]["register"] == "x0"
    assert arm["arm64_registers"][1]["role"] == "jclass"
    assert arm["arm64_registers"][2]["register"] == "x2"
    assert arm["arm64_registers"][3]["register"] == "x3"
    assert arm["arm64_registers"][4]["register"] == "x4"
    assert arm["return_register"] == "x0"

    print("=" * 76)
    print("smali_and_jni_helper.py — Smali / JNI / ARM64 寄存器映射内置自测")
    print("=" * 76)
    print("  [PASS] Java <-> JNI 双向转换 : String / byte[] / String[] / int[][] 全部一致")
    print(f"  [PASS] Frida overload 生成   : {m_inst['frida_overload']}")
    print("  [PASS] Smali 寄存器分配      : 实例方法 p0=this, p1=String, p2-p3=long, p4=byte[]")
    print("  [PASS] ARM64 JNI 寄存器映射  : x0=JNIEnv*, x1=jclass, x2=String, x3=long, x4=byte[], ret=x0")
    print("=" * 76)
    print("smali_and_jni_helper.py 全部 4/4 项自测通过！")


def main() -> None:
    parser = argparse.ArgumentParser(description="Smali / JNI 类型描述符转换与 ARM64 寄存器映射助手")
    parser.add_argument("--to-jni", help="Java 类型转 JNI 描述符（如 'byte[]' 或 'String'）")
    parser.add_argument("--from-jni", help="JNI 描述符转 Java 类型（如 '[Ljava/lang/String;'）")
    parser.add_argument("--method", help="解析完整 JNI 方法签名（如 '(Ljava/lang/String;J[B)Ljava/lang/String;'）")
    parser.add_argument("--static", dest="is_static", action="store_true", help="声明目标方法为 static（影响 p0 与 x1）")
    parser.add_argument("--arm64", action="store_true", help="配合 --method 打印 ARM64 原生寄存器映射")
    parser.add_argument("--json", action="store_true", help="以 JSON 格式输出结果")
    parser.add_argument("--self-test", action="store_true", help="运行内置全自动自测")
    args = parser.parse_args()

    if args.self_test:
        run_self_test()
        return

    if args.to_jni:
        res = {"java": args.to_jni, "jni": java_to_jni(args.to_jni)}
        print(json.dumps(res, ensure_ascii=False) if args.json else f"{res['java']}  ->  {res['jni']}")
        return

    if args.from_jni:
        res = {"jni": args.from_jni, "java": jni_to_java(args.from_jni)}
        print(json.dumps(res, ensure_ascii=False) if args.json else f"{res['jni']}  ->  {res['java']}")
        return

    if args.method:
        parsed = parse_method_sig(args.method, is_static=args.is_static)
        arm_info = format_arm64_jni_args(args.method, is_static=args.is_static) if args.arm64 else None
        if args.json:
            print(json.dumps({"method": parsed, "arm64": arm_info}, ensure_ascii=False, indent=2))
            return
        print(f"方法签名      : {parsed['signature']} ({'static' if args.is_static else 'instance'})")
        print(f"Java 原型     : ({', '.join(parsed['params_java'])}) -> {parsed['return_java']}")
        print(f"Frida 重载    : {parsed['frida_overload']}")
        print("Smali 寄存器  :")
        for r in parsed["smali_registers"]:
            print(f"  - {r['register']:<28} : {r['role']:<8} ({r['java']})")
        if arm_info:
            print("ARM64 寄存器  :")
            for r in arm_info["arm64_registers"]:
                print(f"  - {r['register']:<18} : {r['role']:<16} | {r['java_type']} ({r['note']})")
            print(f"  - 返回值寄存器     : {arm_info['return_register']} ({arm_info['return_java']})")
        return

    parser.print_help()


if __name__ == "__main__":
    main()
