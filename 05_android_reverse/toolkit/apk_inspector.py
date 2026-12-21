"""
零外部依赖纯 Python APK / DEX / ELF 30 秒静态体检 CLI（apk_inspector.py）

功能（不需安装 JADX/APKTool，1 秒摸清目标 APK 底细）：
  1. 以 ZIP 解析 APK 结构：统计 `classes*.dex` 数量与版本魔数（`dex\\n035\\x00` 等）、签名文件；
  2. 解析二进制 `AndroidManifest.xml` (AXML) 字符串池：提取包名、组件、权限与 `networkSecurityConfig` 线索；
  3. 识别商业加固/壳指纹（360加固 / 腾讯乐固 / 梆梆 / 爱加密 / 百度 / 阿里聚安全 / 娜迦）与跨平台框架
     （Flutter / ReactNative / Unity / UniApp）；
  4. 解析所有 `lib/<abi>/*.so` 的真实 ELF 头部（32/64 位、`EM_AARCH64` / `EM_ARM` / `EM_X86_64`）
     并扫描 `JNI_OnLoad` / `RegisterNatives` / `Java_*` 静态导出符号线索；
  5. 输出「30 秒 App 逆向体检与难度评级报告」（绿灯 / 黄灯 / 红灯合规止损建议）。

用法示例：
  .venv/Scripts/python.exe 05_android_reverse/toolkit/apk_inspector.py --apk sample.apk
  .venv/Scripts/python.exe 05_android_reverse/toolkit/apk_inspector.py --apk sample.apk --json
  .venv/Scripts/python.exe 05_android_reverse/toolkit/apk_inspector.py --self-test

Python 导入调用：
  from toolkit.apk_inspector import inspect_apk, format_apk_report
  report = inspect_apk("sample.apk")
  print(format_apk_report(report))
"""

from __future__ import annotations

import argparse
import json
import re
import struct
import sys
import tempfile
import zipfile
from pathlib import Path
from typing import Any

# ---------------------------------------------------------------------------
# 指纹规则表（加固壳 / 跨平台框架 / 网络与加密 SDK）
# ---------------------------------------------------------------------------

PACKER_SIGNATURES: dict[str, tuple[str, ...]] = {
    "360加固": ("libjiagu.so", "libjiagu_64.so", "libjiagu_a64.so", "libprotectclass.so", "com.stub.stubapp"),
    "腾讯乐固": ("libshella", "libshellx", "libtup.so", "com.tencent.stubshell", "txappentry"),
    "梆梆加固": ("libsecshell.so", "libsecexe.so", "libsecmain.so", "com.secneo.apkwrapper"),
    "爱加密": ("libexec.so", "libexecmain.so", "ijiami.dat", "com.ijiami"),
    "百度加固": ("libbaiduprotect.so", "baiduprotect"),
    "阿里聚安全": ("libsgmain.so", "libsgsecuritybody.so", "libmobisec.so"),
    "娜迦加固": ("libchaosvmp.so", "libddog.so", "libfdog.so"),
}

FRAMEWORK_SIGNATURES: dict[str, tuple[str, ...]] = {
    "Flutter": ("libflutter.so", "libapp.so"),
    "React Native": ("libreactnativejni.so", "assets/index.android.bundle"),
    "Unity (IL2CPP)": ("libil2cpp.so", "libunity.so"),
    "UniApp / Weex / H5": ("libweexcore.so", "assets/apps/__uni__", "assets/www/index.html"),
}

SDK_HINTS: dict[str, tuple[bytes, ...]] = {
    "OkHttp3": (b"okhttp3", b"Lokhttp3/"),
    "Retrofit2": (b"retrofit2", b"Lretrofit2/"),
    "Cronet": (b"org.chromium.net", b"libcronet"),
    "OpenSSL / BoringSSL": (b"libssl", b"libcrypto", b"OpenSSL", b"BoringSSL"),
    "Protobuf": (b"com/google/protobuf", b"protobuf"),
    "BouncyCastle / 国密": (b"bouncycastle", b"SM2", b"SM3", b"SM4"),
}

ELF_MACHINE_MAP: dict[int, str] = {
    3: "EM_386 (x86)",
    40: "EM_ARM (armeabi-v7a)",
    62: "EM_X86_64 (x86_64)",
    183: "EM_AARCH64 (arm64-v8a)",
}

JAVA_JNI_EXPORT_RE = re.compile(rb"Java_[A-Za-z0-9_]{6,120}")
ASCII_STR_RE = re.compile(rb"[A-Za-z0-9_.$:/-]{4,120}")
PKG_NAME_RE = re.compile(r"^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*){1,6}$")


# ---------------------------------------------------------------------------
# 二进制 AXML / DEX / ELF 解析器
# ---------------------------------------------------------------------------


def parse_axml_string_pool(data: bytes) -> list[str]:
    """
    解析 Android 二进制 `AndroidManifest.xml` (AXML) 头部字符串池（支持 UTF-16LE 与 UTF-8）。
    若遇到非标准或裁剪格式，优雅降级为正则扫描可读字符串。
    """
    strings: list[str] = []
    if len(data) >= 36:
        res_type, hdr_size = struct.unpack_from("<HH", data, 0)
        if res_type == 0x0003 and hdr_size >= 8:
            sp_off = hdr_size
            if sp_off + 28 <= len(data):
                sp_type, sp_hdr_size, sp_chunk_size = struct.unpack_from("<HHI", data, sp_off)
                if sp_type == 0x0001 and sp_hdr_size >= 28:
                    str_count, _style_count, flags, strings_start, _styles_start = struct.unpack_from(
                        "<IIIII", data, sp_off + 8
                    )
                    is_utf8 = bool(flags & 0x00000100)
                    offsets_base = sp_off + sp_hdr_size
                    data_base = sp_off + strings_start
                    limit = min(str_count, 5000)

                    for i in range(limit):
                        off_pos = offsets_base + i * 4
                        if off_pos + 4 > len(data):
                            break
                        rel_off = struct.unpack_from("<I", data, off_pos)[0]
                        pos = data_base + rel_off
                        if pos >= len(data):
                            continue
                        if is_utf8:
                            # UTF-8 格式：[u8/u16 字符数][u8/u16 字节数][utf-8 bytes][0x00]
                            c_len = data[pos]
                            pos += 2 if (c_len & 0x80) else 1
                            if pos >= len(data):
                                continue
                            b_len = data[pos]
                            if b_len & 0x80 and pos + 1 < len(data):
                                b_len = ((b_len & 0x7F) << 8) | data[pos + 1]
                                pos += 2
                            else:
                                pos += 1
                            raw_s = data[pos : pos + b_len]
                            s = raw_s.decode("utf-8", errors="ignore")
                        else:
                            # UTF-16LE 格式：[u16 字符数][utf-16le bytes][0x0000]
                            if pos + 2 > len(data):
                                continue
                            u16_len = struct.unpack_from("<H", data, pos)[0]
                            pos += 2
                            if u16_len & 0x8000 and pos + 2 <= len(data):
                                u16_len = ((u16_len & 0x7FFF) << 16) | struct.unpack_from("<H", data, pos)[0]
                                pos += 2
                            raw_s = data[pos : pos + u16_len * 2]
                            s = raw_s.decode("utf-16le", errors="ignore")
                        if s:
                            strings.append(s)

    if strings:
        return strings

    # 兜底：若为明文 XML 或非标准头，提取可读 ASCII 字符串
    found = [m.group(0).decode("ascii", errors="ignore") for m in ASCII_STR_RE.finditer(data[:131072])]
    return list(dict.fromkeys(found))


def parse_elf_header(so_bytes: bytes, entry_name: str) -> dict[str, Any]:
    """解析单个 `.so` 的 ELF 头部信息并扫描常见 JNI 导出符号线索。"""
    abi = Path(entry_name).parent.name if "/" in entry_name else "unknown"
    info: dict[str, Any] = {
        "path": entry_name,
        "name": Path(entry_name).name,
        "abi": abi,
        "size": len(so_bytes),
        "is_valid_elf": False,
        "bits": None,
        "endian": None,
        "machine": "unknown",
        "has_jni_onload": False,
        "has_register_natives": False,
        "java_exports": [],
    }

    if len(so_bytes) >= 20 and so_bytes[:4] == b"\x7fELF":
        info["is_valid_elf"] = True
        ei_class = so_bytes[4]
        ei_data = so_bytes[5]
        info["bits"] = 64 if ei_class == 2 else (32 if ei_class == 1 else None)
        info["endian"] = "little" if ei_data == 1 else ("big" if ei_data == 2 else "unknown")
        endian_fmt = "<H" if ei_data == 1 else ">H"
        e_machine = struct.unpack_from(endian_fmt, so_bytes, 18)[0]
        info["machine"] = ELF_MACHINE_MAP.get(e_machine, f"EM_{e_machine}")

    # 扫描符号表/字符串表线索（截断至前 4MB 保证大型 SO 仍毫秒级完成）
    scan_slice = so_bytes[: 4 * 1024 * 1024]
    info["has_jni_onload"] = b"JNI_OnLoad" in scan_slice
    info["has_register_natives"] = b"RegisterNatives" in scan_slice
    exports = sorted({m.group(0).decode("ascii", errors="ignore") for m in JAVA_JNI_EXPORT_RE.finditer(scan_slice)})
    info["java_exports"] = exports[:25]
    return info


def _parse_dex_info(dex_bytes: bytes, name: str) -> dict[str, Any]:
    valid = len(dex_bytes) >= 40 and dex_bytes[:4] == b"dex\n" and dex_bytes[7:8] == b"\x00"
    version = dex_bytes[4:7].decode("ascii", errors="replace") if valid else "invalid"
    declared_size = struct.unpack_from("<I", dex_bytes, 32)[0] if valid else len(dex_bytes)
    return {
        "name": name,
        "size": len(dex_bytes),
        "valid_magic": valid,
        "dex_version": version,
        "declared_file_size": declared_size,
    }


def inspect_apk(apk_path: str | Path) -> dict[str, Any]:
    """
    静态分析本地 APK 文件，返回结构化体检报告字典。
    """
    path = Path(apk_path)
    if not path.exists():
        raise FileNotFoundError(f"未找到 APK 文件: {path}")
    if not zipfile.is_zipfile(path):
        raise ValueError(f"文件不是有效的 ZIP/APK 归档: {path.name}")

    dex_files: list[dict[str, Any]] = []
    so_files: list[dict[str, Any]] = []
    manifest_strings: list[str] = []
    signature_files: list[str] = []
    sdk_found: set[str] = set()

    with zipfile.ZipFile(path, "r") as zf:
        names = zf.namelist()
        lower_names = [n.lower() for n in names]

        for name in names:
            low = name.lower()
            if re.match(r"^classes\d*\.dex$", low):
                raw_dex = zf.read(name)
                dex_files.append(_parse_dex_info(raw_dex, name))
                scan_buf = raw_dex[: 3 * 1024 * 1024]
                for sdk_name, patterns in SDK_HINTS.items():
                    if any(pat in scan_buf for pat in patterns):
                        sdk_found.add(sdk_name)
            elif low == "androidmanifest.xml":
                manifest_strings = parse_axml_string_pool(zf.read(name))
            elif low.startswith("lib/") and low.endswith(".so"):
                so_bytes = zf.read(name)
                so_info = parse_elf_header(so_bytes, name)
                so_files.append(so_info)
                for sdk_name, patterns in SDK_HINTS.items():
                    if any(pat.lower() in low.encode("ascii", errors="ignore") for pat in patterns):
                        sdk_found.add(sdk_name)
            elif low.startswith("meta-inf/") and low.endswith((".rsa", ".dsa", ".ec", ".sf")):
                signature_files.append(name)

    # 提取 Manifest 关键线索
    permissions = sorted({s for s in manifest_strings if s.startswith("android.permission.")})
    pkg_candidates = [
        s
        for s in manifest_strings
        if PKG_NAME_RE.match(s) and not s.startswith(("android.", "java.", "javax.", "androidx."))
    ]
    components = [
        s
        for s in manifest_strings
        if "." in s and any(k in s for k in ("Activity", "Application", "Service", "Stub", "Sign"))
    ][:12]
    has_net_sec_cfg = any("networkSecurityConfig" in s or "network_security_config" in s for s in manifest_strings)
    cleartext_hint = any("usesCleartextTraffic" in s for s in manifest_strings)

    # 匹配加固壳与跨平台框架
    all_haystack_lower = set(lower_names) | {Path(n).name.lower() for n in lower_names} | {
        s.lower() for s in manifest_strings
    }
    packers_detected: list[str] = []
    for packer, markers in PACKER_SIGNATURES.items():
        if any(any(m in item for item in all_haystack_lower) for m in markers):
            packers_detected.append(packer)

    frameworks_detected: list[str] = []
    for fw, markers in FRAMEWORK_SIGNATURES.items():
        if any(any(m in item for item in all_haystack_lower) for m in markers):
            frameworks_detected.append(fw)

    # 难度与合规风险评级
    native_jni_sos = [s for s in so_files if s["has_jni_onload"] or s["java_exports"]]
    if packers_detected:
        difficulty = "红灯 / 高难（检测到商业加固壳）"
        recommendation = (
            f"检出加固壳指纹（{', '.join(packers_detected)}）。强烈建议先检查目标是否存在 Web/H5/小程序替代通道；"
            "严禁对受保护商业壳实施非法脱壳/对抗攻击。"
        )
    elif native_jni_sos or frameworks_detected:
        difficulty = "黄灯 / 进阶（含 Native SO 逻辑或跨平台框架）"
        recommendation = (
            "无商业强加固壳，但包含 Native JNI `.so` 或跨平台框架。建议先用 JADX 找 `native` 声明定位目标 SO，"
            "再配合 `frida_scripts/04_native_so_tracer.js` 或 Unidbg（参见 cases/A5–A6）分析。"
        )
    else:
        difficulty = "绿灯 / 入门友好（纯 Java/Kotlin 常规应用）"
        recommendation = (
            "未检出商业加固壳，核心签名大概率在 Java 层！直接用 JADX 搜索接口路径/Header 键名，"
            "配合 `frida_scripts/01_java_crypto_tracer.js` 与 `02_okhttp_interceptor_logger.js` 验证即可（参见 cases/A1–A4）。"
        )

    abis = sorted({s["abi"] for s in so_files})
    return {
        "file_name": path.name,
        "file_size_bytes": path.stat().st_size,
        "total_zip_entries": len(names),
        "dex_count": len(dex_files),
        "dex_files": dex_files,
        "manifest": {
            "string_count": len(manifest_strings),
            "package_candidates": list(dict.fromkeys(pkg_candidates))[:5],
            "component_hints": list(dict.fromkeys(components)),
            "permissions": permissions,
            "has_network_security_config": has_net_sec_cfg,
            "has_cleartext_traffic_attr": cleartext_hint,
        },
        "packers_detected": packers_detected,
        "frameworks_detected": frameworks_detected,
        "sdk_hints": sorted(sdk_found),
        "abis": abis,
        "so_count": len(so_files),
        "so_files": so_files,
        "signature_files": signature_files,
        "difficulty_level": difficulty,
        "recommendation": recommendation,
    }


def format_apk_report(report: dict[str, Any]) -> str:
    """输出小白一眼看懂的 30 秒 App 逆向体检报告。"""
    m = report["manifest"]
    lines = [
        "=" * 78,
        f"30 秒 App 逆向静态体检报告 — {report['file_name']}",
        "=" * 78,
        f"  难度与合规评级 : {report['difficulty_level']}",
        f"  包体与归档规模 : {report['file_size_bytes']} 字节 | ZIP 条目 {report['total_zip_entries']} 个 | DEX {report['dex_count']} 个 | SO {report['so_count']} 个",
        f"  包名候选       : {', '.join(m['package_candidates']) or '未检出'}",
        f"  加固/壳指纹    : {', '.join(report['packers_detected']) or '未检出已知商业壳 (未加壳/轻量)'}",
        f"  跨平台框架     : {', '.join(report['frameworks_detected']) or '原生 Android (Java/Kotlin)'}",
        f"  网络/加密 SDK  : {', '.join(report['sdk_hints']) or '未检出常见三方 SDK 关键字'}",
        f"  支持 ABI 架构  : {', '.join(report['abis']) or '纯 Java (无 .so)'}",
        f"  网络安全配置   : networkSecurityConfig={'是' if m['has_network_security_config'] else '否'} | permissions={len(m['permissions'])} 项",
    ]
    if report["dex_files"]:
        dex_summary = ", ".join(f"{d['name']}(v{d['dex_version']})" for d in report["dex_files"][:6])
        lines.append(f"  DEX 列表       : {dex_summary}")
    if report["so_files"]:
        lines.append("\n[Native .so 库 ELF 头部与 JNI 符号体检]")
        for s in report["so_files"][:12]:
            jni_flags = []
            if s["has_jni_onload"]:
                jni_flags.append("JNI_OnLoad")
            if s["has_register_natives"]:
                jni_flags.append("RegisterNatives")
            if s["java_exports"]:
                jni_flags.append(f"Java_*({len(s['java_exports'])})")
            flag_str = ", ".join(jni_flags) if jni_flags else "无明显 JNI 符号"
            lines.append(
                f"  - {s['path']:<36} | {s['bits'] or '?'}bit {s['machine']:<22} | {flag_str}"
            )
            if s["java_exports"]:
                lines.append(f"      导出样例: {', '.join(s['java_exports'][:3])}")
    lines.extend(
        [
            "\n[推荐下一步动作]",
            f"  {report['recommendation']}",
            "=" * 78,
        ]
    )
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# 合成最小合规教学 APK（供 --self-test 与 A1 离线实验复用，零外部二进制落地）
# ---------------------------------------------------------------------------


def _build_minimal_axml(strings: list[str]) -> bytes:
    """构造带合法 RES_STRING_POOL_TYPE (UTF-16LE) 的极简 AXML 二进制头。"""
    offsets: list[int] = []
    blob = bytearray()
    for s in strings:
        offsets.append(len(blob))
        encoded = s.encode("utf-16le")
        blob += struct.pack("<H", len(s)) + encoded + b"\x00\x00"
    while len(blob) % 4 != 0:
        blob += b"\x00"

    sp_hdr_size = 28
    offsets_bytes = b"".join(struct.pack("<I", off) for off in offsets)
    strings_start = sp_hdr_size + len(offsets_bytes)
    sp_chunk_size = strings_start + len(blob)
    sp_chunk = (
        struct.pack("<HHI", 0x0001, sp_hdr_size, sp_chunk_size)
        + struct.pack("<IIIII", len(strings), 0, 0, strings_start, 0)
        + offsets_bytes
        + bytes(blob)
    )
    total_size = 8 + len(sp_chunk)
    return struct.pack("<HHI", 0x0003, 8, total_size) + sp_chunk


def _build_minimal_arm64_elf(symbols: list[str]) -> bytes:
    """构造带真实 64 位 ARM64 ELF 头 (`\\x7fELF`, `EM_AARCH64=183`) 与符号字符串的极简教学 `.so` 字节。"""
    e_ident = b"\x7fELF" + bytes([2, 1, 1, 0]) + (b"\x00" * 8)  # 64-bit, little-endian, EV_CURRENT
    elf_hdr = e_ident + struct.pack("<HHIQQQIHHHHHH", 3, 183, 1, 0, 64, 0, 0, 64, 56, 0, 64, 0, 0)
    sym_table = b"\x00" + b"\x00".join(s.encode("ascii") for s in symbols) + b"\x00"
    return elf_hdr + sym_table


def build_synthetic_apk(dest_path: str | Path) -> Path:
    """在指定路径生成一份 100% 合法结构、极小的纯教学合成 APK（仅用于离线自测/实验）。"""
    out = Path(dest_path)
    axml = _build_minimal_axml(
        [
            "manifest",
            "com.demo.shopapp",
            "com.demo.shopapp.MainActivity",
            "android.permission.INTERNET",
            "networkSecurityConfig",
            "usesCleartextTraffic",
        ]
    )
    dex_payload = b"Lokhttp3/OkHttpClient;\x00Lcom/demo/shopapp/SignUtil;\x00"
    dex_size = 40 + len(dex_payload)
    dex_bytes = b"dex\n035\x00" + (b"\x00" * 24) + struct.pack("<I", dex_size) + b"\x00\x00\x00\x00" + dex_payload
    so_bytes = _build_minimal_arm64_elf(["JNI_OnLoad", "RegisterNatives", "Java_com_demo_Sign_sign"])

    with zipfile.ZipFile(out, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("AndroidManifest.xml", axml)
        zf.writestr("classes.dex", dex_bytes)
        zf.writestr("lib/arm64-v8a/libdemosign.so", so_bytes)
        zf.writestr("META-INF/CERT.RSA", b"DEMO_SIG_PLACEHOLDER")
    return out


def run_self_test() -> None:
    """在临时目录生成合成 APK 并完整验证 AXML / DEX / ELF64 / JNI / SDK 识别（退出零残留）。"""
    with tempfile.TemporaryDirectory(prefix="apk_inspector_test_") as td:
        apk_path = build_synthetic_apk(Path(td) / "synthetic_demo.apk")
        rep = inspect_apk(apk_path)
        text_report = format_apk_report(rep)

    assert rep["dex_count"] == 1 and rep["dex_files"][0]["valid_magic"] is True
    assert rep["dex_files"][0]["dex_version"] == "035"
    assert "com.demo.shopapp" in rep["manifest"]["package_candidates"]
    assert "android.permission.INTERNET" in rep["manifest"]["permissions"]
    assert rep["manifest"]["has_network_security_config"] is True
    assert "OkHttp3" in rep["sdk_hints"]
    assert rep["packers_detected"] == []
    assert rep["so_count"] == 1
    so0 = rep["so_files"][0]
    assert so0["is_valid_elf"] is True and so0["bits"] == 64 and "EM_AARCH64" in so0["machine"]
    assert so0["has_jni_onload"] is True and "Java_com_demo_Sign_sign" in so0["java_exports"]
    assert "30 秒 App 逆向静态体检报告" in text_report

    print("=" * 76)
    print("apk_inspector.py — 纯 Python APK / DEX / ELF 静态体检内置自测")
    print("=" * 76)
    print(f"  [PASS] AXML 字符串池解析 : 包名={rep['manifest']['package_candidates'][0]} | 权限={len(rep['manifest']['permissions'])} | networkSecurityConfig=True")
    print(f"  [PASS] DEX 魔数校验      : classes.dex (v{rep['dex_files'][0]['dex_version']}, valid=True) | SDK={rep['sdk_hints']}")
    print(f"  [PASS] ELF64 + JNI 扫描  : {so0['name']} ({so0['bits']}bit {so0['machine']}) | JNI_OnLoad=True | {so0['java_exports'][0]}")
    print(f"  [PASS] 难度评级与零残留  : {rep['difficulty_level']} | 临时 APK 已自动清理")
    print("=" * 76)
    print("apk_inspector.py 全部 4/4 项静态体检自测通过！")


def main() -> None:
    parser = argparse.ArgumentParser(description="纯 Python APK / DEX / ELF 30 秒静态体检 CLI")
    parser.add_argument("--apk", help="本地 APK 文件路径")
    parser.add_argument("--json", action="store_true", help="输出结构化 JSON 报告")
    parser.add_argument("--self-test", action="store_true", help="生成临时合成 APK 运行全自动自测")
    args = parser.parse_args()

    if args.self_test:
        run_self_test()
        return
    if not args.apk:
        parser.print_help()
        print("\n快速体验内置自测:")
        print("  .venv/Scripts/python.exe 05_android_reverse/toolkit/apk_inspector.py --self-test")
        return

    report = inspect_apk(args.apk)
    if args.json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        print(format_apk_report(report))


if __name__ == "__main__":
    main()
