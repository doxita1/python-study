"""
零外部依赖纯 Python 二进制 DEX & ELF64 深度结构解析器 CLI（dex_and_elf_inspector.py）

功能（不依赖 JADX / readelf / objdump，直接按官方二进制规范拆解 DEX 与 ELF64）：
  1. DEX 深度解析 (`inspect_dex_bytes`)：
     - 解析 112 字节 Dalvik DEX 头部（`dex\\n035\\x00`..`040`、`file_size`、`string_ids`、`type_ids`、`class_defs`）；
     - 内置 `read_uleb128()` 解码真实 MUTF-8/UTF-8 字符串池，还原 `type_ids` 与 `class_defs` 类名列表 (`Lcom/demo/...;`)；
     - 自动扫描加密、网络、动态加载与 JNI 敏感字符串线索（`okhttp3` / `AES/CBC` / `SecretKeySpec` / `X-Sign` / `RegisterNatives`）。
  2. ELF64 / ELF32 深度解析 (`inspect_elf_bytes`)：
     - 解析 ELF 头（`\\x7fELF`、32/64 位、端序、`e_machine`）并遍历真实 Section Header Table（`e_shoff` / `e_shnum` / `e_shstrndx`）；
     - 还原全部节区名称（`.shstrtab` / `.dynstr` / `.dynsym` / `.strtab` / `.symtab` / `.rodata`）；
     - 精确解析 `.dynsym` 与 `.symtab` 符号表，列出真实导出符号（自动标注 `JNI_OnLoad` / `RegisterNatives` / `Java_*`）！
  3. 支持 `--dex`、`--elf`、`--apk`（一次深扫 APK 内全部 `classes*.dex` 与 `lib/*/*.so`）、`--json`、`--self-test`！

用法示例：
  .venv/Scripts/python.exe 05_android_reverse/toolkit/dex_and_elf_inspector.py --self-test
  .venv/Scripts/python.exe 05_android_reverse/toolkit/dex_and_elf_inspector.py --dex classes.dex
  .venv/Scripts/python.exe 05_android_reverse/toolkit/dex_and_elf_inspector.py --elf libsign.so
  .venv/Scripts/python.exe 05_android_reverse/toolkit/dex_and_elf_inspector.py --apk target.apk --json

Python 导入调用：
  from toolkit.dex_and_elf_inspector import inspect_dex_bytes, inspect_elf_bytes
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

DEX_SUSPECT_KEYWORDS = (
    "okhttp3",
    "retrofit2",
    "AES/CBC",
    "AES/GCM",
    "AES/ECB",
    "RSA/",
    "SecretKeySpec",
    "IvParameterSpec",
    "HmacSHA256",
    "MessageDigest",
    "SM2",
    "SM3",
    "SM4",
    "X-Sign",
    "X-App-Sign",
    "RegisterNatives",
    "JNI_OnLoad",
    "DexClassLoader",
    "JavascriptInterface",
    "Base64",
)

ELF_MACHINE_MAP: dict[int, str] = {
    3: "EM_386",
    40: "EM_ARM",
    62: "EM_X86_64",
    183: "EM_AARCH64",
}

ELF_CRYPTO_HINTS = (
    "AES",
    "SHA256",
    "MD5",
    "HMAC",
    "SM2",
    "SM3",
    "SM4",
    "RSA",
    "JNI_OnLoad",
    "RegisterNatives",
)

ASCII_TOKEN_RE = re.compile(rb"[A-Za-z0-9_./:-]{4,96}")


# ---------------------------------------------------------------------------
# 1. DEX 二进制解析（ULEB128 + String Pool + Type IDs + Class Defs）
# ---------------------------------------------------------------------------


def read_uleb128(data: bytes, offset: int) -> tuple[int, int]:
    """按 Dalvik DEX 规范读取无符号 LEB128 整数，返回 (value, next_offset)。"""
    result = 0
    shift = 0
    pos = offset
    for _ in range(5):
        if pos >= len(data):
            raise ValueError(f"ULEB128 读取越界 (offset={pos})")
        byte = data[pos]
        pos += 1
        result |= (byte & 0x7F) << shift
        if not (byte & 0x80):
            return result, pos
        shift += 7
    raise ValueError(f"ULEB128 超过 5 字节上限 (offset={offset})")


def _encode_uleb128(value: int) -> bytes:
    out = bytearray()
    v = value
    while True:
        b = v & 0x7F
        v >>= 7
        if v:
            out.append(b | 0x80)
        else:
            out.append(b)
            break
    return bytes(out)


def inspect_dex_bytes(data: bytes, name: str = "classes.dex", *, max_strings: int = 50000) -> dict[str, Any]:
    """
    解析真实 Dalvik DEX 二进制字节流，提取头部字段、ULEB128 字符串池、类名列表与疑似加密/网络线索。
    """
    if len(data) < 112 or data[:4] != b"dex\n" or data[7:8] != b"\x00":
        raise ValueError("不是有效的 Dalvik DEX 文件（缺少 `dex\\n03x\\x00` 魔数或长度 < 112 字节）。")

    dex_version = data[4:7].decode("ascii", errors="replace")
    file_size, header_size, endian_tag = struct.unpack_from("<III", data, 32)
    (
        string_ids_size,
        string_ids_off,
        type_ids_size,
        type_ids_off,
        proto_ids_size,
        proto_ids_off,
        field_ids_size,
        field_ids_off,
        method_ids_size,
        method_ids_off,
        class_defs_size,
        class_defs_off,
    ) = struct.unpack_from("<12I", data, 56)

    # 1. 解码字符串池（string_ids -> string_data_item [uleb128 utf16_len + MUTF-8 + \x00]）
    strings: list[str] = []
    str_limit = min(string_ids_size, max_strings)
    for i in range(str_limit):
        id_pos = string_ids_off + i * 4
        if id_pos + 4 > len(data):
            break
        str_data_off = struct.unpack_from("<I", data, id_pos)[0]
        if str_data_off >= len(data):
            strings.append("")
            continue
        try:
            _utf16_len, text_start = read_uleb128(data, str_data_off)
            nul_pos = data.find(b"\x00", text_start)
            raw_s = data[text_start : nul_pos if nul_pos != -1 else len(data)]
            strings.append(raw_s.decode("utf-8", errors="replace"))
        except Exception:
            strings.append("")

    # 2. 解析 type_ids（每个 4 字节索引到 string_ids）
    type_descriptors: list[str] = []
    for i in range(min(type_ids_size, 50000)):
        pos = type_ids_off + i * 4
        if pos + 4 > len(data):
            break
        str_idx = struct.unpack_from("<I", data, pos)[0]
        type_descriptors.append(strings[str_idx] if str_idx < len(strings) else f"<str#{str_idx}>")

    # 3. 解析 class_defs（每项 32 字节，首个 uint32 为 class_idx -> type_ids）
    class_descriptors: list[str] = []
    for i in range(min(class_defs_size, 50000)):
        pos = class_defs_off + i * 32
        if pos + 32 > len(data):
            break
        class_idx = struct.unpack_from("<I", data, pos)[0]
        if class_idx < len(type_descriptors):
            class_descriptors.append(type_descriptors[class_idx])

    # 4. 检索疑似加密/网络/JNI 字符串命中
    suspect_hits: dict[str, list[str]] = {}
    for s in strings:
        if not s or len(s) > 160:
            continue
        for kw in DEX_SUSPECT_KEYWORDS:
            if kw.lower() in s.lower():
                bucket = suspect_hits.setdefault(kw, [])
                if len(bucket) < 5 and s not in bucket:
                    bucket.append(s)

    return {
        "name": name,
        "dex_version": dex_version,
        "actual_size": len(data),
        "declared_file_size": file_size,
        "header_size": header_size,
        "endian_ok": endian_tag == 0x12345678,
        "counts": {
            "string_ids": string_ids_size,
            "type_ids": type_ids_size,
            "proto_ids": proto_ids_size,
            "field_ids": field_ids_size,
            "method_ids": method_ids_size,
            "class_defs": class_defs_size,
        },
        "strings_decoded": len(strings),
        "sample_strings": strings[:15],
        "class_descriptors": class_descriptors[:50],
        "suspect_hits": suspect_hits,
    }


# ---------------------------------------------------------------------------
# 2. ELF64 / ELF32 深度解析（Section Header Table + .dynsym / .symtab）
# ---------------------------------------------------------------------------


def _read_cstr(buf: bytes, offset: int) -> str:
    if offset < 0 or offset >= len(buf):
        return ""
    end = buf.find(b"\x00", offset)
    raw = buf[offset : end if end != -1 else len(buf)]
    return raw.decode("utf-8", errors="replace")


def inspect_elf_bytes(data: bytes, name: str = "libtarget.so") -> dict[str, Any]:
    """
    解析真实 ELF64 / ELF32 二进制头部、Section Header Table 与 `.dynsym` / `.symtab` 导出符号表。
    """
    if len(data) < 52 or data[:4] != b"\x7fELF":
        raise ValueError("不是有效的 ELF 文件（缺少 `\\x7fELF` 魔数或头部不完整）。")

    ei_class = data[4]  # 1=ELF32, 2=ELF64
    ei_data = data[5]  # 1=LE, 2=BE
    if ei_class not in (1, 2) or ei_data not in (1, 2):
        raise ValueError(f"不支持的 ELF class/endian: class={ei_class}, data={ei_data}")

    bits = 64 if ei_class == 2 else 32
    endian_prefix = "<" if ei_data == 1 else ">"
    endian_name = "little" if ei_data == 1 else "big"

    if bits == 64:
        if len(data) < 64:
            raise ValueError("ELF64 头部不足 64 字节。")
        e_type, e_machine, _e_ver, _e_entry, _e_phoff, e_shoff, _e_flags, _e_ehsize, _e_phentsize, _e_phnum, e_shentsize, e_shnum, e_shstrndx = struct.unpack_from(
            f"{endian_prefix}HHIQQQIHHHHHH", data, 16
        )
    else:
        e_type, e_machine, _e_ver, _e_entry, _e_phoff, e_shoff, _e_flags, _e_ehsize, _e_phentsize, _e_phnum, e_shentsize, e_shnum, e_shstrndx = struct.unpack_from(
            f"{endian_prefix}HHIIIIIHHHHHH", data, 16
        )

    # 1. 读取全部 Section Headers
    raw_sections: list[dict[str, Any]] = []
    if e_shoff > 0 and e_shnum > 0 and e_shentsize >= (64 if bits == 64 else 40):
        for i in range(min(e_shnum, 256)):
            off = e_shoff + i * e_shentsize
            if off + (64 if bits == 64 else 40) > len(data):
                break
            if bits == 64:
                sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size, sh_link, sh_info, _align, sh_entsize = struct.unpack_from(
                    f"{endian_prefix}IIQQQQIIQQ", data, off
                )
            else:
                sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size, sh_link, sh_info, _align, sh_entsize = struct.unpack_from(
                    f"{endian_prefix}IIIIIIIIII", data, off
                )
            raw_sections.append(
                {
                    "index": i,
                    "name_off": sh_name,
                    "name": "",
                    "type": sh_type,
                    "flags": sh_flags,
                    "addr": sh_addr,
                    "offset": sh_offset,
                    "size": sh_size,
                    "link": sh_link,
                    "info": sh_info,
                    "entsize": sh_entsize,
                }
            )

    # 2. 通过 .shstrtab 还原节区名称
    if 0 <= e_shstrndx < len(raw_sections):
        shstr = raw_sections[e_shstrndx]
        shstr_bytes = data[shstr["offset"] : shstr["offset"] + shstr["size"]]
        for sec in raw_sections:
            sec["name"] = _read_cstr(shstr_bytes, sec["name_off"])

    # 3. 遍历 .dynsym (sh_type=11) 与 .symtab (sh_type=2) 提取导出符号
    symbols: list[dict[str, Any]] = []
    seen_sym_names: set[str] = set()
    for sec in raw_sections:
        if sec["type"] not in (2, 11):
            continue
        link_idx = sec["link"]
        if not (0 <= link_idx < len(raw_sections)):
            continue
        strtab_sec = raw_sections[link_idx]
        strtab = data[strtab_sec["offset"] : strtab_sec["offset"] + strtab_sec["size"]]
        ent_size = sec["entsize"] or (24 if bits == 64 else 16)
        if ent_size < (24 if bits == 64 else 16):
            continue
        count = min(sec["size"] // ent_size, 5000)
        for j in range(count):
            pos = sec["offset"] + j * ent_size
            if pos + ent_size > len(data):
                break
            if bits == 64:
                st_name, st_info, _other, st_shndx, st_value, st_size = struct.unpack_from(
                    f"{endian_prefix}IBBHQQ", data, pos
                )
            else:
                st_name, st_value, st_size, st_info, _other, st_shndx = struct.unpack_from(
                    f"{endian_prefix}IIIBBH", data, pos
                )
            sym_name = _read_cstr(strtab, st_name)
            if sym_name and sym_name not in seen_sym_names:
                seen_sym_names.add(sym_name)
                symbols.append(
                    {
                        "name": sym_name,
                        "section": sec["name"] or f"sec#{sec['index']}",
                        "value": f"0x{st_value:x}",
                        "size": st_size,
                        "shndx": st_shndx,
                        "bind": st_info >> 4,
                    }
                )

    # 4. 提取 .dynstr / .strtab / .rodata 字符串线索
    crypto_strings: list[str] = []
    for sec in raw_sections:
        if sec["name"] in (".rodata", ".dynstr", ".strtab"):
            blob = data[sec["offset"] : sec["offset"] + min(sec["size"], 262144)]
            for m in ASCII_TOKEN_RE.finditer(blob):
                tok = m.group(0).decode("ascii", errors="ignore")
                if any(h.lower() in tok.lower() for h in ELF_CRYPTO_HINTS) and tok not in crypto_strings:
                    crypto_strings.append(tok)
                    if len(crypto_strings) >= 25:
                        break

    sym_names = [s["name"] for s in symbols]
    java_exports = [n for n in sym_names if n.startswith("Java_")]

    return {
        "name": name,
        "size": len(data),
        "bits": bits,
        "endian": endian_name,
        "e_type": e_type,
        "machine": ELF_MACHINE_MAP.get(e_machine, f"EM_{e_machine}"),
        "section_count": len(raw_sections),
        "section_names": [s["name"] for s in raw_sections if s["name"]],
        "symbol_count": len(symbols),
        "symbols": symbols[:50],
        "has_jni_onload": "JNI_OnLoad" in seen_sym_names,
        "has_register_natives": any("RegisterNatives" in n for n in sym_names) or any(
            "RegisterNatives" in s for s in crypto_strings
        ),
        "java_exports": java_exports[:25],
        "crypto_string_hints": crypto_strings,
    }


# ---------------------------------------------------------------------------
# 3. 合成教学用真实二进制 DEX 035 与 ELF64 AArch64（专供 --self-test）
# ---------------------------------------------------------------------------


def _build_synthetic_dex035() -> bytes:
    """构造完全符合 Dalvik DEX 035 二进制格式（含 ULEB128 字符串池、type_ids、class_defs）的测试字节。"""
    raw_strings = sorted(
        [
            "AES/CBC/PKCS5Padding",
            "Lcom/demo/SignUtil;",
            "Ljava/lang/Object;",
            "Lokhttp3/OkHttpClient;",
            "RegisterNatives",
            "SecretKeySpec",
            "X-Sign",
        ]
    )
    n_str = len(raw_strings)
    type_names = ["Lcom/demo/SignUtil;", "Ljava/lang/Object;", "Lokhttp3/OkHttpClient;"]
    n_type = len(type_names)

    header_size = 112
    string_ids_off = header_size
    type_ids_off = string_ids_off + n_str * 4
    class_defs_off = type_ids_off + n_type * 4
    str_data_base = class_defs_off + 32  # 1 个 class_def (32 bytes)

    str_offsets: list[int] = []
    str_blob = bytearray()
    for s in raw_strings:
        str_offsets.append(str_data_base + len(str_blob))
        enc = s.encode("utf-8")
        str_blob += _encode_uleb128(len(s)) + enc + b"\x00"

    file_size = str_data_base + len(str_blob)
    header = bytearray(header_size)
    header[0:8] = b"dex\n035\x00"
    struct.pack_into("<III", header, 32, file_size, header_size, 0x12345678)
    struct.pack_into(
        "<12I",
        header,
        56,
        n_str,
        string_ids_off,
        n_type,
        type_ids_off,
        0,
        0,
        0,
        0,
        0,
        0,
        1,
        class_defs_off,
    )

    str_ids_bytes = b"".join(struct.pack("<I", off) for off in str_offsets)
    type_ids_bytes = b"".join(struct.pack("<I", raw_strings.index(tn)) for tn in type_names)
    # 1 个 class_def: class_idx=0 (Lcom/demo/SignUtil;), superclass_idx=1 (Ljava/lang/Object;)
    class_def_bytes = struct.pack("<8I", 0, 1, 1, 0, 0xFFFFFFFF, 0, 0, 0)
    return bytes(header) + str_ids_bytes + type_ids_bytes + class_def_bytes + bytes(str_blob)


def _build_synthetic_elf64_arm64() -> bytes:
    """构造带真实 Section Header Table (.shstrtab/.dynstr/.dynsym/.rodata) 的 64 位 ARM64 ELF 测试字节。"""
    shstrtab = b"\x00.shstrtab\x00.dynstr\x00.dynsym\x00.rodata\x00"
    dynstr = b"\x00JNI_OnLoad\x00Java_com_demo_Native_sign\x00RegisterNatives\x00"
    rodata = b"AES-128-CBC\x00HMAC-SHA256\x00"

    off_jni = dynstr.index(b"JNI_OnLoad")
    off_java = dynstr.index(b"Java_com_demo_Native_sign")
    off_reg = dynstr.index(b"RegisterNatives")

    # 4 个 Elf64_Sym（首项为 NULL 符号，后 3 项为真实符号）
    dynsym = b"".join(
        [
            struct.pack("<IBBHQQ", 0, 0, 0, 0, 0, 0),
            struct.pack("<IBBHQQ", off_jni, 0x12, 0, 1, 0x1040, 48),
            struct.pack("<IBBHQQ", off_java, 0x12, 0, 1, 0x1100, 96),
            struct.pack("<IBBHQQ", off_reg, 0x12, 0, 0, 0, 0),
        ]
    )

    # 布局：[64B ELF Header][shstrtab][dynstr][dynsym][rodata][5 * 64B Section Headers]
    off_shstrtab = 64
    off_dynstr = off_shstrtab + len(shstrtab)
    off_dynsym = off_dynstr + len(dynstr)
    off_rodata = off_dynsym + len(dynsym)
    e_shoff = off_rodata + len(rodata)

    e_ident = b"\x7fELF" + bytes([2, 1, 1, 0]) + (b"\x00" * 8)
    elf_hdr = e_ident + struct.pack("<HHIQQQIHHHHHH", 3, 183, 1, 0, 0, e_shoff, 0, 64, 56, 0, 64, 5, 1)

    def _shdr(name_off: int, sh_type: int, offset: int, size: int, link: int = 0, entsize: int = 0) -> bytes:
        return struct.pack("<IIQQQQIIQQ", name_off, sh_type, 0, 0, offset, size, link, 0, 1, entsize)

    sec_headers = b"".join(
        [
            _shdr(0, 0, 0, 0),  # 0: NULL
            _shdr(shstrtab.index(b".shstrtab"), 3, off_shstrtab, len(shstrtab)),  # 1: .shstrtab
            _shdr(shstrtab.index(b".dynstr"), 3, off_dynstr, len(dynstr)),  # 2: .dynstr
            _shdr(shstrtab.index(b".dynsym"), 11, off_dynsym, len(dynsym), link=2, entsize=24),  # 3: .dynsym
            _shdr(shstrtab.index(b".rodata"), 1, off_rodata, len(rodata)),  # 4: .rodata
        ]
    )
    return elf_hdr + shstrtab + dynstr + dynsym + rodata + sec_headers


def run_self_test() -> None:
    """动态构造真实二进制 DEX 035 与 ELF64 ARM64 文件并验证全部解析断言（临时目录自动清理）。"""
    with tempfile.TemporaryDirectory(prefix="dex_elf_test_") as td:
        dex_path = Path(td) / "classes.dex"
        elf_path = Path(td) / "libdemosign.so"
        dex_path.write_bytes(_build_synthetic_dex035())
        elf_path.write_bytes(_build_synthetic_elf64_arm64())

        dex_res = inspect_dex_bytes(dex_path.read_bytes(), dex_path.name)
        elf_res = inspect_elf_bytes(elf_path.read_bytes(), elf_path.name)

    assert dex_res["dex_version"] == "035" and dex_res["endian_ok"] is True
    assert dex_res["counts"]["string_ids"] == 7 and dex_res["strings_decoded"] == 7
    assert "Lcom/demo/SignUtil;" in dex_res["class_descriptors"]
    assert "okhttp3" in dex_res["suspect_hits"] and "AES/CBC" in dex_res["suspect_hits"]
    assert "SecretKeySpec" in dex_res["suspect_hits"] and "X-Sign" in dex_res["suspect_hits"]

    assert elf_res["bits"] == 64 and elf_res["endian"] == "little" and elf_res["machine"] == "EM_AARCH64"
    assert set([".shstrtab", ".dynstr", ".dynsym", ".rodata"]).issubset(set(elf_res["section_names"]))
    assert elf_res["has_jni_onload"] is True and elf_res["has_register_natives"] is True
    assert "Java_com_demo_Native_sign" in elf_res["java_exports"]
    assert any("AES" in s for s in elf_res["crypto_string_hints"])

    print("=" * 78)
    print("dex_and_elf_inspector.py — 纯 Python 二进制 DEX & ELF64 深度解析内置自测")
    print("=" * 78)
    print(f"  [PASS] DEX 035 解析  : strings={dex_res['strings_decoded']} | classes={dex_res['class_descriptors']} | hits={sorted(dex_res['suspect_hits'].keys())}")
    print(f"  [PASS] ELF64 节区解析: {elf_res['bits']}bit {elf_res['machine']} | sections={elf_res['section_names']}")
    print(f"  [PASS] ELF64 符号表  : JNI_OnLoad=True | RegisterNatives=True | exports={elf_res['java_exports']}")
    print("  [PASS] 临时目录清理  : 仓库 0 二进制文件残留")
    print("=" * 78)
    print("dex_and_elf_inspector.py 全部 4/4 项深度解析自测通过！")


def main() -> None:
    parser = argparse.ArgumentParser(description="纯 Python 二进制 DEX & ELF64 深度结构解析器 CLI")
    parser.add_argument("--dex", help="待解析的 classes.dex 路径")
    parser.add_argument("--elf", help="待解析的 .so (ELF64/ELF32) 路径")
    parser.add_argument("--apk", help="直接深扫整个 APK 内的全部 DEX 与 SO")
    parser.add_argument("--json", action="store_true", help="输出结构化 JSON")
    parser.add_argument("--self-test", action="store_true", help="运行合成 DEX 035 + ELF64 ARM64 全自动自测")
    args = parser.parse_args()

    if args.self_test:
        run_self_test()
        return

    out: dict[str, Any] = {}
    if args.dex:
        p = Path(args.dex)
        out["dex"] = inspect_dex_bytes(p.read_bytes(), p.name)
    if args.elf:
        p = Path(args.elf)
        out["elf"] = inspect_elf_bytes(p.read_bytes(), p.name)
    if args.apk:
        p = Path(args.apk)
        dex_list, elf_list = [], []
        with zipfile.ZipFile(p, "r") as zf:
            for item in zf.namelist():
                low = item.lower()
                if re.match(r"^classes\d*\.dex$", low):
                    dex_list.append(inspect_dex_bytes(zf.read(item), item))
                elif low.startswith("lib/") and low.endswith(".so"):
                    try:
                        elf_list.append(inspect_elf_bytes(zf.read(item), item))
                    except ValueError:
                        pass
        out["apk"] = {"file": p.name, "dex": dex_list, "elf": elf_list}

    if not out:
        parser.print_help()
        return

    print(json.dumps(out, ensure_ascii=False, indent=2) if args.json else json.dumps(out, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
