"""
零外部依赖纯 Python Android 二进制 AndroidManifest.xml (AXML) 解析器 CLI（axml_manifest_reader.py）

功能（无需安装 APKTool / aapt2，1 秒直接还原二进制 AXML 标签与类型属性）：
  1. 完整解析 Android 二进制 XML 块树结构：
     - `RES_XML_TYPE` (0x0003) 根容器
     - `RES_STRING_POOL_TYPE` (0x0001) 字符串池（同时支持 UTF-16LE 与 UTF-8 两种编码标志！）
     - `RES_XML_START_ELEMENT_TYPE` (0x0102) 元素标签与类型属性（`TYPE_STRING` / `TYPE_INT_DEC` / `TYPE_INT_HEX` / `TYPE_INT_BOOLEAN` / `TYPE_REFERENCE`）
  2. 结构化提取：
     - `<manifest package="..." versionName="..." versionCode="...">`
     - `<uses-sdk minSdkVersion="..." targetSdkVersion="...">`
     - `<uses-permission android:name="...">`
     - `<application name="..." debuggable="..." usesCleartextTraffic="..." networkSecurityConfig="...">`
     - `<activity>` / `<service>` / `<receiver>` / `<provider>` 列表及 `exported` 导出标志！
  3. 支持 `--apk <file.apk>`、`--axml <AndroidManifest.xml>`、`--json`、`--self-test`！

用法示例：
  .venv/Scripts/python.exe 05_android_reverse/toolkit/axml_manifest_reader.py --self-test
  .venv/Scripts/python.exe 05_android_reverse/toolkit/axml_manifest_reader.py --apk target.apk
  .venv/Scripts/python.exe 05_android_reverse/toolkit/axml_manifest_reader.py --apk target.apk --json

Python 导入调用：
  from toolkit.axml_manifest_reader import parse_axml_bytes, inspect_apk_manifest
"""

from __future__ import annotations

import argparse
import json
import struct
import tempfile
import zipfile
from pathlib import Path
from typing import Any

RES_STRING_POOL_TYPE = 0x0001
RES_XML_TYPE = 0x0003
RES_XML_START_NAMESPACE_TYPE = 0x0100
RES_XML_END_NAMESPACE_TYPE = 0x0101
RES_XML_START_ELEMENT_TYPE = 0x0102
RES_XML_END_ELEMENT_TYPE = 0x0103
RES_XML_RESOURCE_MAP_TYPE = 0x0180

TYPE_NULL = 0x00
TYPE_REFERENCE = 0x01
TYPE_STRING = 0x03
TYPE_INT_DEC = 0x10
TYPE_INT_HEX = 0x11
TYPE_INT_BOOLEAN = 0x12


def _parse_string_pool(data: bytes, chunk_off: int, hdr_size: int) -> list[str]:
    """解析 RES_STRING_POOL_TYPE (0x0001) 块，同时支持 UTF-8 (flag 0x100) 与 UTF-16LE。"""
    str_count, _style_count, flags, strings_start, _styles_start = struct.unpack_from("<IIIII", data, chunk_off + 8)
    is_utf8 = bool(flags & 0x00000100)
    offsets_base = chunk_off + hdr_size
    data_base = chunk_off + strings_start

    strings: list[str] = []
    for i in range(min(str_count, 50000)):
        off_pos = offsets_base + i * 4
        if off_pos + 4 > len(data):
            break
        rel_off = struct.unpack_from("<I", data, off_pos)[0]
        pos = data_base + rel_off
        if pos >= len(data):
            strings.append("")
            continue
        if is_utf8:
            c_len = data[pos]
            pos += 2 if (c_len & 0x80) else 1
            if pos >= len(data):
                strings.append("")
                continue
            b_len = data[pos]
            if (b_len & 0x80) and pos + 1 < len(data):
                b_len = ((b_len & 0x7F) << 8) | data[pos + 1]
                pos += 2
            else:
                pos += 1
            strings.append(data[pos : pos + b_len].decode("utf-8", errors="replace"))
        else:
            if pos + 2 > len(data):
                strings.append("")
                continue
            u16_len = struct.unpack_from("<H", data, pos)[0]
            pos += 2
            if (u16_len & 0x8000) and pos + 2 <= len(data):
                u16_len = ((u16_len & 0x7FFF) << 16) | struct.unpack_from("<H", data, pos)[0]
                pos += 2
            strings.append(data[pos : pos + u16_len * 2].decode("utf-16le", errors="replace"))
    return strings


def _decode_attr_value(val_type: int, val_data: int, raw_val_idx: int, pool: list[str]) -> Any:
    if val_type == TYPE_STRING:
        if 0 <= val_data < len(pool):
            return pool[val_data]
        if 0 <= raw_val_idx < len(pool):
            return pool[raw_val_idx]
        return ""
    if val_type == TYPE_INT_BOOLEAN:
        return val_data != 0
    if val_type == TYPE_INT_DEC:
        return struct.unpack("<i", struct.pack("<I", val_data))[0]
    if val_type == TYPE_INT_HEX:
        return f"0x{val_data:x}"
    if val_type == TYPE_REFERENCE:
        return f"@0x{val_data:08x}"
    if 0 <= raw_val_idx < len(pool):
        return pool[raw_val_idx]
    return f"0x{val_data:x}"


def parse_axml_bytes(data: bytes) -> dict[str, Any]:
    """
    解析 Android 二进制 `AndroidManifest.xml` (AXML) 字节流，返回结构化 Manifest 字典。
    """
    if len(data) < 16:
        raise ValueError("AXML 数据过短（< 16 字节）。")
    root_type, root_hdr_size, root_size = struct.unpack_from("<HHI", data, 0)
    if root_type != RES_XML_TYPE:
        raise ValueError(f"不是有效的 Android 二进制 AXML 文件（预期 0x0003，收到 0x{root_type:04x}）。")

    end_limit = min(len(data), root_size) if root_size >= root_hdr_size else len(data)
    pos = root_hdr_size
    string_pool: list[str] = []
    elements: list[dict[str, Any]] = []

    while pos + 8 <= end_limit:
        chunk_type, hdr_size, chunk_size = struct.unpack_from("<HHI", data, pos)
        if chunk_size < 8 or pos + chunk_size > len(data):
            break

        if chunk_type == RES_STRING_POOL_TYPE and hdr_size >= 28:
            string_pool = _parse_string_pool(data, pos, hdr_size)
        elif chunk_type == RES_XML_START_ELEMENT_TYPE and pos + hdr_size + 20 <= len(data):
            ns_idx, name_idx, attr_start, attr_size, attr_count, _id_i, _cls_i, _sty_i = struct.unpack_from(
                "<iiHHHHHH", data, pos + hdr_size
            )
            tag_name = string_pool[name_idx] if 0 <= name_idx < len(string_pool) else f"<tag#{name_idx}>"
            attrs: dict[str, Any] = {}
            attrs_base = pos + hdr_size + attr_start
            step = attr_size if attr_size >= 20 else 20
            for i in range(min(attr_count, 256)):
                a_pos = attrs_base + i * step
                if a_pos + 20 > pos + chunk_size:
                    break
                _a_ns, a_name_idx, raw_val_idx, _val_sz, _res0, val_type, val_data = struct.unpack_from(
                    "<iiiHBBI", data, a_pos
                )
                a_name = string_pool[a_name_idx] if 0 <= a_name_idx < len(string_pool) else f"attr_{a_name_idx}"
                attrs[a_name] = _decode_attr_value(val_type, val_data, raw_val_idx, string_pool)
            elements.append({"tag": tag_name, "attrs": attrs})

        pos += chunk_size

    # 结构化汇总 Manifest 关键字段
    manifest_info: dict[str, Any] = {"package": "", "versionName": "", "versionCode": None}
    uses_sdk: dict[str, Any] = {"minSdkVersion": None, "targetSdkVersion": None}
    application_info: dict[str, Any] = {
        "name": "",
        "debuggable": False,
        "usesCleartextTraffic": None,
        "networkSecurityConfig": None,
        "allowBackup": None,
    }
    permissions: list[str] = []
    activities: list[dict[str, Any]] = []
    services: list[dict[str, Any]] = []
    receivers: list[dict[str, Any]] = []
    providers: list[dict[str, Any]] = []

    for el in elements:
        tag = el["tag"]
        a = el["attrs"]
        if tag == "manifest":
            manifest_info["package"] = str(a.get("package", ""))
            manifest_info["versionName"] = str(a.get("versionName", ""))
            manifest_info["versionCode"] = a.get("versionCode")
        elif tag == "uses-sdk":
            uses_sdk["minSdkVersion"] = a.get("minSdkVersion")
            uses_sdk["targetSdkVersion"] = a.get("targetSdkVersion")
        elif tag == "uses-permission":
            pname = a.get("name")
            if pname and str(pname) not in permissions:
                permissions.append(str(pname))
        elif tag == "application":
            application_info["name"] = str(a.get("name", ""))
            application_info["debuggable"] = bool(a.get("debuggable", False))
            if "usesCleartextTraffic" in a:
                application_info["usesCleartextTraffic"] = bool(a["usesCleartextTraffic"])
            if "networkSecurityConfig" in a:
                application_info["networkSecurityConfig"] = a["networkSecurityConfig"]
            if "allowBackup" in a:
                application_info["allowBackup"] = bool(a["allowBackup"])
        elif tag in ("activity", "activity-alias"):
            activities.append({"name": str(a.get("name", "")), "exported": a.get("exported")})
        elif tag == "service":
            services.append({"name": str(a.get("name", "")), "exported": a.get("exported")})
        elif tag == "receiver":
            receivers.append({"name": str(a.get("name", "")), "exported": a.get("exported")})
        elif tag == "provider":
            providers.append({"name": str(a.get("name", "")), "exported": a.get("exported")})

    exported_count = sum(
        1 for group in (activities, services, receivers, providers) for item in group if item.get("exported") is True
    )
    return {
        "string_pool_size": len(string_pool),
        "element_count": len(elements),
        "manifest": manifest_info,
        "uses_sdk": uses_sdk,
        "application": application_info,
        "permissions": permissions,
        "activities": activities,
        "services": services,
        "receivers": receivers,
        "providers": providers,
        "security_summary": {
            "debuggable": application_info["debuggable"],
            "has_network_security_config": application_info["networkSecurityConfig"] is not None,
            "uses_cleartext_traffic": application_info["usesCleartextTraffic"],
            "exported_components_count": exported_count,
        },
    }


def inspect_apk_manifest(apk_path: str | Path) -> dict[str, Any]:
    """从 APK 归档中读取 `AndroidManifest.xml` 并解析为结构化字典。"""
    p = Path(apk_path)
    if not p.exists():
        raise FileNotFoundError(f"未找到 APK 文件: {p}")
    with zipfile.ZipFile(p, "r") as zf:
        if "AndroidManifest.xml" not in zf.namelist():
            raise ValueError(f"APK 中缺少 AndroidManifest.xml: {p.name}")
        axml_bytes = zf.read("AndroidManifest.xml")
    res = parse_axml_bytes(axml_bytes)
    res["apk_file"] = p.name
    return res


def format_manifest_report(report: dict[str, Any]) -> str:
    m = report["manifest"]
    sdk = report["uses_sdk"]
    app = report["application"]
    sec = report["security_summary"]
    lines = [
        "=" * 78,
        f"AndroidManifest.xml (AXML) 深度解析报告 — {m['package'] or '<unknown>'}",
        "=" * 78,
        f"  包名与版本   : {m['package']} | versionName={m['versionName'] or '-'} | versionCode={m['versionCode']}",
        f"  SDK 目标版本 : minSdk={sdk['minSdkVersion']} | targetSdk={sdk['targetSdkVersion']}",
        f"  Application  : {app['name'] or '<default>'} | debuggable={app['debuggable']} | cleartext={app['usesCleartextTraffic']} | netSecCfg={app['networkSecurityConfig']}",
        f"  组件统计     : Activity={len(report['activities'])} | Service={len(report['services'])} | Receiver={len(report['receivers'])} | Provider={len(report['providers'])} (明确 exported=true: {sec['exported_components_count']})",
        f"  权限清单 ({len(report['permissions'])}) : {', '.join(report['permissions'][:8])}{'...' if len(report['permissions']) > 8 else ''}",
        "=" * 78,
    ]
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# 合成合规教学二进制 AXML（供 --self-test 端到端验证）
# ---------------------------------------------------------------------------


def _build_synthetic_axml() -> bytes:
    """构造带真实 UTF-16LE StringPool + Start/End Element + Typed Attributes 的标准二进制 AXML。"""
    pool = [
        "http://schemas.android.com/apk/res/android",  # 0
        "manifest",  # 1
        "package",  # 2
        "com.demo.axmlshop",  # 3
        "versionName",  # 4
        "3.2.1",  # 5
        "versionCode",  # 6
        "uses-sdk",  # 7
        "minSdkVersion",  # 8
        "targetSdkVersion",  # 9
        "uses-permission",  # 10
        "name",  # 11
        "android.permission.INTERNET",  # 12
        "android.permission.ACCESS_NETWORK_STATE",  # 13
        "application",  # 14
        "com.demo.axmlshop.ShopApplication",  # 15
        "debuggable",  # 16
        "usesCleartextTraffic",  # 17
        "networkSecurityConfig",  # 18
        "activity",  # 19
        "com.demo.axmlshop.MainActivity",  # 20
        "exported",  # 21
        "service",  # 22
        "com.demo.axmlshop.SyncService",  # 23
        "receiver",  # 24
        "com.demo.axmlshop.PushReceiver",  # 25
    ]
    idx = {s: i for i, s in enumerate(pool)}

    # 1. String Pool Chunk (UTF-16LE)
    offsets: list[int] = []
    blob = bytearray()
    for s in pool:
        offsets.append(len(blob))
        blob += struct.pack("<H", len(s)) + s.encode("utf-16le") + b"\x00\x00"
    while len(blob) % 4 != 0:
        blob += b"\x00"
    sp_hdr_size = 28
    offsets_bytes = b"".join(struct.pack("<I", o) for o in offsets)
    strings_start = sp_hdr_size + len(offsets_bytes)
    sp_chunk = (
        struct.pack("<HHI", RES_STRING_POOL_TYPE, sp_hdr_size, strings_start + len(blob))
        + struct.pack("<IIIII", len(pool), 0, 0, strings_start, 0)
        + offsets_bytes
        + bytes(blob)
    )

    def _attr(ns: int, name_s: str, val_type: int, val_data: int, raw_str_idx: int = -1) -> bytes:
        return struct.pack("<iiiHBBI", ns, idx[name_s], raw_str_idx, 8, 0, val_type, val_data)

    def _start_elem(tag: str, attrs: list[bytes]) -> bytes:
        hdr_size = 16
        body = struct.pack("<iiHHHHHH", -1, idx[tag], 20, 20, len(attrs), 0, 0, 0) + b"".join(attrs)
        return struct.pack("<HHIII", RES_XML_START_ELEMENT_TYPE, hdr_size, hdr_size + len(body), 1, 0xFFFFFFFF) + body

    def _end_elem(tag: str) -> bytes:
        return struct.pack("<HHIIIii", RES_XML_END_ELEMENT_TYPE, 16, 24, 1, 0xFFFFFFFF, -1, idx[tag])

    chunks = [
        sp_chunk,
        _start_elem(
            "manifest",
            [
                _attr(-1, "package", TYPE_STRING, idx["com.demo.axmlshop"], idx["com.demo.axmlshop"]),
                _attr(0, "versionName", TYPE_STRING, idx["3.2.1"], idx["3.2.1"]),
                _attr(0, "versionCode", TYPE_INT_DEC, 30201),
            ],
        ),
        _start_elem(
            "uses-sdk",
            [
                _attr(0, "minSdkVersion", TYPE_INT_DEC, 23),
                _attr(0, "targetSdkVersion", TYPE_INT_DEC, 34),
            ],
        ),
        _end_elem("uses-sdk"),
        _start_elem(
            "uses-permission",
            [_attr(0, "name", TYPE_STRING, idx["android.permission.INTERNET"], idx["android.permission.INTERNET"])],
        ),
        _end_elem("uses-permission"),
        _start_elem(
            "uses-permission",
            [
                _attr(
                    0,
                    "name",
                    TYPE_STRING,
                    idx["android.permission.ACCESS_NETWORK_STATE"],
                    idx["android.permission.ACCESS_NETWORK_STATE"],
                )
            ],
        ),
        _end_elem("uses-permission"),
        _start_elem(
            "application",
            [
                _attr(
                    0,
                    "name",
                    TYPE_STRING,
                    idx["com.demo.axmlshop.ShopApplication"],
                    idx["com.demo.axmlshop.ShopApplication"],
                ),
                _attr(0, "debuggable", TYPE_INT_BOOLEAN, 1),
                _attr(0, "usesCleartextTraffic", TYPE_INT_BOOLEAN, 0),
                _attr(0, "networkSecurityConfig", TYPE_REFERENCE, 0x7F100001),
            ],
        ),
        _start_elem(
            "activity",
            [
                _attr(0, "name", TYPE_STRING, idx["com.demo.axmlshop.MainActivity"], idx["com.demo.axmlshop.MainActivity"]),
                _attr(0, "exported", TYPE_INT_BOOLEAN, 1),
            ],
        ),
        _end_elem("activity"),
        _start_elem(
            "service",
            [
                _attr(0, "name", TYPE_STRING, idx["com.demo.axmlshop.SyncService"], idx["com.demo.axmlshop.SyncService"]),
                _attr(0, "exported", TYPE_INT_BOOLEAN, 0),
            ],
        ),
        _end_elem("service"),
        _start_elem(
            "receiver",
            [
                _attr(0, "name", TYPE_STRING, idx["com.demo.axmlshop.PushReceiver"], idx["com.demo.axmlshop.PushReceiver"]),
                _attr(0, "exported", TYPE_INT_BOOLEAN, 1),
            ],
        ),
        _end_elem("receiver"),
        _end_elem("application"),
        _end_elem("manifest"),
    ]
    payload = b"".join(chunks)
    return struct.pack("<HHI", RES_XML_TYPE, 8, 8 + len(payload)) + payload


def run_self_test() -> None:
    """动态构造合法二进制 AXML 并封装进临时 APK 验证全字段解析（退出零残留）。"""
    axml_bytes = _build_synthetic_axml()
    direct = parse_axml_bytes(axml_bytes)

    with tempfile.TemporaryDirectory(prefix="axml_reader_test_") as td:
        apk_path = Path(td) / "axml_demo.apk"
        with zipfile.ZipFile(apk_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("AndroidManifest.xml", axml_bytes)
        from_apk = inspect_apk_manifest(apk_path)

    for res in (direct, from_apk):
        assert res["manifest"]["package"] == "com.demo.axmlshop"
        assert res["manifest"]["versionName"] == "3.2.1"
        assert res["manifest"]["versionCode"] == 30201
        assert res["uses_sdk"]["minSdkVersion"] == 23 and res["uses_sdk"]["targetSdkVersion"] == 34
        assert res["application"]["debuggable"] is True
        assert res["application"]["usesCleartextTraffic"] is False
        assert res["application"]["networkSecurityConfig"] == "@0x7f100001"
        assert set(res["permissions"]) == {
            "android.permission.INTERNET",
            "android.permission.ACCESS_NETWORK_STATE",
        }
        assert len(res["activities"]) == 1 and res["activities"][0]["exported"] is True
        assert len(res["services"]) == 1 and res["services"][0]["exported"] is False
        assert len(res["receivers"]) == 1 and res["receivers"][0]["exported"] is True
        assert res["security_summary"]["exported_components_count"] == 2

    print("=" * 78)
    print("axml_manifest_reader.py — 纯 Python 二进制 AXML 解析器内置自测")
    print("=" * 78)
    print(f"  [PASS] Manifest 元数据  : {from_apk['manifest']['package']} v{from_apk['manifest']['versionName']} ({from_apk['manifest']['versionCode']})")
    print(f"  [PASS] SDK 与安全属性   : min={from_apk['uses_sdk']['minSdkVersion']} target={from_apk['uses_sdk']['targetSdkVersion']} | debuggable=True | netSecCfg=@0x7f100001")
    print(f"  [PASS] 权限与组件解析   : perms={len(from_apk['permissions'])} | activity=1 service=1 receiver=1 (exported=2)")
    print("  [PASS] 临时 APK 清理    : 仓库 0 二进制文件残留")
    print("=" * 78)
    print("axml_manifest_reader.py 全部 4/4 项二进制 AXML 解析自测通过！")


def main() -> None:
    parser = argparse.ArgumentParser(description="纯 Python 二进制 AndroidManifest.xml (AXML) 解析器 CLI")
    parser.add_argument("--apk", help="APK 文件路径（自动提取并解析内部 AndroidManifest.xml）")
    parser.add_argument("--axml", help="二进制 AndroidManifest.xml 文件路径")
    parser.add_argument("--json", action="store_true", help="以 JSON 格式输出")
    parser.add_argument("--self-test", action="store_true", help="运行合成二进制 AXML + 临时 APK 全自动自测")
    args = parser.parse_args()

    if args.self_test:
        run_self_test()
        return
    if args.apk:
        rep = inspect_apk_manifest(args.apk)
    elif args.axml:
        rep = parse_axml_bytes(Path(args.axml).read_bytes())
    else:
        parser.print_help()
        return

    print(json.dumps(rep, ensure_ascii=False, indent=2) if args.json else format_manifest_report(rep))


if __name__ == "__main__":
    main()
