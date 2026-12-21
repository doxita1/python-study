"""
A28 教学组件：Unity IL2CPP global-metadata.dat 文件头只读格式解析器（严格合规教育用途）。

合规声明：
本模块仅用于学习公开的二进制文件格式结构（魔数 0xFAB11BAF 与版本号读取）和公开排行榜网络协议解析，
严禁用于任何游戏外挂、内存修改、DRM 绕过或反作弊对抗行为！
"""

from __future__ import annotations

import struct

IL2CPP_METADATA_SANITY = 0xFAB11BAF


def build_synthetic_metadata_bytes(version: int = 29, symbols: list[str] | None = None) -> bytes:
    """构造一个仅用于教学测试的最小合法 global-metadata.dat 二进制样本。"""
    names = symbols or [
        "PublicLeaderboardClient",
        "FetchSeasonRankings",
        "ComputeFrameHmac",
    ]
    string_blob = b"\x00".join(s.encode("utf-8") for s in names) + b"\x00"
    header_size = 24  # sanity(4) + version(4) + lit_off(4) + lit_sz(4) + str_off(4) + str_sz(4)
    header = struct.pack(
        "<Ii4I",
        IL2CPP_METADATA_SANITY,
        version,
        header_size,
        0,
        header_size,
        len(string_blob),
    )
    return header + string_blob


def parse_il2cpp_metadata_header(raw_bytes: bytes) -> dict[str, object]:
    """只读解析 Unity IL2CPP global-metadata.dat 的前 24 字节文件头与字符串区预览。"""
    if len(raw_bytes) < 24:
        raise ValueError("Metadata file too short (< 24 bytes)")

    sanity, version, lit_off, lit_sz, str_off, str_sz = struct.unpack_from("<Ii4I", raw_bytes, 0)
    if sanity != IL2CPP_METADATA_SANITY:
        raise ValueError(f"Invalid IL2CPP metadata sanity magic: 0x{sanity:08X} (expected 0xFAB11BAF)")

    symbols_preview: list[str] = []
    if str_sz > 0 and str_off + str_sz <= len(raw_bytes):
        chunk = raw_bytes[str_off : str_off + str_sz]
        symbols_preview = [s.decode("utf-8", errors="ignore") for s in chunk.split(b"\x00") if s][:10]

    return {
        "valid_sanity": True,
        "sanity_hex": f"0x{sanity:08X}",
        "version": version,
        "string_literal_offset": lit_off,
        "string_literal_size": lit_sz,
        "string_offset": str_off,
        "string_size": str_sz,
        "symbols_preview": symbols_preview,
    }


def _self_test() -> None:
    sample = build_synthetic_metadata_bytes(version=29)
    parsed = parse_il2cpp_metadata_header(sample)
    assert parsed["valid_sanity"] is True and parsed["sanity_hex"] == "0xFAB11BAF" and parsed["version"] == 29
    assert "PublicLeaderboardClient" in parsed["symbols_preview"]

    bad_trapped = False
    try:
        parse_il2cpp_metadata_header(b"\x00" * 24)
    except ValueError:
        bad_trapped = True
    assert bad_trapped

    print("[A28 metadata_header_parser Self-Test] PASS")
    print(f"  IL2CPP magic={parsed['sanity_hex']} | version={parsed['version']} | symbols={len(parsed['symbols_preview'])} | bad_magic_trapped={bad_trapped}")


if __name__ == "__main__":
    _self_test()
