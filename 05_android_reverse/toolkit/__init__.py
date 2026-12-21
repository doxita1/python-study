"""05_android_reverse.toolkit — 安卓逆向静态体检、AXML/DEX/ELF 深扫、Smali/JNI 与 Frida RPC 工具包。"""

from .apk_inspector import build_synthetic_apk, format_apk_report, inspect_apk
from .axml_manifest_reader import format_manifest_report, inspect_apk_manifest, parse_axml_bytes
from .dex_and_elf_inspector import inspect_dex_bytes, inspect_elf_bytes, read_uleb128
from .frida_rpc_bridge import (
    FridaBridgeError,
    FridaRpcClient,
    LocalMockRpcBridge,
    invoke_http_rpc,
)
from .java_byte_diff import (
    bytes_to_java_signed_list,
    diagnose_android_diff,
    inspect_java_bytes,
    java_signed_bytes_to_bytes,
)
from .mobile_capture_triage import analyze_mobile_capture, format_mobile_handoff
from .smali_and_jni_helper import (
    format_arm64_jni_args,
    java_to_jni,
    jni_to_java,
    parse_method_sig,
)

__all__ = [
    "FridaBridgeError",
    "FridaRpcClient",
    "LocalMockRpcBridge",
    "analyze_mobile_capture",
    "build_synthetic_apk",
    "bytes_to_java_signed_list",
    "diagnose_android_diff",
    "format_apk_report",
    "format_arm64_jni_args",
    "format_manifest_report",
    "format_mobile_handoff",
    "inspect_apk",
    "inspect_apk_manifest",
    "inspect_dex_bytes",
    "inspect_elf_bytes",
    "inspect_java_bytes",
    "invoke_http_rpc",
    "java_signed_bytes_to_bytes",
    "java_to_jni",
    "jni_to_java",
    "parse_axml_bytes",
    "parse_method_sig",
    "read_uleb128",
]
