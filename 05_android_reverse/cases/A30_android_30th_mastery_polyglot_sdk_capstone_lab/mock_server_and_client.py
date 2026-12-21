"""
A30 — 第 30 关大满贯压轴（对应 30 讲安卓逆向课程圆满收官！）：
  APK / AXML / DEX 三联体检 -> 多 App 插件化 SDK (`AppSignerRegistry`) 统一路由（国密 + Kotlin GCM + iOS RPC）
  -> 真实 `01_crawler_starter` 清洗去重导出美化 Excel 四件套 (`openpyxl` 9×6 实测验收)

运行方式（在仓库根目录）：
  1) 默认模式（临时目录全链路验收，退出即清理，仓库 0 残留）：
     .\\.venv\\Scripts\\python.exe 05_android_reverse/cases/A30_android_30th_mastery_polyglot_sdk_capstone_lab/mock_server_and_client.py
  2) 可选保存真实交付包查看 Excel：
     .\\.venv\\Scripts\\python.exe 05_android_reverse/cases/A30_android_30th_mastery_polyglot_sdk_capstone_lab/mock_server_and_client.py --save-dir "$env:TEMP\\a30_mastery_delivery"
"""

from __future__ import annotations

import argparse
import hmac
import json
import struct
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from loguru import logger
from openpyxl import load_workbook

CASE_DIR = Path(__file__).resolve().parent
MODULE_ROOT = CASE_DIR.parents[1]
REPO_ROOT = CASE_DIR.parents[2]
CRAWLER_STARTER_ROOT = REPO_ROOT / "01_crawler_starter"

for extra in (str(CASE_DIR), str(MODULE_ROOT), str(CRAWLER_STARTER_ROOT)):
    if extra not in sys.path:
        sys.path.insert(0, extra)

from app_signer_registry import (  # noqa: E402
    AppSignerRegistry,
    IosRpcSigner,
    gov_sm3_sign,
    gov_sm4_encrypt_b64,
    ios_aes_encrypt_b64,
    ios_cchmac_sign,
    kotlin_gcm_decrypt_b64,
    kotlin_gcm_encrypt_b64,
)
from toolkit.apk_inspector import _build_minimal_arm64_elf, inspect_apk  # noqa: E402
from toolkit.axml_manifest_reader import _build_synthetic_axml, inspect_apk_manifest  # noqa: E402
from toolkit.dex_and_elf_inspector import _build_synthetic_dex035, inspect_dex_bytes  # noqa: E402
from utils.cleaners import (  # noqa: E402
    clean_text,
    extract_date,
    extract_float,
    parse_chinese_sales,
    strip_html_tags,
)
from utils.storage import DataExporter, JsonlCheckpointStorage  # noqa: E402

logger.remove()
logger.add(sys.stderr, level="WARNING")

DIRTY_MULTI_APP_DATA: dict[str, list[dict[str, Any]]] = {
    "gov_guomi": [
        {"item_id": "GOV-001", "source_app": "gov_guomi", "title": "  <span class=g>国密招标</span> 智慧城市传感器批次A\xa0", "price_raw": "¥ 2,480.00元", "sales_raw": "1.2千件", "pub_date": "2026年3月10日"},
        {"item_id": "GOV-002", "source_app": "gov_guomi", "title": "<b>政务采购</b> 加密网关硬件模块", "price_raw": "¥ 5,600.50", "sales_raw": "320件", "pub_date": "2026/03/18"},
        {"item_id": "GOV-003", "source_app": "gov_guomi", "title": "民生水务智能远传水表  DN25", "price_raw": "¥ 198.00元", "sales_raw": "2.4万+件", "pub_date": "2026.03.26"},
    ],
    "kotlin_gcm": [
        {"item_id": "KOT-001", "source_app": "kotlin_gcm", "title": "<em>旗舰款</em> 无线骨传导运动耳机", "price_raw": "¥ 499.00", "sales_raw": "1.6万+人付款", "pub_date": "2026-04-03"},
        {"item_id": "KOT-002", "source_app": "kotlin_gcm", "title": "便携式户外储能电源 1000Wh ", "price_raw": "¥ 1,899.00元", "sales_raw": "4.2千人付款", "pub_date": "2026年4月11日"},
        {"item_id": "KOT-003", "source_app": "kotlin_gcm", "title": "智能体脂健康秤 <i class=t>包邮</i>", "price_raw": "¥ 129.90", "sales_raw": "3万+人付款", "pub_date": "2026/04/19"},
    ],
    "ios_rpc": [
        {"item_id": "IOS-001", "source_app": "ios_rpc", "title": "  <span>iOS专享</span> 磁吸静音散热背夹", "price_raw": "¥ 159.00元", "sales_raw": "8,500+人付款", "pub_date": "2026.04.25"},
        {"item_id": "IOS-002", "source_app": "ios_rpc", "title": "<b>MFi认证</b> 编织快充线 2米", "price_raw": "¥ 68.50", "sales_raw": "5万+人付款", "pub_date": "2026-05-01"},
        {"item_id": "IOS-003", "source_app": "ios_rpc", "title": "超清防窥钢化膜 两片装 ", "price_raw": "¥ 45.00", "sales_raw": "1.9万+人付款", "pub_date": "2026年5月6日"},
    ],
}


def run_preflight_triple_inspection() -> dict[str, Any]:
    """在系统临时目录合成同时包含合法 AXML + DEX 035 + ARM64 ELF64 的 APK，执行三联静态体检。"""
    with tempfile.TemporaryDirectory(prefix="a30_triple_triage_") as tmp_dir:
        apk_path = Path(tmp_dir) / "mastery_target.apk"
        axml_bytes = _build_synthetic_axml()
        dex_bytes = _build_synthetic_dex035()
        so_bytes = _build_minimal_arm64_elf(["JNI_OnLoad", "RegisterNatives", "Java_com_demo_Mastery_sign"])

        with zipfile.ZipFile(apk_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("AndroidManifest.xml", axml_bytes)
            zf.writestr("classes.dex", dex_bytes)
            zf.writestr("lib/arm64-v8a/libmastery.so", so_bytes)

        apk_rep = inspect_apk(apk_path)
        manifest_rep = inspect_apk_manifest(apk_path)
        dex_rep = inspect_dex_bytes(dex_bytes, name="classes.dex")

        assert apk_rep["dex_count"] == 1 and apk_rep["so_count"] == 1 and apk_rep["packers_detected"] == []
        assert manifest_rep["manifest"]["package"] == "com.demo.axmlshop"
        assert "Lcom/demo/SignUtil;" in dex_rep["class_descriptors"]
        return {
            "package": manifest_rep["manifest"]["package"],
            "permissions": len(manifest_rep["permissions"]),
            "dex_classes": len(dex_rep["class_descriptors"]),
            "so_count": apk_rep["so_count"],
        }


class MultiAppRouterHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: Any) -> None:
        return

    def _send_json(self, status: int, body: dict[str, Any]) -> None:
        raw = json.dumps(body, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length", "0"))
        body = json.loads(self.rfile.read(length).decode("utf-8")) if length > 0 else {}
        tenant = self.headers.get("X-App-Tenant", "")
        ts_raw = self.headers.get("X-App-Ts", "")
        try:
            ts = int(ts_raw)
        except ValueError:
            self._send_json(403, {"code": 403, "error": "missing_app_headers"})
            return

        if self.path == "/api/app/gov_guomi/feed":
            if tenant != "gov_guomi":
                self._send_json(403, {"code": 403, "error": "cross_app_mismatch"})
                return
            params = dict(body.get("params") or {})
            sign = self.headers.get("X-App-Sign", "")
            if not hmac.compare_digest(gov_sm3_sign(self.path, params, ts), sign):
                self._send_json(403, {"code": 403, "error": "invalid_gov_sm3"})
                return
            self._send_json(200, {"code": 200, "enc_data": gov_sm4_encrypt_b64({"items": DIRTY_MULTI_APP_DATA["gov_guomi"]})})
            return

        if self.path == "/api/app/kotlin_gcm/feed":
            if tenant != "kotlin_gcm":
                self._send_json(403, {"code": 403, "error": "cross_app_mismatch"})
                return
            iv_b64 = self.headers.get("X-Gcm-Iv", "")
            aad = f"kotlin_gcm|{self.path}|{ts}".encode("utf-8")
            try:
                _ = kotlin_gcm_decrypt_b64(str(body.get("enc_req", "")), iv_b64, aad)
            except Exception:
                self._send_json(403, {"code": 403, "error": "invalid_kotlin_gcm"})
                return
            enc_resp, resp_iv = kotlin_gcm_encrypt_b64({"items": DIRTY_MULTI_APP_DATA["kotlin_gcm"]}, aad)
            self._send_json(200, {"code": 200, "enc_data": enc_resp, "iv": resp_iv})
            return

        if self.path == "/api/app/ios_rpc/feed":
            if tenant != "ios_rpc":
                self._send_json(403, {"code": 403, "error": "cross_app_mismatch"})
                return
            params = dict(body.get("params") or {})
            sign = self.headers.get("X-App-Sign", "")
            if not hmac.compare_digest(ios_cchmac_sign(self.path, params, ts), sign):
                self._send_json(403, {"code": 403, "error": "invalid_ios_rpc_sign"})
                return
            self._send_json(200, {"code": 200, "enc_data": ios_aes_encrypt_b64({"items": DIRTY_MULTI_APP_DATA["ios_rpc"]})})
            return

        self._send_json(404, {"code": 404, "error": "not_found"})


def post_json(
    opener: urllib.request.OpenerDirector,
    url: str,
    payload: dict[str, Any],
    headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, Any]]:
    raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=raw,
        headers={"Content-Type": "application/json; charset=utf-8", **(headers or {})},
        method="POST",
    )
    try:
        with opener.open(req, timeout=5) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read().decode("utf-8"))


def run_mastery_capstone(out_dir: Path, keep_files: bool) -> None:
    # Stage 1: APK + AXML + DEX 三联静态体检
    triage = run_preflight_triple_inspection()

    server = ThreadingHTTPServer(("127.0.0.1", 0), MultiAppRouterHandler)
    port = server.server_address[1]
    threading.Thread(target=server.serve_forever, daemon=True).start()
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    base_url = f"http://127.0.0.1:{port}"

    try:
        # Stage 2: 负向验证（无签名 -> 403；跨 App 错配 gov_guomi 签名打 kotlin_gcm -> 403）
        st_unsigned, _ = post_json(opener, f"{base_url}/api/app/gov_guomi/feed", {"params": {"page": 1}})
        assert st_unsigned == 403

        task_name = "a30_30th_mastery_polyglot"
        storage = JsonlCheckpointStorage(task_name, output_dir=out_dir)
        ios_plugin_ref: IosRpcSigner | None = None
        st_cross = 0

        # Stage 3: 统一 AppSignerRegistry.session() 调度 3 套异构 App 协议
        with AppSignerRegistry.session() as sdk:
            ios_plugin_ref = sdk.get("ios_rpc")  # type: ignore[assignment]
            ts = int(time.time())

            gov_hdrs, gov_body, _ = sdk.sign_request("gov_guomi", "/api/app/gov_guomi/feed", {"page": 1}, ts)
            st_cross, cross_body = post_json(opener, f"{base_url}/api/app/kotlin_gcm/feed", gov_body, headers=gov_hdrs)
            assert st_cross == 403 and cross_body["error"] == "cross_app_mismatch"

            for app_name in ("gov_guomi", "kotlin_gcm", "ios_rpc"):
                path = f"/api/app/{app_name}/feed"
                req_params = {"page": 1, "remark": None} if app_name == "kotlin_gcm" else {"page": 1}
                hdrs, body, ctx = sdk.sign_request(app_name, path, req_params, ts)
                st, resp_json = post_json(opener, base_url + path, body, headers=hdrs)
                assert st == 200, f"{app_name} 请求失败: {st} {resp_json}"
                plain = sdk.decrypt_response(app_name, resp_json, ctx)
                for raw in plain["items"]:
                    item_id = clean_text(raw["item_id"])
                    storage.save_item(
                        {
                            "item_id": item_id,
                            "source_app": clean_text(raw["source_app"]),
                            "title": strip_html_tags(raw["title"]),
                            "price_cny": extract_float(raw["price_raw"]),
                            "sales_num": parse_chinese_sales(raw["sales_raw"]),
                            "pub_date": extract_date(raw["pub_date"]),
                        },
                        unique_key=item_id,
                    )

        assert ios_plugin_ref is not None and ios_plugin_ref.is_bridge_running is False and ios_plugin_ref.rpc_calls == 1

        # Stage 4: 真实复用 01_crawler_starter DataExporter 导出 .xlsx / .csv / .json / 质量报告并实测 9×6
        all_items = storage.load_all_items()
        assert len(all_items) == 9
        column_rename = {
            "item_id": "商品编号",
            "source_app": "来源App插件",
            "title": "清洗后标题",
            "price_cny": "单价(元)",
            "sales_num": "销量(数值)",
            "pub_date": "发布日期",
        }
        csv_path, xlsx_path, report_path = DataExporter.export(
            items=all_items,
            task_name=task_name,
            output_dir=out_dir,
            dedup_subset=["item_id"],
            column_rename=column_rename,
            text_columns=["item_id"],
            failed_count=storage.count_failures(),
        )
        json_path = out_dir / f"{task_name}_交付数据.json"
        json_path.write_text(json.dumps(all_items, ensure_ascii=False, indent=2), encoding="utf-8")

        wb = load_workbook(xlsx_path)
        try:
            ws = wb.active
            headers = [cell.value for cell in ws[1]]
            rows = list(ws.iter_rows(min_row=2, values_only=True))
        finally:
            wb.close()

        assert len(rows) == 9 and len(headers) == 6
        first = dict(zip(headers, rows[0]))
        assert "<span" not in str(first["清洗后标题"]) and first["单价(元)"] == 2480.0 and first["销量(数值)"] == 1200

        print("========== [A30 第30关大满贯收官 | 30-LAB POLYGLOT SDK CAPSTONE CERTIFICATE] PASS ==========")
        print(
            f"  Stage 1 三联体检 : APK/AXML/DEX 全通 | pkg={triage['package']} | "
            f"perms={triage['permissions']} | dex_classes={triage['dex_classes']} | so={triage['so_count']}"
        )
        print(f"  Stage 2 安全隔离 : 无签名 -> HTTP {st_unsigned} | 跨 App 错配 (gov_guomi->kotlin_gcm) -> HTTP {st_cross}")
        print(
            f"  Stage 3 插件调度 : gov_guomi(SM3+SM4) + kotlin_gcm(AES-256-GCM) + ios_rpc(LocalMockRpcBridge) = "
            f"共 {len(rows)} 条 | RPC回收={not ios_plugin_ref.is_bridge_running}"
        )
        mode_note = f"保留至 {out_dir.name}" if keep_files else "临时目录验收完毕已自动清理 (仓库 0 残留)"
        print(f"  Stage 4 商业交付 : openpyxl 实测 {xlsx_path.name} ({len(rows)}行×{len(headers)}列) | {mode_note}")
    finally:
        server.shutdown()
        server.server_close()


def main() -> None:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")

    parser = argparse.ArgumentParser(description="A30 第 30 关多 App 插件化 SDK 与商业 Excel 交付大满贯")
    parser.add_argument(
        "--save-dir",
        type=str,
        default=None,
        help="可选：保存真实生成的 .xlsx/.csv/.json/质量报告到指定目录（默认用系统临时目录并自动清理）",
    )
    args = parser.parse_args()

    if args.save_dir:
        out_dir = Path(args.save_dir).resolve()
        out_dir.mkdir(parents=True, exist_ok=True)
        run_mastery_capstone(out_dir, keep_files=True)
    else:
        with tempfile.TemporaryDirectory(prefix="a30_mastery_delivery_") as tmp_dir:
            run_mastery_capstone(Path(tmp_dir), keep_files=False)


if __name__ == "__main__":
    main()
