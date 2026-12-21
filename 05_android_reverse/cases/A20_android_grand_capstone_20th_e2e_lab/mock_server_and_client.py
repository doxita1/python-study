"""
A20 — 第 20 关安卓逆向毕业大满贯全栈压轴：
  APK/AXML 静态体检 -> `/api/device/init` 动态密钥协商 -> LocalMockRpcBridge RPC 签名服务
  -> 4 页 AES-256-GCM 游标翻页 -> `01_crawler_starter` 清洗去重导出真实 Excel/CSV/JSON 交付件

运行方式（在仓库根目录）：
  1) 默认模式（所有临时 APK 与交付件均写入系统临时目录并由 openpyxl 真实读回验收，退出后自动销毁，仓库 0 残留）：
     .\\.venv\\Scripts\\python.exe 05_android_reverse/cases/A20_android_grand_capstone_20th_e2e_lab/mock_server_and_client.py
  2) 可选保留交付物模式（亲自打开生成的 12×6 美化 Excel 查看）：
     .\\.venv\\Scripts\\python.exe 05_android_reverse/cases/A20_android_grand_capstone_20th_e2e_lab/mock_server_and_client.py --save-dir "$env:TEMP\\a20_graduation_delivery"
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import json
import secrets
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from Crypto.Cipher import AES
from loguru import logger
from openpyxl import load_workbook

CASE_DIR = Path(__file__).resolve().parent
MODULE_ROOT = CASE_DIR.parents[1]
REPO_ROOT = CASE_DIR.parents[2]
CRAWLER_STARTER_ROOT = REPO_ROOT / "01_crawler_starter"

for extra in (str(MODULE_ROOT), str(CRAWLER_STARTER_ROOT)):
    if extra not in sys.path:
        sys.path.insert(0, extra)

from toolkit.apk_inspector import build_synthetic_apk, inspect_apk  # noqa: E402
from toolkit.frida_rpc_bridge import LocalMockRpcBridge, invoke_http_rpc  # noqa: E402
from utils.cleaners import (  # noqa: E402
    clean_text,
    extract_date,
    extract_float,
    parse_chinese_sales,
    strip_html_tags,
)
from utils.storage import DataExporter, JsonlCheckpointStorage  # noqa: E402

# 静默 01_crawler_starter 内部 INFO 日志，保持毕业验收证书输出清爽
logger.remove()
logger.add(sys.stderr, level="WARNING")

# 4 页游标链（共 16 条含 HTML/脏价格/中文销量/跨页重复的原始商品记录 -> 去重清洗后精确为 12 条唯一记录）
CURSOR_PAGES: dict[str, tuple[str, list[dict[str, Any]]]] = {
    "START": (
        "CUR_P2_9F1A",
        [
            {"item_id": "CAP-001", "title": "  <span class=top>热销</span> 工业级红外测温枪 PRO\xa0", "price_raw": "¥ 328.50元", "sales_raw": "1.8万+人付款", "pub_date": "2026年3月1日", "city": " 广东 深圳\u3000"},
            {"item_id": "CAP-002", "title": "<b>高精度</b> 激光水平仪 12线绿光 ", "price_raw": "¥ 469.00", "sales_raw": "5.2千人付款", "pub_date": "2026/03/09", "city": "浙江 杭州"},
            {"item_id": "CAP-003", "title": "便携式数显扭力扳手  专业版", "price_raw": "¥ 1,099.00元", "sales_raw": "960人收货", "pub_date": "2026.03.14", "city": "江苏 苏州"},
            {"item_id": "CAP-004", "title": "<em>防爆</em> 智能气体检测仪", "price_raw": "¥ 680.80", "sales_raw": "2,400+人付款", "pub_date": "2026-03-20", "city": "上海"},
        ],
    ),
    "CUR_P2_9F1A": (
        "CUR_P3_4C7B",
        [
            {"item_id": "CAP-004", "title": "<em>防爆</em> 智能气体检测仪", "price_raw": "¥ 680.80", "sales_raw": "2,400+人付款", "pub_date": "2026-03-20", "city": "上海"},
            {"item_id": "CAP-005", "title": "蓝牙热敏物流面单打印机 ", "price_raw": "¥ 299.00元", "sales_raw": "3.1万+人付款", "pub_date": "2026年3月25日", "city": "福建 厦门"},
            {"item_id": "CAP-006", "title": "双通道手持示波表  100MHz", "price_raw": "¥ 759.50", "sales_raw": "1.1千人付款", "pub_date": "2026/04/02", "city": "北京"},
            {"item_id": "CAP-007", "title": " 工业级千兆 PoE 导轨交换机 <i class=t>现货</i>", "price_raw": "¥ 420.00", "sales_raw": "880人付款", "pub_date": "2026.04.07", "city": "四川 成都"},
        ],
    ),
    "CUR_P3_4C7B": (
        "CUR_P4_8E2D",
        [
            {"item_id": "CAP-007", "title": " 工业级千兆 PoE 导轨交换机 <i class=t>现货</i>", "price_raw": "¥ 420.00", "sales_raw": "880人付款", "pub_date": "2026.04.07", "city": "四川 成都"},
            {"item_id": "CAP-008", "title": "<b>静音</b> 无油空气压缩机 24L", "price_raw": "¥ 889.00元", "sales_raw": "4,300+人付款", "pub_date": "2026-04-12", "city": "山东 青岛"},
            {"item_id": "CAP-009", "title": "不锈钢电子防潮柜  80L", "price_raw": "¥ 548.00", "sales_raw": "2万+人付款", "pub_date": "2026年4月18日", "city": "浙江 宁波"},
            {"item_id": "CAP-010", "title": "全自动真空封口机 商用版", "price_raw": "¥ 1,250.00", "sales_raw": "730人付款", "pub_date": "2026/04/24", "city": "广东 广州"},
        ],
    ),
    "CUR_P4_8E2D": (
        "END",
        [
            {"item_id": "CAP-009", "title": "不锈钢电子防潮柜  80L", "price_raw": "¥ 548.00", "sales_raw": "2万+人付款", "pub_date": "2026年4月18日", "city": "浙江 宁波"},
            {"item_id": "CAP-010", "title": "全自动真空封口机 商用版", "price_raw": "¥ 1,250.00", "sales_raw": "730人付款", "pub_date": "2026/04/24", "city": "广东 广州"},
            {"item_id": "CAP-011", "title": "<span>精选</span> 超声波清洗机 6L", "price_raw": "¥ 385.50元", "sales_raw": "6.5千人付款", "pub_date": "2026.05.01", "city": "湖北 武汉"},
            {"item_id": "CAP-012", "title": "高精度电子分析天平 0.001g", "price_raw": "¥ 615.00", "sales_raw": "1.4万+人付款", "pub_date": "2026-05-06", "city": "江苏 南京"},
        ],
    ),
}


def capstone_native_sign(device_id: str, cursor: str, ts: int, rpc_salt: str) -> str:
    msg = f"dev={device_id}|cur={cursor}|ts={ts}|salt={rpc_salt}".encode("utf-8")
    return "cap20_" + hmac.new(rpc_salt.encode("utf-8"), msg, hashlib.sha256).hexdigest()[:32]


def aes_gcm_encrypt_java_style(obj: dict[str, Any], key32: bytes, aad: bytes) -> tuple[str, str]:
    """对齐 Java `AES/GCM/NoPadding`：输出 Base64(ciphertext || tag16) 与 Base64(iv12)。"""
    iv12 = secrets.token_bytes(12)
    cipher = AES.new(key32, AES.MODE_GCM, nonce=iv12)
    cipher.update(aad)
    raw = json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    ct, tag = cipher.encrypt_and_digest(raw)
    return base64.b64encode(ct + tag).decode("ascii"), base64.b64encode(iv12).decode("ascii")


def aes_gcm_decrypt_java_style(enc_b64: str, iv_b64: str, key32: bytes, aad: bytes) -> dict[str, Any]:
    raw = base64.b64decode(enc_b64.encode("ascii"))
    if len(raw) <= 16:
        raise ValueError("GCM 密文长度不足 16 字节 AuthTag")
    ct, tag = raw[:-16], raw[-16:]
    iv12 = base64.b64decode(iv_b64.encode("ascii"))
    cipher = AES.new(key32, AES.MODE_GCM, nonce=iv12)
    cipher.update(aad)
    plain = cipher.decrypt_and_verify(ct, tag)
    return json.loads(plain.decode("utf-8"))


class CapstoneAppServer(ThreadingHTTPServer):
    def __init__(self, addr: tuple[str, int], handler_cls: type[BaseHTTPRequestHandler]) -> None:
        super().__init__(addr, handler_cls)
        self.sessions: dict[str, dict[str, Any]] = {}


class CapstoneApiHandler(BaseHTTPRequestHandler):
    server: CapstoneAppServer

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
        if self.path != "/api/device/init":
            self._send_json(404, {"code": 404, "error": "not_found"})
            return
        device_id = "dev_" + secrets.token_hex(6)
        gcm_key = secrets.token_bytes(32)
        rpc_salt = "salt_" + secrets.token_hex(8)
        self.server.sessions[device_id] = {"gcm_key": gcm_key, "rpc_salt": rpc_salt}
        self._send_json(
            200,
            {
                "code": 200,
                "device_id": device_id,
                "gcm_key_b64": base64.b64encode(gcm_key).decode("ascii"),
                "rpc_salt": rpc_salt,
            },
        )

    def do_GET(self) -> None:
        parsed = urllib.parse.urlparse(self.path)
        if parsed.path != "/api/capstone/feed":
            self._send_json(404, {"code": 404, "error": "not_found"})
            return

        qs = urllib.parse.parse_qs(parsed.query)
        cursor = qs.get("cursor", ["START"])[0]
        device_id = self.headers.get("X-Device-Id", "")
        ts_raw = self.headers.get("X-Cap-Ts", "")
        sign = self.headers.get("X-Cap-Sign", "")

        sess = self.server.sessions.get(device_id)
        if sess is None:
            self._send_json(403, {"code": 403, "error": "device_not_initialized"})
            return

        try:
            ts = int(ts_raw)
        except ValueError:
            self._send_json(403, {"code": 403, "error": "missing_ts"})
            return

        expected = capstone_native_sign(device_id, cursor, ts, sess["rpc_salt"])
        if not sign or not hmac.compare_digest(expected, sign):
            self._send_json(403, {"code": 403, "error": "invalid_capstone_sign"})
            return

        if cursor not in CURSOR_PAGES:
            self._send_json(400, {"code": 400, "error": "invalid_cursor"})
            return

        next_cursor, items = CURSOR_PAGES[cursor]
        aad = f"{device_id}|{cursor}".encode("utf-8")
        enc_b64, iv_b64 = aes_gcm_encrypt_java_style(
            {"cursor": cursor, "next_cursor": next_cursor, "items": items},
            sess["gcm_key"],
            aad,
        )
        self._send_json(200, {"code": 200, "enc_data": enc_b64, "iv": iv_b64})


def http_json(
    opener: urllib.request.OpenerDirector,
    url: str,
    *,
    method: str = "GET",
    payload: dict[str, Any] | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, Any]]:
    data = json.dumps(payload, ensure_ascii=False).encode("utf-8") if payload is not None else None
    req_hdrs = dict(headers or {})
    if data is not None:
        req_hdrs.setdefault("Content-Type", "application/json; charset=utf-8")
    req = urllib.request.Request(url, data=data, headers=req_hdrs, method=method)
    try:
        with opener.open(req, timeout=5) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read().decode("utf-8"))


def execute_capstone(out_dir: Path, keep_files: bool) -> None:
    # Stage 1: APK/AXML 静态体检（在独立临时目录合成 APK，不向仓库落盘二进制）
    with tempfile.TemporaryDirectory(prefix="a20_apk_triage_") as apk_tmp:
        apk_path = build_synthetic_apk(Path(apk_tmp) / "capstone_target.apk")
        apk_report = inspect_apk(apk_path)
        assert apk_report["dex_count"] == 1 and apk_report["so_count"] == 1
        assert apk_report["packers_detected"] == [] and "OkHttp3" in apk_report["sdk_hints"]

    server = CapstoneAppServer(("127.0.0.1", 0), CapstoneApiHandler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    api_base = f"http://127.0.0.1:{server.server_address[1]}"

    rpc_calls = {"count": 0}

    def _rpc_capstone_sign(params: dict[str, Any]) -> dict[str, Any]:
        rpc_calls["count"] += 1
        return {
            "sign": capstone_native_sign(
                str(params["device_id"]),
                str(params["cursor"]),
                int(params["ts"]),
                str(params["rpc_salt"]),
            )
        }

    try:
        # Stage 2: 未初始化设备直连 -> HTTP 403 -> POST /api/device/init 协商动态会话密钥
        st_uninit, body_uninit = http_json(opener, f"{api_base}/api/capstone/feed?cursor=START")
        assert st_uninit == 403 and body_uninit["error"] == "device_not_initialized"

        st_init, init_body = http_json(opener, f"{api_base}/api/device/init", method="POST", payload={"brand": "PixelDemo"})
        assert st_init == 200
        device_id = init_body["device_id"]
        gcm_key = base64.b64decode(init_body["gcm_key_b64"])
        rpc_salt = init_body["rpc_salt"]

        # Stage 3 & 4: LocalMockRpcBridge 签发 + 4 页 AES-256-GCM 游标翻页（含 GCM Tag 篡改校验）
        task_name = "a20_android_grand_capstone"
        storage = JsonlCheckpointStorage(task_name, output_dir=out_dir)
        raw_count = 0
        pages_crawled = 0
        gcm_tamper_blocked = False

        with LocalMockRpcBridge({"capstone_sign": _rpc_capstone_sign}) as bridge:
            cursor = "START"
            while cursor != "END":
                ts = int(time.time())
                rpc_res = invoke_http_rpc(
                    bridge.base_url,
                    "capstone_sign",
                    {"device_id": device_id, "cursor": cursor, "ts": ts, "rpc_salt": rpc_salt},
                )
                assert rpc_res["ok"] is True
                sign_val = rpc_res["result"]["sign"]

                st_page, page_body = http_json(
                    opener,
                    f"{api_base}/api/capstone/feed?cursor={urllib.parse.quote(cursor)}",
                    headers={"X-Device-Id": device_id, "X-Cap-Ts": str(ts), "X-Cap-Sign": sign_val},
                )
                assert st_page == 200
                aad = f"{device_id}|{cursor}".encode("utf-8")

                # 在第 1 页额外验证 AES-GCM 尾部 AuthTag 篡改必抛 ValueError
                if not gcm_tamper_blocked:
                    bad_raw = bytearray(base64.b64decode(page_body["enc_data"]))
                    bad_raw[-1] ^= 0xFF
                    try:
                        aes_gcm_decrypt_java_style(base64.b64encode(bytes(bad_raw)).decode("ascii"), page_body["iv"], gcm_key, aad)
                        raise AssertionError("篡改 GCM AuthTag 未触发校验异常")
                    except ValueError:
                        gcm_tamper_blocked = True

                plain = aes_gcm_decrypt_java_style(page_body["enc_data"], page_body["iv"], gcm_key, aad)
                pages_crawled += 1
                for raw in plain["items"]:
                    raw_count += 1
                    item_id = clean_text(raw.get("item_id"))
                    if storage.is_seen(item_id):
                        continue
                    storage.save_item(
                        {
                            "item_id": item_id,
                            "title": strip_html_tags(raw.get("title")),
                            "price_cny": extract_float(raw.get("price_raw")),
                            "sales_num": parse_chinese_sales(raw.get("sales_raw")),
                            "pub_date": extract_date(raw.get("pub_date")),
                            "city": clean_text(raw.get("city")),
                        },
                        unique_key=item_id,
                    )
                cursor = str(plain["next_cursor"])

        assert pages_crawled == 4 and rpc_calls["count"] == 4 and gcm_tamper_blocked is True
        all_items = storage.load_all_items()
        assert raw_count == 16 and len(all_items) == 12

        # Stage 5: 复用 01_crawler_starter DataExporter 导出 .xlsx / .csv / .json / 质量报告并用 openpyxl 读回验收
        column_rename = {
            "item_id": "商品编号",
            "title": "清洗后标题",
            "price_cny": "单价(元)",
            "sales_num": "销量(数值)",
            "pub_date": "发布日期",
            "city": "发货地",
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

        assert len(rows) == 12 and len(headers) == 6
        first_row = dict(zip(headers, rows[0]))
        assert "<span" not in str(first_row["清洗后标题"])
        assert first_row["单价(元)"] == 328.5 and first_row["销量(数值)"] == 18000 and first_row["发布日期"] == "2026-03-01"

        print("========== [A20 第20关安卓逆向毕业大满贯 | GRAND CAPSTONE CERTIFICATE] PASS ==========")
        print(
            f"  Stage 1 APK静态体检 : dex={apk_report['dex_count']} | so={apk_report['so_count']} | "
            f"packers=0 | SDK={','.join(apk_report['sdk_hints'])}"
        )
        print(
            f"  Stage 2-3 动态与RPC : 未初始化->{st_uninit} | /device/init -> {device_id} | "
            f"LocalMockRpcBridge 签发 {rpc_calls['count']} 次"
        )
        print(
            f"  Stage 4 GCM游标采集 : 4页游标链完成 | AuthTag篡改拦截={gcm_tamper_blocked} | "
            f"原始脏数据 {raw_count} 条 -> 去重清洗 {len(rows)} 条"
        )
        mode_note = f"保留至 {out_dir.name}" if keep_files else "临时目录验收完毕已自动清理 (仓库 0 残留)"
        print(
            f"  Stage 5 商业交单验收: openpyxl 实测 {xlsx_path.name} ({len(rows)}行×{len(headers)}列) | "
            f"首行={first_row['商品编号']} ¥{first_row['单价(元)']} | {mode_note}"
        )
    finally:
        server.shutdown()
        server.server_close()


def main() -> None:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")

    parser = argparse.ArgumentParser(description="A20 第 20 关安卓逆向毕业大满贯全栈压轴")
    parser.add_argument(
        "--save-dir",
        type=str,
        default=None,
        help="可选：将生成的 .xlsx/.csv/.json/质量报告保存到指定目录（默认用系统临时目录并自动清理）",
    )
    args = parser.parse_args()

    if args.save_dir:
        out_dir = Path(args.save_dir).resolve()
        out_dir.mkdir(parents=True, exist_ok=True)
        execute_capstone(out_dir, keep_files=True)
    else:
        with tempfile.TemporaryDirectory(prefix="a20_capstone_delivery_") as tmp_dir:
            execute_capstone(Path(tmp_dir), keep_files=False)


if __name__ == "__main__":
    main()
