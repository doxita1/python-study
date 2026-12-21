"""
L40 终极毕业大满贯压轴项目：7 阶段全栈商业逆向交付流水线（mock_server_and_client.py）

运行方式（在仓库根目录）：
    # 1) 默认模式（全套 Excel/CSV/JSON/质量报告输出到系统临时目录并用 openpyxl 验完自动清理，零仓库残留）：
    .venv/Scripts/python.exe 02_js_reverse/cases/L40_grand_capstone_full_pipeline_lab/mock_server_and_client.py

    # 2) 保存交付物练习模式（将真实美化 Excel + CSV + JSON + 质量报告保存到指定目录）：
    .venv/Scripts/python.exe 02_js_reverse/cases/L40_grand_capstone_full_pipeline_lab/mock_server_and_client.py --save-dir ./tmp_l40_delivery

全链路串联 7 大现代商业逆向工程技术：
    Stage 1: GET  /api/server-time (+30s 远端时钟偏移) -> RTT 中点时钟自校准
    Stage 2: POST /api/bootstrap   -> 下发动态 sessionId + keySeed -> 派生 32B AES-256-GCM 密钥
    Stage 3: 单个常驻 PersistentNodeWorker 加载 grand_bridge.js -> 动态 await import("vite_grand_signer.mjs")
    Stage 4: POST /api/v4/records  -> 强校验校准时钟(±5s, 401)、X-Grand-Sign(403) 与 AES 加密不透明游标分页（4 页）
    Stage 5: 服务端用动态会话密钥以 AES-256-GCM (+AAD+16B Tag) 加密脏业务记录，Vite Worker 原地验签解密
    Stage 6: 直接接入真实 `01_crawler_starter`（cleaners + JsonlCheckpointStorage + DataExporter）去重导出 Excel/CSV/JSON
    Stage 7: `openpyxl` 读回校验 12 行 × 6 列干净数据，关闭常驻 Worker（零残留 Node PID，零仓库污染）！
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import json
import os
import secrets
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad
from loguru import logger
from openpyxl import load_workbook

CASE_DIR = Path(__file__).resolve().parent
JS_REVERSE_ROOT = CASE_DIR.parents[1]
REPO_ROOT = CASE_DIR.parents[2]
CRAWLER_STARTER_ROOT = REPO_ROOT / "01_crawler_starter"

for extra in (str(JS_REVERSE_ROOT), str(CRAWLER_STARTER_ROOT)):
    if extra not in sys.path:
        sys.path.insert(0, extra)

from toolkit.node_sign_server import PersistentNodeWorker
from utils.cleaners import (
    clean_text,
    extract_date,
    extract_float,
    parse_chinese_sales,
    strip_html_tags,
)
from utils.storage import DataExporter, JsonlCheckpointStorage

GRAND_BRIDGE_JS = CASE_DIR / "grand_bridge.js"

KDF_SALT = "L40_GRAND_CAPSTONE_KDF_2026"
CURSOR_AES_KEY = b"L40_CUR_AES_KEY6"
CURSOR_AES_IV = b"L40_CUR_AES_IV06"
SERVER_SKEW_MS = 30_000
MAX_SKEW_MS = 5_000

# 4 页 × 4 条原始记录 = 16 条（其中 4 条为跨页重复 item_id，清洗去重后严格剩 12 条干净记录）
RAW_GRAND_PAGES: list[list[dict[str, Any]]] = [
    [
        {"item_id": "GC-001", "title": "  <span class=H>旗舰</span> 工业视觉检测主机\xa0 ", "price_raw": "¥ 4,880.00元", "sales_raw": "2.4万+人付款", "pub_date": "2026年5月1日", "region": "  浙江 杭州 "},
        {"item_id": "GC-002", "title": "<b>高速</b> 多轴伺服运动控制器", "price_raw": "¥ 1,299.50", "sales_raw": "3.6千人付款", "pub_date": "2026/05/03", "region": "江苏 苏州"},
        {"item_id": "GC-003", "title": "高精度激光位移传感器   IP67", "price_raw": "¥ 860.00", "sales_raw": "1,280人收货", "pub_date": "2026.05.06", "region": "广东 深圳"},
        {"item_id": "GC-004", "title": "<em>便携</em> 红外热成像测温仪", "price_raw": "¥ 2,150.00元", "sales_raw": "920人付款", "pub_date": "2026-05-08", "region": "上海"},
    ],
    [
        {"item_id": "GC-004", "title": "<em>便携</em> 红外热成像测温仪", "price_raw": "¥ 2,150.00元", "sales_raw": "920人付款", "pub_date": "2026-05-08", "region": "上海"},
        {"item_id": "GC-005", "title": "防爆型超声波液位变送器", "price_raw": "¥ 640.00", "sales_raw": "560人付款", "pub_date": "2026年5月11日", "region": "四川 成都"},
        {"item_id": "GC-006", "title": "  导轨式 <span class=tag>智能</span> 边缘采集网关 ", "price_raw": "¥ 1,580.00", "sales_raw": "1.1万人付款", "pub_date": "2026/05/14", "region": "北京"},
        {"item_id": "GC-007", "title": "全自动条码标签覆标机", "price_raw": "¥ 3,420.00", "sales_raw": "430人付款", "pub_date": "2026.05.16", "region": "山东 青岛"},
    ],
    [
        {"item_id": "GC-007", "title": "全自动条码标签覆标机", "price_raw": "¥ 3,420.00", "sales_raw": "430人付款", "pub_date": "2026.05.16", "region": "山东 青岛"},
        {"item_id": "GC-008", "title": "工业级千兆非网管交换机 8口", "price_raw": "¥ 399.00元", "sales_raw": "8,500+人付款", "pub_date": "2026-05-19", "region": "广东 东莞"},
        {"item_id": "GC-009", "title": "数字式扭矩校准测试仪", "price_raw": "¥ 1,920.50", "sales_raw": "610人付款", "pub_date": "2026年5月22日", "region": "湖北 武汉"},
        {"item_id": "GC-010", "title": "<b>静音</b> 无油实验室真空泵", "price_raw": "¥ 2,680.00", "sales_raw": "740人付款", "pub_date": "2026/05/25", "region": "天津"},
    ],
    [
        {"item_id": "GC-009", "title": "数字式扭矩校准测试仪", "price_raw": "¥ 1,920.50", "sales_raw": "610人付款", "pub_date": "2026年5月22日", "region": "湖北 武汉"},
        {"item_id": "GC-010", "title": "<b>静音</b> 无油实验室真空泵", "price_raw": "¥ 2,680.00", "sales_raw": "740人付款", "pub_date": "2026/05/25", "region": "天津"},
        {"item_id": "GC-011", "title": "高精度电子分析天平 0.1mg", "price_raw": "¥ 5,200.00", "sales_raw": "310人付款", "pub_date": "2026.05.28", "region": "江苏 南京"},
        {"item_id": "GC-012", "title": "  智能三相电能质量分析仪 <span class=H>现货</span> ", "price_raw": "¥ 3,850.00元", "sales_raw": "1.8千人付款", "pub_date": "2026年6月1日", "region": "陕西 西安"},
    ],
]


def _server_now_ms() -> int:
    return int(time.time() * 1000) + SERVER_SKEW_MS


def _derive_key_hex(session_id: str, key_seed: str) -> str:
    return hashlib.sha256(f"{session_id}|{key_seed}|{KDF_SALT}".encode("utf-8")).hexdigest()


def _encrypt_cursor(page_idx: int, sid: str) -> str:
    raw = json.dumps({"page_idx": page_idx, "sid": sid}, separators=(",", ":")).encode("utf-8")
    return base64.b64encode(AES.new(CURSOR_AES_KEY, AES.MODE_CBC, CURSOR_AES_IV).encrypt(pad(raw, 16))).decode("ascii")


def _decrypt_cursor(cursor_b64: str, expected_sid: str) -> int:
    raw = base64.b64decode(cursor_b64.encode("ascii"), validate=True)
    plain = unpad(AES.new(CURSOR_AES_KEY, AES.MODE_CBC, CURSOR_AES_IV).decrypt(raw), 16)
    obj = json.loads(plain.decode("utf-8"))
    if obj.get("sid") != expected_sid:
        raise ValueError("cursor session mismatch")
    return int(obj["page_idx"])


def _encrypt_gcm_response(obj: dict[str, Any], key_hex: str, aad: str) -> dict[str, str]:
    iv = os.urandom(12)
    plain = json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    cipher = AES.new(bytes.fromhex(key_hex), AES.MODE_GCM, nonce=iv)
    cipher.update(aad.encode("utf-8"))
    ct, tag = cipher.encrypt_and_digest(plain)
    return {
        "iv": base64.b64encode(iv).decode("ascii"),
        "aad": aad,
        "cipher": base64.b64encode(ct + tag).decode("ascii"),
    }


class _GrandCapstoneServer(ThreadingHTTPServer):
    def __init__(self, addr: tuple[str, int], handler_cls: type[BaseHTTPRequestHandler]) -> None:
        super().__init__(addr, handler_cls)
        self.sessions: dict[str, str] = {}  # sid -> 64-hex AES-256 key


class _GrandCapstoneHandler(BaseHTTPRequestHandler):
    server: _GrandCapstoneServer

    def log_message(self, format: str, *args: Any) -> None:
        return

    def _send_json(self, status: int, body: dict[str, Any]) -> None:
        raw = json.dumps(body, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self) -> None:
        if self.path == "/api/server-time":
            self._send_json(200, {"code": 0, "serverTime": _server_now_ms()})
            return
        self._send_json(404, {"code": 404, "error": "not_found"})

    def do_POST(self) -> None:
        if self.path == "/api/bootstrap":
            sid = f"grand_{secrets.token_hex(8)}"
            seed = f"seed_{secrets.token_hex(12)}"
            self.server.sessions[sid] = _derive_key_hex(sid, seed)
            self._send_json(200, {"code": 0, "sessionId": sid, "keySeed": seed})
            return

        if self.path == "/api/v4/records":
            sid = str(self.headers.get("X-Session-Id", "")).strip()
            ts_raw = str(self.headers.get("X-Ts", "")).strip()
            got_sign = str(self.headers.get("X-Grand-Sign", "")).strip().lower()

            if not ts_raw.isdigit():
                self._send_json(401, {"code": 401, "error": "missing_ts"})
                return
            ts_ms = int(ts_raw)
            if abs(ts_ms - _server_now_ms()) > MAX_SKEW_MS:
                self._send_json(401, {"code": 401, "error": "clock_skew_exceeded"})
                return

            key_hex = self.server.sessions.get(sid)
            if not key_hex or not got_sign:
                self._send_json(403, {"code": 403, "error": "missing_session_or_sign"})
                return

            length = int(self.headers.get("Content-Length", "0"))
            try:
                body = json.loads(self.rfile.read(length).decode("utf-8"))
                cursor_str = str(body.get("cursor", ""))
            except Exception:
                self._send_json(400, {"code": 400, "error": "invalid_json"})
                return

            expected_sign = hmac.new(
                bytes.fromhex(key_hex),
                f"{sid}|{cursor_str}|{ts_ms}".encode("utf-8"),
                hashlib.sha256,
            ).hexdigest()
            if not hmac.compare_digest(got_sign, expected_sign):
                self._send_json(403, {"code": 403, "error": "invalid_grand_sign"})
                return

            if cursor_str == "":
                page_idx = 0
            else:
                try:
                    page_idx = _decrypt_cursor(cursor_str, sid)
                except Exception:
                    self._send_json(400, {"code": 400, "error": "invalid_cursor"})
                    return

            if page_idx < 0 or page_idx >= len(RAW_GRAND_PAGES):
                self._send_json(400, {"code": 400, "error": "cursor_out_of_range"})
                return

            items = RAW_GRAND_PAGES[page_idx]
            has_more = page_idx + 1 < len(RAW_GRAND_PAGES)
            next_cursor = _encrypt_cursor(page_idx + 1, sid) if has_more else None

            aad = f"L40|{sid}|{ts_ms}"
            enc_resp = _encrypt_gcm_response(
                {"page": page_idx + 1, "items": items, "has_more": has_more, "next_cursor": next_cursor},
                key_hex,
                aad,
            )
            self._send_json(200, {"code": 0, **enc_resp})
            return

        self._send_json(404, {"code": 404, "error": "not_found"})


def _http_json(url: str, body: dict[str, Any] | None = None, headers: dict[str, str] | None = None) -> tuple[int, dict[str, Any]]:
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    hdrs = {"Content-Type": "application/json"} if body is not None else {}
    if headers:
        hdrs.update(headers)
    req = urllib.request.Request(
        url,
        data=json.dumps(body).encode("utf-8") if body is not None else None,
        headers=hdrs,
        method="POST" if body is not None else "GET",
    )
    try:
        with opener.open(req, timeout=5) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as err:
        return err.code, json.loads(err.read().decode("utf-8"))


def _run_grand_capstone(out_dir: Path, keep_files: bool) -> None:
    server = _GrandCapstoneServer(("127.0.0.1", 0), _GrandCapstoneHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base_url = f"http://127.0.0.1:{port}"

    worker_ref: PersistentNodeWorker | None = None
    try:
        t_start = time.perf_counter()

        # Stage 1：RTT 时钟自校准 (+30s)
        t0 = int(time.time() * 1000)
        st_time, time_resp = _http_json(f"{base_url}/api/server-time")
        t1 = int(time.time() * 1000)
        assert st_time == 200
        clock_offset_ms = int(time_resp["serverTime"]) - ((t0 + t1) // 2)

        # Stage 2：/api/bootstrap 拉取动态会话种子
        st_boot, boot_resp = _http_json(f"{base_url}/api/bootstrap", {})
        assert st_boot == 200
        sid = boot_resp["sessionId"]
        key_seed = boot_resp["keySeed"]

        # 负向校验 A：未校准本地时钟 -> HTTP 401 clock_skew_exceeded
        st_401, body_401 = _http_json(
            f"{base_url}/api/v4/records",
            {"cursor": ""},
            headers={"X-Session-Id": sid, "X-Ts": str(int(time.time() * 1000)), "X-Grand-Sign": "0" * 64},
        )
        assert st_401 == 401 and body_401.get("error") == "clock_skew_exceeded"

        # 负向校验 B：时钟校准但缺失合法签名 -> HTTP 403
        st_403, _ = _http_json(
            f"{base_url}/api/v4/records",
            {"cursor": ""},
            headers={"X-Session-Id": sid, "X-Ts": str(int(time.time() * 1000) + clock_offset_ms)},
        )
        assert st_403 == 403

        # Stage 3–6：单个常驻 PersistentNodeWorker(Vite ESM) 完成 4 页游标分页 + AES-256-GCM 解密 + 01_crawler_starter 落盘清洗
        storage = JsonlCheckpointStorage("l40_grand_capstone", output_dir=out_dir)
        raw_total = 0
        pages_fetched = 0

        with PersistentNodeWorker(GRAND_BRIDGE_JS) as worker:
            worker_ref = worker
            key_hex = worker.call("deriveSessionKeyHex", sid, key_seed)

            cursor: str | None = ""
            while cursor is not None:
                cal_ts = int(time.time() * 1000) + clock_offset_ms
                signed_hdrs = worker.call("signGrandRequest", sid, cursor, cal_ts, key_hex)
                st, resp = _http_json(f"{base_url}/api/v4/records", {"cursor": cursor}, headers=signed_hdrs)
                if st != 200 or resp.get("code") != 0:
                    raise AssertionError(f"第 {pages_fetched + 1} 页拉取失败: HTTP {st}, {resp}")

                decrypted = worker.call(
                    "decryptGrandResponse",
                    resp["iv"],
                    resp["aad"],
                    resp["cipher"],
                    key_hex,
                )
                pages_fetched += 1
                raw_items = decrypted["items"]
                raw_total += len(raw_items)

                for raw in raw_items:
                    cleaned = {
                        "item_id": clean_text(raw.get("item_id")),
                        "title": strip_html_tags(raw.get("title")),
                        "price_cny": extract_float(raw.get("price_raw")),
                        "sales_num": parse_chinese_sales(raw.get("sales_raw")),
                        "pub_date": extract_date(raw.get("pub_date")),
                        "region": clean_text(raw.get("region")),
                    }
                    uid = cleaned["item_id"]
                    if not storage.is_seen(uid):
                        storage.save_item(cleaned, unique_key=uid)

                cursor = decrypted["next_cursor"] if decrypted["has_more"] else None

        assert worker_ref is not None and not worker_ref.is_alive(), "PersistentNodeWorker 退出后未回收！"

        # Stage 6B & 7：使用 01_crawler_starter DataExporter 导出美化 Excel/CSV/JSON/质量报告并用 openpyxl 验收
        all_items = storage.load_all_items()
        csv_path, xlsx_path, report_path = DataExporter.export(
            items=all_items,
            task_name="l40_grand_capstone",
            output_dir=out_dir,
            dedup_subset=["item_id"],
            column_rename={
                "item_id": "商品编号",
                "title": "清洗后标题",
                "price_cny": "单价(元)",
                "sales_num": "月销量",
                "pub_date": "发布日期",
                "region": "产地",
            },
            text_columns=["item_id"],
            failed_count=0,
        )
        json_path = out_dir / "l40_grand_capstone_交付数据.json"
        json_path.write_text(json.dumps(all_items, ensure_ascii=False, indent=2), encoding="utf-8")

        wb = load_workbook(xlsx_path)
        try:
            ws = wb.active
            headers = [c.value for c in ws[1]]
            rows = list(ws.iter_rows(min_row=2, values_only=True))
        finally:
            wb.close()

        assert pages_fetched == 4 and raw_total == 16 and len(rows) == 12 and len(headers) == 6
        first = dict(zip(headers, rows[0]))
        assert "<span" not in str(first["清洗后标题"]) and first["单价(元)"] == 4880.0 and first["月销量"] == 24000
        assert csv_path.exists() and report_path.exists() and json_path.exists()

        elapsed_s = time.perf_counter() - t_start
        mode_note = f"已保存到 {out_dir}" if keep_files else "临时目录自动验收并已清理（仓库零残留）"

        print("[L40 40讲终极毕业大满贯压轴项目 | 7阶段全栈逆向交付流水线] PASS")
        print(
            f"  Stage 1-2 认证 : 时钟校准 offset={clock_offset_ms:+d}ms | 负向拦截 401(skew) & 403(sign) PASS"
        )
        print(
            f"  Stage 3-5 采集 : 单常驻 Vite ESM Worker(已回收) + 4页加密游标 + AES-256-GCM 解密 ({elapsed_s:.2f}s)"
        )
        print(
            f"  Stage 6-7 交付 : 原始 {raw_total} 条 -> 去重清洗 {len(rows)} 行×{len(headers)} 列 Excel/CSV/JSON/质量报告齐备"
        )
        print(
            f"  首行清洗验收   : [{first['商品编号']}] {first['清洗后标题']} | ¥{first['单价(元)']} | 销量={first['月销量']} | {first['发布日期']}"
        )
        print(f"  落盘模式       : {mode_note}")
    finally:
        server.shutdown()
        server.server_close()


def main() -> None:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")

    # 静默 loguru 防止刷屏，且绝不往 01_crawler_starter/logs/ 写日志文件
    logger.remove()

    parser = argparse.ArgumentParser(description="L40 40讲终极毕业大满贯压轴项目（7阶段全栈商业逆向交付）")
    parser.add_argument(
        "--save-dir",
        help="可选：将美化 Excel / CSV / JSON / 质量报告保存到指定目录（默认临时目录自动验收清理）",
    )
    args = parser.parse_args()

    if args.save_dir:
        out_dir = Path(args.save_dir).resolve()
        out_dir.mkdir(parents=True, exist_ok=True)
        _run_grand_capstone(out_dir, keep_files=True)
    else:
        with tempfile.TemporaryDirectory(prefix="l40_grand_delivery_") as tmp_dir:
            _run_grand_capstone(Path(tmp_dir), keep_files=False)


if __name__ == "__main__":
    main()
