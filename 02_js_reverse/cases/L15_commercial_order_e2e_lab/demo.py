"""
L15 实战案例：商业接单端到端闭环（JS 逆向 + 01_crawler_starter 工程框架 + 清洗去重导出 Excel）

运行方式（在仓库根目录）：
    # 1) 默认模式（输出写入系统临时目录并自动验收清理，不在仓库留任何垃圾文件）：
    .venv/Scripts/python.exe 02_js_reverse/cases/L15_commercial_order_e2e_lab/demo.py

    # 2) 练习保存交付物模式（把真实 .xlsx / .csv / .json / 质量报告保存到你指定的目录）：
    .venv/Scripts/python.exe 02_js_reverse/cases/L15_commercial_order_e2e_lab/demo.py --save-dir ./tmp_delivery

本脚本打通“学会逆向 -> 商业接单交付”的最后一公里：
    1. 启动本地加密商业靶场（校验 HMAC-SHA256 请求头、AES-128-CBC 加密响应、含脏数据/重复项与 1 次模拟 HTTP 429 限流）；
    2. 真实复用 `01_crawler_starter` 的 `BaseOrderSpider`、`HttpClient`、`cleaners`、`JsonlCheckpointStorage`、`DataExporter`；
    3. 通过 `02_js_reverse/toolkit/node_runner.py` 调用 `target_sign.js` 自动加签与解密响应；
    4. 自动清洗脏价格/HTML标签/中文销量/日期并按 item_id 去重，导出美化 Excel + UTF-8-SIG CSV + JSON + 质量报告；
    5. 用 `openpyxl` 实际读回验证 Excel 行数与清洗结果！
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import json
import sys
import tempfile
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from Crypto.Cipher import AES
from Crypto.Util.Padding import pad
from loguru import logger
from openpyxl import load_workbook

CASE_DIR = Path(__file__).resolve().parent
JS_REVERSE_ROOT = CASE_DIR.parents[1]
REPO_ROOT = CASE_DIR.parents[2]
CRAWLER_STARTER_ROOT = REPO_ROOT / "01_crawler_starter"

for extra_path in (str(JS_REVERSE_ROOT), str(CRAWLER_STARTER_ROOT)):
    if extra_path not in sys.path:
        sys.path.insert(0, extra_path)

from spiders.base_template import BaseOrderSpider
from toolkit.node_runner import NodeRunner
from utils.cleaners import (
    clean_text,
    extract_date,
    extract_float,
    parse_chinese_sales,
    strip_html_tags,
)
from utils.http_client import HttpClient
from utils.storage import DataExporter, JsonlCheckpointStorage

TARGET_SIGN_JS = CASE_DIR / "target_sign.js"

API_PATH = "/api/v1/commercial/items"
HMAC_SECRET = "L15_ORDER_API_HMAC_KEY_2026"
AES_KEY = b"L15_AES128_KEY26"
AES_IV = b"L15_AES128_IV026"

# 模拟真实商业接口返回的 3 页脏数据（含 HTML 标签、脏价格、中文销量、跨页重复 item_id）
RAW_PAGES: dict[int, list[dict[str, Any]]] = {
    1: [
        {
            "item_id": "ORD-2026-001",
            "title": "  <span class=H>工业级</span> 高精度激光测距仪 PRO\xa0 ",
            "price_raw": "¥ 1,299.50元",
            "sales_raw": "1.5万+人付款",
            "pub_date": "2026年3月5日",
            "region": "  浙江 杭州\u3000",
        },
        {
            "item_id": "ORD-2026-002",
            "title": "<b>便携式</b> 温湿度数据记录仪 ",
            "price_raw": "¥299.00",
            "sales_raw": "3.2千人付款",
            "pub_date": "2026/03/18",
            "region": "江苏 苏州",
        },
        {
            "item_id": "ORD-2026-003",
            "title": "无线蓝牙二维条码扫描枪   USB版",
            "price_raw": "¥ 248.80",
            "sales_raw": "820人收货",
            "pub_date": "2026.04.01",
            "region": "广东 深圳",
        },
    ],
    2: [
        # 故意放 1 条与第 1 页重复的 item_id，检验断点去重与导出防重能力
        {
            "item_id": "ORD-2026-003",
            "title": "无线蓝牙二维条码扫描枪   USB版",
            "price_raw": "¥ 248.80",
            "sales_raw": "820人收货",
            "pub_date": "2026.04.01",
            "region": "广东 深圳",
        },
        {
            "item_id": "ORD-2026-004",
            "title": "<em>静音</em> 桌面标签热敏打印机",
            "price_raw": "¥ 560.00元",
            "sales_raw": "6,400+人付款",
            "pub_date": "2026-04-12",
            "region": "上海",
        },
        {
            "item_id": "ORD-2026-005",
            "title": "数显不锈钢电子游标卡尺  150mm",
            "price_raw": "¥ 118.50",
            "sales_raw": "2万+人付款",
            "pub_date": "2026年4月20日",
            "region": "山东 青岛",
        },
    ],
    3: [
        # 故意放 1 条与第 2 页重复的 item_id
        {
            "item_id": "ORD-2026-005",
            "title": "数显不锈钢电子游标卡尺  150mm",
            "price_raw": "¥ 118.50",
            "sales_raw": "2万+人付款",
            "pub_date": "2026年4月20日",
            "region": "山东 青岛",
        },
        {
            "item_id": "ORD-2026-006",
            "title": "  智能三相导轨式电表 <span class=tag>现货</span>",
            "price_raw": "¥ 1,080.00",
            "sales_raw": "950人付款",
            "pub_date": "2026/05/02",
            "region": "四川 成都",
        },
    ],
}


def _aes_encrypt_json(obj: dict[str, Any]) -> str:
    raw = json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    cipher = AES.new(AES_KEY, AES.MODE_CBC, AES_IV)
    return base64.b64encode(cipher.encrypt(pad(raw, 16))).decode("ascii")


def _expected_hmac(api_path: str, page: int, ts: int) -> str:
    canonical = f"GET|{api_path}|page={page}|ts={ts}"
    return hmac.new(HMAC_SECRET.encode("utf-8"), canonical.encode("utf-8"), hashlib.sha256).hexdigest()


class _CommercialApiServer(ThreadingHTTPServer):
    def __init__(self, addr: tuple[str, int], handler_cls: type[BaseHTTPRequestHandler]) -> None:
        super().__init__(addr, handler_cls)
        self.p2_attempts = 0
        self.transient_429_triggered = False


class _CommercialApiHandler(BaseHTTPRequestHandler):
    server: _CommercialApiServer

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
        parsed = urllib.parse.urlsplit(self.path)
        if parsed.path != API_PATH:
            self._send_json(404, {"code": 404, "msg": "not found"})
            return

        qs = urllib.parse.parse_qs(parsed.query)
        try:
            page = int(qs.get("page", ["1"])[0])
            ts = int(self.headers.get("X-Timestamp", "0"))
            sign = str(self.headers.get("X-Sign", "")).strip()
        except ValueError:
            self._send_json(400, {"code": 400, "msg": "invalid header/query"})
            return

        if not sign or not hmac.compare_digest(sign, _expected_hmac(API_PATH, page, ts)):
            self._send_json(403, {"code": 403, "msg": "invalid X-Sign"})
            return

        # 模拟第 2 页首次请求触发一次瞬时 HTTP 429 限流，检验 01_crawler_starter 自动重试机制
        if page == 2:
            self.server.p2_attempts += 1
            if self.server.p2_attempts == 1:
                self.server.transient_429_triggered = True
                self._send_json(429, {"code": 429, "msg": "rate limited once (demo)"})
                return

        items = RAW_PAGES.get(page, [])
        encrypted = _aes_encrypt_json({"page": page, "total": 6, "items": items})
        self._send_json(200, {"code": 0, "msg": "ok", "data": encrypted})


class EncryptedCommercialOrderSpider(BaseOrderSpider):
    """
    真实继承 `01_crawler_starter.spiders.base_template.BaseOrderSpider`：
    将 JS 逆向加签/解密无缝嵌入商业级接单工程骨架（断点 JSONL + 去重 + 清洗 + Excel/CSV/JSON 交付）。
    """

    TASK_NAME = "l15_commercial_order"
    DEDUP_KEY = "item_id"
    TEXT_COLUMNS = ["item_id"]
    COLUMN_RENAME = {
        "item_id": "商品编号",
        "title": "清洗后标题",
        "price_cny": "单价(元)",
        "sales_num": "月销量(数值)",
        "pub_date": "发布日期",
        "region": "发货地",
    }

    def __init__(self, base_url: str, output_dir: Path, signer: NodeRunner, max_pages: int = 3) -> None:
        self.base_url = base_url.rstrip("/")
        self.output_dir = output_dir
        self.signer = signer
        self.max_pages = max_pages
        self.raw_fetched_count = 0
        # 使用真实 JsonlCheckpointStorage，但将落盘目录隔离到指定 output_dir（默认临时目录）
        self.storage = JsonlCheckpointStorage(self.TASK_NAME, output_dir=self.output_dir)

    def fetch_list_page(self, client: HttpClient, page: int) -> list[dict[str, Any]]:
        ts = int(time.time())
        signed_headers = self.signer.call("buildSignedHeaders", API_PATH, page, ts)
        url = f"{self.base_url}{API_PATH}"
        resp = client.get(
            url,
            params={"page": page},
            headers=signed_headers,
            proxies={"http": "", "https": ""},
        )
        body = resp.json()
        decrypted = self.signer.call("decryptApiData", body["data"])
        raw_items = decrypted.get("items", [])
        self.raw_fetched_count += len(raw_items)

        cleaned_items: list[dict[str, Any]] = []
        for raw in raw_items:
            cleaned_items.append(
                {
                    "item_id": clean_text(raw.get("item_id")),
                    "title": strip_html_tags(raw.get("title")),
                    "price_cny": extract_float(raw.get("price_raw")),
                    "sales_num": parse_chinese_sales(raw.get("sales_raw")),
                    "pub_date": extract_date(raw.get("pub_date")),
                    "region": clean_text(raw.get("region")),
                }
            )
        return cleaned_items

    def export_deliverables(self) -> tuple[Path, Path, Path, Path]:
        all_items = self.storage.load_all_items()
        csv_path, xlsx_path, report_path = DataExporter.export(
            items=all_items,
            task_name=self.TASK_NAME,
            output_dir=self.output_dir,
            dedup_subset=[self.DEDUP_KEY],
            column_rename=self.COLUMN_RENAME,
            text_columns=self.TEXT_COLUMNS,
            failed_count=self.storage.count_failures(),
        )
        json_path = self.output_dir / f"{self.TASK_NAME}_交付数据.json"
        json_path.write_text(json.dumps(all_items, ensure_ascii=False, indent=2), encoding="utf-8")
        return csv_path, xlsx_path, report_path, json_path

    def run_e2e(self) -> tuple[Path, Path, Path, Path]:
        # 使用真实 01_crawler_starter HttpClient（关闭本地延时加速自测，保留自动 429 重试）
        with HttpClient(proxy_url="", delay_range=(0.0, 0.0), max_retries=3, timeout=5.0) as client:
            for page in range(1, self.max_pages + 1):
                items = self.fetch_list_page(client, page)
                for item in items:
                    unique_key = str(item.get(self.DEDUP_KEY) or "")
                    if unique_key and self.storage.is_seen(unique_key):
                        continue
                    self.storage.save_item(item, unique_key=unique_key or None)
        return self.export_deliverables()


def _verify_delivery_outputs(
    csv_path: Path, xlsx_path: Path, report_path: Path, json_path: Path
) -> dict[str, Any]:
    for p in (csv_path, xlsx_path, report_path, json_path):
        if not p.exists() or p.stat().st_size == 0:
            raise AssertionError(f"交付文件缺失或为空: {p}")

    wb = load_workbook(xlsx_path)
    try:
        ws = wb.active
        headers = [cell.value for cell in ws[1]]
        data_rows = list(ws.iter_rows(min_row=2, values_only=True))
    finally:
        wb.close()

    if len(data_rows) != 6:
        raise AssertionError(f"Excel 去重后预期 6 行，实际 {len(data_rows)} 行")

    first = dict(zip(headers, data_rows[0]))
    if "<span" in str(first["清洗后标题"]) or first["单价(元)"] != 1299.5 or first["月销量(数值)"] != 15000:
        raise AssertionError(f"首行清洗验收不通过: {first}")
    if first["发布日期"] != "2026-03-05":
        raise AssertionError(f"日期规范化不通过: {first}")

    return {
        "sheet_name": ws.title,
        "excel_rows": len(data_rows),
        "excel_cols": len(headers),
        "sample_row": first,
    }


def _execute_pipeline(out_dir: Path, keep_files: bool) -> None:
    server = _CommercialApiServer(("127.0.0.1", 0), _CommercialApiHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base_url = f"http://127.0.0.1:{port}"

    try:
        # 1) 负向验证：未签名请求应被后端拒绝 HTTP 403
        with HttpClient(proxy_url="", delay_range=(0.0, 0.0), max_retries=1, timeout=3.0) as raw_cli:
            raw_resp = raw_cli.session.get(
                f"{base_url}{API_PATH}",
                params={"page": 1},
                proxies={"http": "", "https": ""},
                timeout=3.0,
            )
            unsigned_status = raw_resp.status_code
        if unsigned_status != 403:
            raise AssertionError(f"未签名请求预期返回 403，实际为 HTTP {unsigned_status}")

        # 2) 运行商业接单闭环爬虫（NodeRunner 加签解密 + HttpClient 429 重试 + cleaners 清洗 + DataExporter 导出）
        signer = NodeRunner(TARGET_SIGN_JS)
        spider = EncryptedCommercialOrderSpider(
            base_url=base_url,
            output_dir=out_dir,
            signer=signer,
            max_pages=3,
        )
        csv_path, xlsx_path, report_path, json_path = spider.run_e2e()
        if not server.transient_429_triggered or server.p2_attempts < 2:
            raise AssertionError("未能验证 HTTP 429 自动重试闭环！")

        # 3) 用 openpyxl 读回验收真实 Excel 文件
        qa = _verify_delivery_outputs(csv_path, xlsx_path, report_path, json_path)
        sample = qa["sample_row"]
        mode_note = f"已保存到 {out_dir}" if keep_files else "临时目录自动验收并已清理（仓库零残留）"

        print("[L15 商业接单端到端闭环 | JS逆向 + 01_crawler_starter + Excel交付] PASS")
        print(f"  加密鉴权验证 : 未签名请求 -> HTTP {unsigned_status} | 模拟第2页瞬时 429 自动重试 -> HTTP 200")
        print(
            f"  采集去重统计 : 3 页原始密文共 {spider.raw_fetched_count} 条 -> 断点去重后 {qa['excel_rows']} 条有效记录"
        )
        print(
            f"  Excel 验收   : Sheet='{qa['sheet_name']}' | {qa['excel_rows']} 行 × {qa['excel_cols']} 列 | "
            f"CSV + XLSX + JSON + 质量报告 4 件套齐备"
        )
        print(
            f"  首行清洗样本 : [{sample['商品编号']}] {sample['清洗后标题']} | ¥{sample['单价(元)']} | "
            f"销量={sample['月销量(数值)']} | 日期={sample['发布日期']}"
        )
        print(f"  交付落盘模式 : {mode_note}")
    finally:
        server.shutdown()
        server.server_close()


def main() -> None:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")

    # 静默 loguru 控制台输出，防止冗长日志淹没简洁战报，同时避免写入 01_crawler_starter/logs/
    logger.remove()

    parser = argparse.ArgumentParser(description="L15 商业接单端到端闭环实战（JS逆向 + Excel交付）")
    parser.add_argument(
        "--save-dir",
        help="可选：将真实 Excel/CSV/JSON/质量报告保存到指定目录（默认使用临时目录并自动清理）",
    )
    args = parser.parse_args()

    if args.save_dir:
        out_dir = Path(args.save_dir).resolve()
        out_dir.mkdir(parents=True, exist_ok=True)
        _execute_pipeline(out_dir, keep_files=True)
    else:
        with tempfile.TemporaryDirectory(prefix="l15_order_delivery_") as tmp_dir:
            _execute_pipeline(Path(tmp_dir), keep_files=False)


if __name__ == "__main__":
    main()
