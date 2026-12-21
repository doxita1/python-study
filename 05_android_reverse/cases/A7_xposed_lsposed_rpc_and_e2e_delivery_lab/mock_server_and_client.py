"""
A7 — 持久化 RPC + 商业交单闭环第 7 关（Xposed / LSPosed 手机端 RPC + 01_crawler_starter 清洗导出 Excel）

运行方式（在仓库根目录）：
  1) 默认模式（交付物落盘到系统临时目录并由 openpyxl 真实读回验收，退出后自动清理，仓库零残留）：
     .venv/Scripts/python.exe 05_android_reverse/cases/A7_xposed_lsposed_rpc_and_e2e_delivery_lab/mock_server_and_client.py
  2) 自定义导出目录模式（亲自打开生成的 .xlsx / .csv / .json / 质量报告）：
     .venv/Scripts/python.exe 05_android_reverse/cases/A7_xposed_lsposed_rpc_and_e2e_delivery_lab/mock_server_and_client.py --save-dir ./tmp_android_delivery

全链路验证：
  1. 启动本地模拟「Xposed 手机端 HTTP RPC 网关」(`POST /xposed/sign`) 与「加密商业 App API」(`GET /api/app/products?page=1..3`)；
  2. 验证未签名请求被 App API 拒绝 -> HTTP 403；
  3. 通过 Xposed RPC 网关动态签发 `X-Xp-Sign`，采集 3 页含脏数据/HTML 标签/中文销量/跨页重复项的 AES-128-CBC 响应；
  4. 直接复用 `01_crawler_starter` 的 `cleaners`、`JsonlCheckpointStorage`、`DataExporter` 完成清洗、断点去重（8 条 -> 6 条唯一）、
     并真实导出美化 `.xlsx` + `.csv` + `.json` + 质量报告，最后用 `openpyxl` 读回校验！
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
from Crypto.Util.Padding import pad, unpad
from loguru import logger
from openpyxl import load_workbook

CASE_DIR = Path(__file__).resolve().parent
REPO_ROOT = CASE_DIR.parents[2]
CRAWLER_STARTER_ROOT = REPO_ROOT / "01_crawler_starter"

if str(CRAWLER_STARTER_ROOT) not in sys.path:
    sys.path.insert(0, str(CRAWLER_STARTER_ROOT))

from utils.cleaners import (  # noqa: E402
    clean_text,
    extract_date,
    extract_float,
    parse_chinese_sales,
    strip_html_tags,
)
from utils.storage import DataExporter, JsonlCheckpointStorage  # noqa: E402

# 静默 01_crawler_starter 内部 INFO 刷屏，保留简洁清晰的最终汇总输出
logger.remove()
logger.add(sys.stderr, level="WARNING")

API_PATH = "/api/app/products"
XPOSED_RPC_SECRET = b"xposed_app_internal_sign_key_2026"
RESP_AES_KEY = b"A7XposedAesKey16"
RESP_AES_IV = b"A7XposedAesIv016"

# 模拟 3 页含脏数据 + 跨页重复 item_id 的移动端商品数据（共 8 条原始记录，去重后应为 6 条）
DIRTY_APP_PAGES: dict[int, list[dict[str, Any]]] = {
    1: [
        {
            "item_id": "APP-2026-001",
            "title": "  <span class='hot'>官方旗舰</span> 氮化镓 140W 多口快充头\xa0 ",
            "price_raw": "¥ 249.50元",
            "sales_raw": "2.3万+人已买",
            "pub_date": "2026年3月8日",
            "city": "  广东 深圳\u3000",
        },
        {
            "item_id": "APP-2026-002",
            "title": "<b>静音</b> 机械键盘 三模热插拔 ",
            "price_raw": "¥ 399.00",
            "sales_raw": "4.5千人付款",
            "pub_date": "2026/03/19",
            "city": "浙江 杭州",
        },
        {
            "item_id": "APP-2026-003",
            "title": "4K 便携显示器 15.6英寸  OLED",
            "price_raw": "¥ 1,199.00元",
            "sales_raw": "920人收货",
            "pub_date": "2026.04.02",
            "city": "上海",
        },
    ],
    2: [
        # 故意放 1 条与第 1 页重复的 item_id，验证断点去重
        {
            "item_id": "APP-2026-003",
            "title": "4K 便携显示器 15.6英寸  OLED",
            "price_raw": "¥ 1,199.00元",
            "sales_raw": "920人收货",
            "pub_date": "2026.04.02",
            "city": "上海",
        },
        {
            "item_id": "APP-2026-004",
            "title": "<em>人体工学</em> 无线垂直鼠标",
            "price_raw": "¥ 158.80",
            "sales_raw": "1.2万+人付款",
            "pub_date": "2026-04-15",
            "city": "江苏 苏州",
        },
        {
            "item_id": "APP-2026-005",
            "title": "高速固态移动硬盘  2TB Type-C",
            "price_raw": "¥ 899.00元",
            "sales_raw": "6,800+人付款",
            "pub_date": "2026年4月21日",
            "city": "北京",
        },
    ],
    3: [
        # 故意放 1 条与第 2 页重复的 item_id
        {
            "item_id": "APP-2026-005",
            "title": "高速固态移动硬盘  2TB Type-C",
            "price_raw": "¥ 899.00元",
            "sales_raw": "6,800+人付款",
            "pub_date": "2026年4月21日",
            "city": "北京",
        },
        {
            "item_id": "APP-2026-006",
            "title": "  铝合金笔记本散热支架 <i class='tag'>现货</i>",
            "price_raw": "¥ 89.90",
            "sales_raw": "3万+人付款",
            "pub_date": "2026/05/03",
            "city": "四川 成都",
        },
    ],
}


def app_internal_sign(path: str, page: int, ts: int, nonce: str) -> str:
    msg = f"GET|{path}|page={page}|ts={ts}|nonce={nonce}".encode("utf-8")
    return "xp_" + hmac.new(XPOSED_RPC_SECRET, msg, hashlib.sha256).hexdigest()[:32]


def aes_encrypt_nowrap(obj: dict[str, Any]) -> str:
    raw = json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    cipher = AES.new(RESP_AES_KEY, AES.MODE_CBC, iv=RESP_AES_IV)
    return base64.b64encode(cipher.encrypt(pad(raw, 16))).decode("ascii")


def aes_decrypt_nowrap(cipher_b64: str) -> dict[str, Any]:
    raw = base64.b64decode(cipher_b64.encode("ascii"))
    cipher = AES.new(RESP_AES_KEY, AES.MODE_CBC, iv=RESP_AES_IV)
    return json.loads(unpad(cipher.decrypt(raw), 16).decode("utf-8"))


class XposedGatewayServer(ThreadingHTTPServer):
    def __init__(self, addr: tuple[str, int], handler_cls: type[BaseHTTPRequestHandler]) -> None:
        super().__init__(addr, handler_cls)
        self.rpc_calls = 0


class XposedGatewayHandler(BaseHTTPRequestHandler):
    server: XposedGatewayServer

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
        if self.path != "/xposed/sign":
            self._send_json(404, {"error": "not_found"})
            return
        length = int(self.headers.get("Content-Length", "0"))
        req = json.loads(self.rfile.read(length).decode("utf-8"))
        ts = int(time.time())
        nonce = secrets.token_hex(6)
        sign = app_internal_sign(str(req["path"]), int(req["page"]), ts, nonce)
        self.server.rpc_calls += 1
        self._send_json(
            200,
            {
                "ok": True,
                "headers": {
                    "X-Xp-Sign": sign,
                    "X-Xp-Ts": str(ts),
                    "X-Xp-Nonce": nonce,
                },
            },
        )


class CommercialAppApiHandler(BaseHTTPRequestHandler):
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
        parsed = urllib.parse.urlparse(self.path)
        if parsed.path != API_PATH:
            self._send_json(404, {"code": 404, "error": "not_found"})
            return
        qs = urllib.parse.parse_qs(parsed.query)
        page = int(qs.get("page", ["1"])[0])
        sign = self.headers.get("X-Xp-Sign", "")
        ts_raw = self.headers.get("X-Xp-Ts", "")
        nonce = self.headers.get("X-Xp-Nonce", "")

        try:
            ts = int(ts_raw)
        except ValueError:
            self._send_json(403, {"code": 403, "error": "missing_xposed_sign"})
            return

        expected = app_internal_sign(API_PATH, page, ts, nonce)
        if not sign or not hmac.compare_digest(expected, sign):
            self._send_json(403, {"code": 403, "error": "invalid_xposed_sign"})
            return

        items = DIRTY_APP_PAGES.get(page, [])
        self._send_json(200, {"code": 200, "page": page, "data": aes_encrypt_nowrap({"page": page, "items": items})})


def http_json(
    opener: urllib.request.OpenerDirector,
    url: str,
    *,
    method: str = "GET",
    payload: dict[str, Any] | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, Any]]:
    data = None
    req_headers = dict(headers or {})
    if payload is not None:
        data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        req_headers.setdefault("Content-Type", "application/json; charset=utf-8")
    req = urllib.request.Request(url, data=data, headers=req_headers, method=method)
    try:
        with opener.open(req, timeout=5) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read().decode("utf-8"))


def run_delivery_pipeline(output_dir: Path, keep_files: bool) -> None:
    xposed_server = XposedGatewayServer(("127.0.0.1", 0), XposedGatewayHandler)
    app_server = ThreadingHTTPServer(("127.0.0.1", 0), CommercialAppApiHandler)

    threading.Thread(target=xposed_server.serve_forever, daemon=True).start()
    threading.Thread(target=app_server.serve_forever, daemon=True).start()

    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    xposed_url = f"http://127.0.0.1:{xposed_server.server_address[1]}"
    app_url = f"http://127.0.0.1:{app_server.server_address[1]}"

    try:
        # 1. 未签名反例校验 -> HTTP 403
        st_unsigned, _ = http_json(opener, f"{app_url}{API_PATH}?page=1")
        assert st_unsigned == 403

        # 2. 通过 Xposed RPC 签发 3 页请求 + 使用 01_crawler_starter cleaners & JsonlCheckpointStorage
        task_name = "a7_xposed_app_order"
        storage = JsonlCheckpointStorage(task_name, output_dir=output_dir)
        raw_count = 0

        for page in (1, 2, 3):
            st_rpc, rpc_body = http_json(
                opener,
                f"{xposed_url}/xposed/sign",
                method="POST",
                payload={"path": API_PATH, "page": page},
            )
            assert st_rpc == 200 and rpc_body["ok"] is True

            st_api, api_body = http_json(
                opener,
                f"{app_url}{API_PATH}?page={page}",
                headers=rpc_body["headers"],
            )
            assert st_api == 200 and "data" in api_body
            plain = aes_decrypt_nowrap(api_body["data"])
            for raw in plain["items"]:
                raw_count += 1
                item_id = clean_text(raw.get("item_id"))
                if storage.is_seen(item_id):
                    continue
                cleaned = {
                    "item_id": item_id,
                    "title": strip_html_tags(raw.get("title")),
                    "price_cny": extract_float(raw.get("price_raw")),
                    "sales_num": parse_chinese_sales(raw.get("sales_raw")),
                    "pub_date": extract_date(raw.get("pub_date")),
                    "city": clean_text(raw.get("city")),
                }
                storage.save_item(cleaned, unique_key=item_id)

        all_items = storage.load_all_items()
        assert raw_count == 8 and len(all_items) == 6

        # 3. 复用 01_crawler_starter DataExporter 导出 .xlsx / .csv / 质量报告 + .json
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
            output_dir=output_dir,
            dedup_subset=["item_id"],
            column_rename=column_rename,
            text_columns=["item_id"],
            failed_count=storage.count_failures(),
        )
        json_path = output_dir / f"{task_name}_交付数据.json"
        json_path.write_text(json.dumps(all_items, ensure_ascii=False, indent=2), encoding="utf-8")

        for artifact in (csv_path, xlsx_path, report_path, json_path):
            assert artifact.exists() and artifact.stat().st_size > 0, f"交付产物缺失: {artifact}"

        # 4. 用 openpyxl 真实读回 .xlsx 验收行数、表头与首行清洗结果
        wb = load_workbook(xlsx_path)
        try:
            ws = wb.active
            headers = [cell.value for cell in ws[1]]
            rows = list(ws.iter_rows(min_row=2, values_only=True))
        finally:
            wb.close()

        assert len(rows) == 6, f"预期 Excel 6 行去重数据，实际 {len(rows)}"
        first_row = dict(zip(headers, rows[0]))
        assert "<span" not in str(first_row["清洗后标题"])
        assert first_row["单价(元)"] == 249.5
        assert first_row["销量(数值)"] == 23000
        assert first_row["发布日期"] == "2026-03-08"

        print("[A7 Xposed/LSPosed 持久化 RPC + 01_crawler_starter 商业交单闭环] PASS")
        print(f"  RPC 与接口校验   : 未签名 -> HTTP {st_unsigned} | Xposed RPC 签发 {xposed_server.rpc_calls} 次 -> 3/3 HTTP 200")
        print(f"  清洗与断点去重   : 原始脏数据 {raw_count} 条 -> 去重清洗后 {len(rows)} 条 (HTML/价格/中文销量/日期全通过)")
        print(
            f"  openpyxl 实测验收: {xlsx_path.name} ({len(rows)}行×{len(headers)}列) | "
            f"首行={first_row['商品编号']} / ¥{first_row['单价(元)']} / 销量{first_row['销量(数值)']} / {first_row['发布日期']}"
        )
        mode_note = f"已保留交付物至 {output_dir.name}" if keep_files else "临时目录验收完毕已自动清理 (仓库 0 残留)"
        print(f"  四件套导出状态   : .xlsx + .csv + .json + 质量报告 全部生成 | {mode_note}")
    finally:
        xposed_server.shutdown()
        xposed_server.server_close()
        app_server.shutdown()
        app_server.server_close()


def main() -> None:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")

    parser = argparse.ArgumentParser(description="A7 Xposed RPC + 01_crawler_starter 端到端交付闭环")
    parser.add_argument(
        "--save-dir",
        type=str,
        default=None,
        help="可选：将真实生成的 .xlsx/.csv/.json/质量报告保存到指定目录（默认用系统临时目录并自动清理）",
    )
    args = parser.parse_args()

    if args.save_dir:
        out_dir = Path(args.save_dir).resolve()
        out_dir.mkdir(parents=True, exist_ok=True)
        run_delivery_pipeline(out_dir, keep_files=True)
    else:
        with tempfile.TemporaryDirectory(prefix="a7_xposed_delivery_") as tmp_dir:
            run_delivery_pipeline(Path(tmp_dir), keep_files=False)


if __name__ == "__main__":
    main()
