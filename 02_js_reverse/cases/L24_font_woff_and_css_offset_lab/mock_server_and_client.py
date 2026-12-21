"""
L24 实战案例：动态 PUA 字体映射 + CSS 像素坐标偏移双反爬本地靶场

运行方式（在仓库根目录）：
    .venv/Scripts/python.exe 02_js_reverse/cases/L24_font_woff_and_css_offset_lab/mock_server_and_client.py

本靶场模拟真实电商/招聘/房产平台（每次请求都随机换一套 PUA 码点表！）：
    1. 发起第 1 轮与第 2 轮请求，验证两次下发的 PUA 字体映射完全不同（写死码点字典必败！）；
    2. 展示直接取文本会读到不可读的私用区码点 (\\ue60x) 与乱序的错误价格；
    3. 动态解析随响应下发的二进制 MFNT 字体表 (cmap -> glyf 轮廓指纹) + 按 CSS left 排序，
       两轮请求均 100% 精准还原薪资与价格！
"""

from __future__ import annotations

import base64
import json
import threading
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from font_generator import (
    decode_css_offset_html,
    decode_pua_text,
    encode_css_offset_html,
    encode_text_with_pua,
    generate_dynamic_font_bundle,
    parse_binary_font_to_digit_map,
)

GROUND_TRUTH_LISTINGS: list[dict[str, str]] = [
    {"id": "JOB-01", "title": "Python 爬虫数据工程师", "salary": "18k-25k", "price": "2980"},
    {"id": "JOB-02", "title": "逆向安全研发助理", "salary": "22k-35k", "price": "18500"},
    {"id": "JOB-03", "title": "数据清洗与自动化专家", "salary": "15k-20k", "price": "6420"},
]


class _FontAndCssHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: Any) -> None:
        return

    def do_GET(self) -> None:
        parsed = urllib.parse.urlsplit(self.path)
        if parsed.path != "/api/listings":
            self.send_response(404)
            self.end_headers()
            return

        qs = dict(urllib.parse.parse_qsl(parsed.query))
        round_id = int(qs.get("round", "1"))
        # 每轮请求动态生成一套全新的 PUA 码点字体！
        bundle = generate_dynamic_font_bundle(seed=1000 + round_id * 37)

        payload_items = []
        for idx, item in enumerate(GROUND_TRUTH_LISTINGS):
            payload_items.append(
                {
                    "id": item["id"],
                    "title": item["title"],
                    "salary_pua": encode_text_with_pua(item["salary"], bundle["digit_to_cp"]),
                    "price_css_html": encode_css_offset_html(item["price"], seed=round_id * 100 + idx),
                }
            )

        body = json.dumps(
            {
                "code": 0,
                "round": round_id,
                "font_format": "MFNT_BINARY_V1",
                "font_b64": bundle["font_b64"],
                "items": payload_items,
            },
            ensure_ascii=False,
        ).encode("utf-8")

        self.send_response(200)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def _get_json(url: str) -> dict[str, Any]:
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(url, timeout=5) as resp:
        assert resp.status == 200
        return json.loads(resp.read().decode("utf-8"))


def main() -> None:
    server = ThreadingHTTPServer(("127.0.0.1", 0), _FontAndCssHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base_url = f"http://127.0.0.1:{port}/api/listings"

    try:
        r1 = _get_json(f"{base_url}?round=1")
        r2 = _get_json(f"{base_url}?round=2")

        # 分别动态解析第 1 轮与第 2 轮下发的二进制字体
        map1 = parse_binary_font_to_digit_map(base64.b64decode(r1["font_b64"]))
        map2 = parse_binary_font_to_digit_map(base64.b64decode(r2["font_b64"]))
        assert map1 != map2, "两轮请求的动态字体映射表必须不同"

        # 验证如果用第 1 轮的旧码点表去硬套第 2 轮页面，必然解出错误薪资！
        stale_wrong = decode_pua_text(r2["items"][0]["salary_pua"], map1)
        assert stale_wrong != GROUND_TRUTH_LISTINGS[0]["salary"]

        restored_r1: list[dict[str, str]] = []
        restored_r2: list[dict[str, str]] = []
        naive_samples: list[tuple[str, str]] = []

        for round_resp, f_map, out_list in ((r1, map1, restored_r1), (r2, map2, restored_r2)):
            for raw_item, truth in zip(round_resp["items"], GROUND_TRUTH_LISTINGS):
                decoded_salary = decode_pua_text(raw_item["salary_pua"], f_map)
                naive_dom_price, decoded_price = decode_css_offset_html(raw_item["price_css_html"])
                assert decoded_salary == truth["salary"], f"薪资还原失败: {decoded_salary} != {truth['salary']}"
                assert decoded_price == truth["price"], f"价格还原失败: {decoded_price} != {truth['price']}"
                if round_resp is r1:
                    naive_samples.append((raw_item["salary_pua"].encode("unicode_escape").decode(), naive_dom_price))
                out_list.append(
                    {
                        "id": raw_item["id"],
                        "title": raw_item["title"],
                        "salary": decoded_salary,
                        "price": decoded_price,
                    }
                )

        print("[L24 动态PUA字体映射 + CSS坐标偏移靶场] 两轮随机字体还原 PASS")
        print(f"  字体动态验证 : Round1 != Round2 码点表 (硬套旧表会误读 '{stale_wrong}' 而非 '{GROUND_TRUTH_LISTINGS[0]['salary']}')")
        print(f"  肉眼/正则踩坑: 首条原始 PUA={naive_samples[0][0]} | DOM乱序假价格=¥{naive_samples[0][1]}")
        print(f"  动态还原结果 : 2 轮共 {len(restored_r1) + len(restored_r2)} 条全部 100% 精准匹配真值，样本:")
        for idx, row in enumerate(restored_r1, start=1):
            print(f"    {idx}. [{row['id']}] {row['title']} | 薪资 {row['salary']} | 课程价 ¥{row['price']}")
    finally:
        server.shutdown()
        server.server_close()


if __name__ == "__main__":
    main()
