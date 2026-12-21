"""
L59 实战验证脚本：动态 SVG <path> 折线图坐标反算 + CSS Sprite 图标偏移映射靶场

运行方式（在仓库根目录）：
    .venv/Scripts/python.exe 02_js_reverse/cases/L59_svg_path_and_css_sprite_data_lab/mock_server_and_client.py

本脚本 100% 本地自闭环（零外部依赖，绑定 127.0.0.1 随机空闲端口，绕过系统代理）：
    1. 启动本地动态图表服务 `GET /trend?round=1|2`，两轮采用完全不同的 Y 轴量程（180~340 vs 950~1350）
       与不同的 CSS Sprite 偏移网格，返回纯 SVG `<path>`（含 M/L/H/V 命令）与空文本 `<span>` 图标徽章；
    2. 实证新手痛点：用常规去标签文本提取只能抓到 0 个历史价格与 0 个星级评分；
    3. 使用 `svg_sprite_parser.py` 动态解析 Y 轴刻度、反算 SVG 像素坐标、查表还原 CSS Sprite 偏移 ->
       验证两轮全部 14 个历史价位误差 < 0.01，全部 6 个评分徽章 100% 精确还原（HTTP 200）！
"""

from __future__ import annotations

import re
import sys
import threading
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

CASE_DIR = Path(__file__).resolve().parent
if str(CASE_DIR) not in sys.path:
    sys.path.insert(0, str(CASE_DIR))

from svg_sprite_parser import extract_chart_and_sprites

PLOT_TOP = 20.0
PLOT_BOTTOM = 180.0

ROUND_FIXTURES: dict[int, dict[str, Any]] = {
    1: {
        "y_min": 180.0,
        "y_max": 340.0,
        # 注意第 3 个点与第 2 个点同价（生成 H 水平命令），第 5 个点同 X 跳变（生成 V 垂直命令）
        "true_prices": [210.0, 250.0, 250.0, 290.0, 315.0, 275.0, 305.0],
        "sprite_legend": {
            "5.0星 (S级)": (-16, -16),
            "4.5星 (A级)": (-32, -16),
            "4.0星 (B级)": (-48, -16),
        },
        "sku_ratings": {
            "SKU-101": "5.0星 (S级)",
            "SKU-102": "4.5星 (A级)",
            "SKU-103": "4.0星 (B级)",
        },
    },
    2: {
        "y_min": 950.0,
        "y_max": 1350.0,
        "true_prices": [1010.0, 1120.0, 1120.0, 1245.5, 1190.0, 1295.0, 1320.25],
        # 第 2 轮故意更换 CSS Sprite 网格偏移，验证动态解析不写死坐标！
        "sprite_legend": {
            "5.0星 (S级)": (-64, -32),
            "4.5星 (A级)": (-80, -32),
            "4.0星 (B级)": (-96, -32),
        },
        "sku_ratings": {
            "SKU-201": "4.0星 (B级)",
            "SKU-202": "5.0星 (S级)",
            "SKU-203": "4.5星 (A级)",
        },
    },
}


def _value_to_y(val: float, y_min: float, y_max: float) -> float:
    return PLOT_TOP + ((y_max - val) / (y_max - y_min)) * (PLOT_BOTTOM - PLOT_TOP)


def render_trend_html(round_no: int) -> str:
    cfg = ROUND_FIXTURES[round_no]
    y_min = cfg["y_min"]
    y_max = cfg["y_max"]
    prices = cfg["true_prices"]
    xs = [40.0, 144.0, 248.0, 352.0, 352.0, 456.0, 560.0]
    ys = [_value_to_y(v, y_min, y_max) for v in prices]

    # 故意混用 M / L / H / V 4 种真实 SVG 路径指令
    d_cmds = [
        f"M {xs[0]:.2f},{ys[0]:.2f}",
        f"L {xs[1]:.2f},{ys[1]:.2f}",
        f"H {xs[2]:.2f}",             # 同价水平延展
        f"L {xs[3]:.2f},{ys[3]:.2f}",
        f"V {ys[4]:.2f}",             # 同横坐标盘中跳变
        f"L {xs[5]:.2f},{ys[5]:.2f}",
        f"L {xs[6]:.2f},{ys[6]:.2f}",
    ]
    d_str = " ".join(d_cmds)

    css_rules = "\n".join(
        f'    .sprite-map[data-label="{label}"] {{ background-position: {bx}px {by}px; }}'
        for label, (bx, by) in cfg["sprite_legend"].items()
    )
    badge_spans = "\n".join(
        f'    <div class="card">{sku}: <span class="ico-badge" data-sku="{sku}" '
        f'style="background-position: {cfg["sprite_legend"][rating][0]}px {cfg["sprite_legend"][rating][1]}px"></span></div>'
        for sku, rating in cfg["sku_ratings"].items()
    )

    return f"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8" />
  <title>价格趋势图 Round {round_no}</title>
  <style>
{css_rules}
  </style>
</head>
<body>
  <svg id="trend-chart" viewBox="0 0 600 200" xmlns="http://www.w3.org/2000/svg">
    <g class="y-axis">
      <text class="y-tick" x="8" y="{PLOT_TOP:.0f}">{y_max:.2f}</text>
      <text class="y-tick" x="8" y="{PLOT_BOTTOM:.0f}">{y_min:.2f}</text>
    </g>
    <path id="price-line" fill="none" stroke="#2563eb" d="{d_str}" />
  </svg>
  <section id="ratings">
{badge_spans}
  </section>
</body>
</html>
"""


class _SvgSpriteHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: Any) -> None:
        return

    def do_GET(self) -> None:
        parsed = urllib.parse.urlsplit(self.path)
        if parsed.path != "/trend":
            self.send_response(404)
            self.end_headers()
            return
        qs = urllib.parse.parse_qs(parsed.query)
        round_no = int(qs.get("round", ["1"])[0])
        if round_no not in ROUND_FIXTURES:
            self.send_response(400)
            self.end_headers()
            return
        html = render_trend_html(round_no).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(html)))
        self.end_headers()
        self.wfile.write(html)


def _fetch_html(url: str) -> tuple[int, str]:
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(url, timeout=5) as resp:
        return resp.status, resp.read().decode("utf-8")


def main() -> None:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")

    server = ThreadingHTTPServer(("127.0.0.1", 0), _SvgSpriteHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base_url = f"http://127.0.0.1:{port}"

    try:
        max_abs_err = 0.0
        r1_out: dict[str, Any] = {}
        r2_out: dict[str, Any] = {}

        for round_no in (1, 2):
            status, html = _fetch_html(f"{base_url}/trend?round={round_no}")
            assert status == 200
            cfg = ROUND_FIXTURES[round_no]

            # 1) 实证常规文本提取失效：正文里既找不到真实价格序列也找不到任何星级文字
            body_only = html.split("<body>", 1)[1]
            plain_text = re.sub(r"<[^>]+>", " ", body_only)
            assert "5.0星" not in plain_text and str(cfg["true_prices"][0]) not in plain_text

            # 2) 用 svg_sprite_parser 动态反算坐标与 Sprite 评级
            parsed = extract_chart_and_sprites(html)
            assert len(parsed["prices"]) == len(cfg["true_prices"])
            for got, truth in zip(parsed["prices"], cfg["true_prices"]):
                err = abs(got - truth)
                max_abs_err = max(max_abs_err, err)
                assert err < 0.01, f"Round {round_no} 反算误差超限: got={got} vs truth={truth}"
            assert parsed["ratings"] == cfg["sku_ratings"], f"Sprite 映射不一致: {parsed['ratings']}"

            if round_no == 1:
                r1_out = parsed
            else:
                r2_out = parsed

        print("[L59 可视化图表与样式防爬 | SVG <path> 坐标反算 + CSS Sprite 映射] PASS")
        print("  常规文本提取对照 : <body> 去标签纯文本命中 0 个价格点 / 0 个星级评分")
        print(
            f"  Round 1 动态量程 : Y=[{r1_out['y_min']:.0f}..{r1_out['y_max']:.0f}] -> 7/7 点反算精确 | "
            f"样本={r1_out['prices'][:4]}"
        )
        print(
            f"  Round 2 动态量程 : Y=[{r2_out['y_min']:.0f}..{r2_out['y_max']:.0f}] -> 7/7 点反算精确 (最大误差 {max_abs_err:.4f} < 0.01)"
        )
        print(f"  CSS Sprite 还原  : Round1+2 共 6/6 评分徽章 100% 匹配 | 示例={r2_out['ratings']}")
    finally:
        server.shutdown()
        server.server_close()


if __name__ == "__main__":
    main()
