"""
L25 实战案例：Canvas 切片混淆内容图片 + JS 种子洗牌算法逆向重组靶场（纯内存 Pillow，零脏文件）

运行方式（在仓库根目录）：
    .venv/Scripts/python.exe 02_js_reverse/cases/L25_canvas_tile_descramble_lab/mock_server_and_client.py

合规定位：仅针对内容站/图文卡片切片混淆图片的逆向还原教学，绝非验证码！
验证流程：
    1. 服务端在内存中用 Pillow 绘制一张 240x160 彩色编号内容卡片，并用洗牌算法打乱 4x4=16 个图块；
    2. 客户端拉取元数据与混淆 PNG，验证纯 Python `>>> 0` 算法与 Node `tile_shuffle.js` 16/16 排列完全一致；
    3. 用 Pillow 反向重组全部 16 块切片，断言重组图与原始真值图 38,400/38,400 像素 100% 逐像素一致！
"""

from __future__ import annotations

import io
import json
import sys
import threading
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from PIL import Image, ImageDraw

MODULE_ROOT = Path(__file__).resolve().parents[2]
if str(MODULE_ROOT) not in sys.path:
    sys.path.insert(0, str(MODULE_ROOT))

from toolkit.node_runner import NodeRunner

CASE_DIR = Path(__file__).resolve().parent
TILE_SHUFFLE_JS = CASE_DIR / "tile_shuffle.js"

IMAGE_ID = "card_2026_01"
SEED = "shuf_9821"
COLS = 4
ROWS = 4
IMG_W = 240
IMG_H = 160


def fnv1a_32_py(text: str) -> int:
    """纯 Python 32 位无符号 FNV-1a（关键：每步乘法后必须 & 0xFFFFFFFF 模拟 JS Math.imul + >>> 0！）"""
    h = 0x811C9DC5
    for b in text.encode("utf-8"):
        h ^= b
        h = (h * 0x01000193) & 0xFFFFFFFF
    return h


def next_xorshift32_py(state: int) -> int:
    x = state & 0xFFFFFFFF
    x = (x ^ ((x << 13) & 0xFFFFFFFF)) & 0xFFFFFFFF
    x = (x ^ (x >> 17)) & 0xFFFFFFFF
    x = (x ^ ((x << 5) & 0xFFFFFFFF)) & 0xFFFFFFFF
    return x


def compute_tile_order_py(image_id: str, seed: str, cols: int = 4, rows: int = 4) -> list[int]:
    total = cols * rows
    state = fnv1a_32_py(f"{image_id}:{seed}") or 0x9E3779B9
    order = list(range(total))
    for i in range(total - 1, 0, -1):
        state = next_xorshift32_py(state)
        j = state % (i + 1)
        order[i], order[j] = order[j], order[i]
    return order


def render_original_card() -> Image.Image:
    """在内存中绘制一张 240x160 的 16 格高区分度编号商品价格卡片"""
    img = Image.new("RGB", (IMG_W, IMG_H), (245, 247, 250))
    draw = ImageDraw.Draw(img)
    tile_w = IMG_W // COLS
    tile_h = IMG_H // ROWS

    for idx in range(COLS * ROWS):
        r, c = divmod(idx, COLS)
        x0, y0 = c * tile_w, r * tile_h
        # 为每个图块分配独一无二的 RGB 渐变底色 + 边框 + 序号文字，保证错位必被像素校验抓出
        bg = (40 + c * 50, 70 + r * 45, 210 - idx * 10)
        draw.rectangle([x0, y0, x0 + tile_w - 1, y0 + tile_h - 1], fill=bg, outline=(255, 255, 255))
        draw.text((x0 + 14, y0 + 12), f"T{idx:02d}", fill=(255, 255, 255))
    return img


def scramble_image(orig: Image.Image, order: list[int], cols: int, rows: int) -> Image.Image:
    """按 order[dstIdx] = srcIdx 把原图切片打乱成混淆图"""
    tile_w = orig.width // cols
    tile_h = orig.height // rows
    scrambled = Image.new("RGB", orig.size)
    for dst_idx, src_idx in enumerate(order):
        sr, sc = divmod(src_idx, cols)
        dr, dc = divmod(dst_idx, cols)
        tile = orig.crop((sc * tile_w, sr * tile_h, (sc + 1) * tile_w, (sr + 1) * tile_h))
        scrambled.paste(tile, (dc * tile_w, dr * tile_h))
    return scrambled


def descramble_image(scrambled: Image.Image, order: list[int], cols: int, rows: int) -> Image.Image:
    """逆向还原：把混淆图第 dstIdx 格裁出来，贴回原图第 srcIdx 格！"""
    tile_w = scrambled.width // cols
    tile_h = scrambled.height // rows
    restored = Image.new("RGB", scrambled.size)
    for dst_idx, src_idx in enumerate(order):
        sr, sc = divmod(src_idx, cols)
        dr, dc = divmod(dst_idx, cols)
        tile = scrambled.crop((dc * tile_w, dr * tile_h, (dc + 1) * tile_w, (dr + 1) * tile_h))
        restored.paste(tile, (sc * tile_w, sr * tile_h))
    return restored


def _image_to_png_bytes(img: Image.Image) -> bytes:
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()


def _make_handler(scrambled_png: bytes) -> type[BaseHTTPRequestHandler]:
    class _CanvasCardHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def do_GET(self) -> None:
            if self.path.startswith("/api/card/meta"):
                body = json.dumps(
                    {
                        "image_id": IMAGE_ID,
                        "seed": SEED,
                        "cols": COLS,
                        "rows": ROWS,
                        "image_url": f"/media/{IMAGE_ID}.png",
                    }
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return

            if self.path == f"/media/{IMAGE_ID}.png":
                self.send_response(200)
                self.send_header("Content-Type", "image/png")
                self.send_header("Content-Length", str(len(scrambled_png)))
                self.end_headers()
                self.wfile.write(scrambled_png)
                return

            self.send_response(404)
            self.end_headers()

    return _CanvasCardHandler


def _http_get(url: str) -> bytes:
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(url, timeout=5) as resp:
        assert resp.status == 200
        return resp.read()


def main() -> None:
    orig_img = render_original_card()
    orig_png = _image_to_png_bytes(orig_img)
    true_order = compute_tile_order_py(IMAGE_ID, SEED, COLS, ROWS)
    scrambled_img = scramble_image(orig_img, true_order, COLS, ROWS)
    scrambled_png = _image_to_png_bytes(scrambled_img)

    server = ThreadingHTTPServer(("127.0.0.1", 0), _make_handler(scrambled_png))
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base_url = f"http://127.0.0.1:{port}"

    try:
        # 1) 拉取图片元数据与混淆后的 PNG 字节
        meta = json.loads(_http_get(f"{base_url}/api/card/meta?id={IMAGE_ID}").decode("utf-8"))
        fetched_scrambled_bytes = _http_get(f"{base_url}{meta['image_url']}")
        assert fetched_scrambled_bytes != orig_png, "混淆图与原图字节不应相同"

        # 2) 验证纯 Python `>>> 0` 洗牌排列 == Node tile_shuffle.js 16/16 完全一致！
        py_order = compute_tile_order_py(meta["image_id"], meta["seed"], meta["cols"], meta["rows"])
        js_res = NodeRunner(TILE_SHUFFLE_JS).call(
            "computeTileOrder", meta["image_id"], meta["seed"], meta["cols"], meta["rows"]
        )
        assert py_order == js_res["order"], f"Py 与 Node 切片排列不一致: {py_order} vs {js_res['order']}"

        # 3) 用 Pillow 纯内存反向拼回原图并逐像素核对！
        fetched_img = Image.open(io.BytesIO(fetched_scrambled_bytes)).convert("RGB")
        restored_img = descramble_image(fetched_img, py_order, meta["cols"], meta["rows"])

        total_pixels = IMG_W * IMG_H
        orig_raw = orig_img.tobytes()
        scram_raw = fetched_img.tobytes()
        rest_raw = restored_img.tobytes()

        diff_before = sum(1 for i in range(0, len(orig_raw), 3) if orig_raw[i : i + 3] != scram_raw[i : i + 3])
        diff_after = sum(1 for i in range(0, len(orig_raw), 3) if orig_raw[i : i + 3] != rest_raw[i : i + 3])
        assert diff_before > total_pixels // 2, "混淆图像素差异过低"
        assert diff_after == 0, f"重组后仍有 {diff_after} 个像素不一致！"

        print("[L25 Canvas 切片混淆内容图片重组靶场 | Pillow + JS] 逐像素还原 PASS")
        print(f"  卡片规格   : {IMG_W}x{IMG_H} ({COLS}x{ROWS}=16 块切片) | 纯内存重组，0 磁盘脏文件")
        print(f"  跨端洗牌   : Python(& 0xFFFFFFFF) == Node(>>> 0) 16/16 排列一致 PASS")
        print(f"  洗牌顺序   : {py_order[:8]} ... (共 16 格)")
        print(f"  像素校验   : 混淆时错位 {diff_before}/{total_pixels} 像素 -> 重组后差异 {diff_after}/{total_pixels} 像素 (100% 完美还原!)")
    finally:
        server.shutdown()
        server.server_close()


if __name__ == "__main__":
    main()
