"""
L39 实战验证脚本：加密不透明游标（next_cursor）+ 防跳页校验 + 断线续采 Checkpoint 实战

运行方式（在仓库根目录）：
    .venv/Scripts/python.exe 02_js_reverse/cases/L39_encrypted_cursor_checkpoint_lab/mock_server_and_client.py

本脚本 100% 本地自闭环（绑定 127.0.0.1 随机空闲端口，绕过系统代理，零仓库残留）：
    1. 启动模拟瀑布流接口 `GET /api/feed?cursor=<opaque_b64>&ts=...&sign=...`（5 页 × 5 条 = 25 条唯一记录）；
    2. 跨语言互验：Python 与 Node (`cursor_signer.js` via `NodeRunner`) 签名与游标解析 100% 逐字节一致；
    3. 负向验证：缺签名 -> `HTTP 403`；篡改/私自截断末尾 `=` 的游标 -> `HTTP 400 invalid_cursor`；
    4. 模拟断线续采（全在系统临时目录 `tempfile.TemporaryDirectory()` 内完成，仓库零垃圾）：
       - 阶段 1：拉取第 1–2 页（10 条），将 `{next_cursor, fetched_ids, items}` 写入 `checkpoint.json` 后主动中断；
       - 阶段 2：重新加载 `checkpoint.json`，从上次保存的 `next_cursor` 续采第 3–5 页（15 条），
         最终验证 **25/25 条全量唯一、0 重复、0 漏采**！
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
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

CASE_DIR = Path(__file__).resolve().parent
JS_REVERSE_ROOT = CASE_DIR.parents[1]
if str(JS_REVERSE_ROOT) not in sys.path:
    sys.path.insert(0, str(JS_REVERSE_ROOT))

from toolkit.node_runner import NodeRunner

SIGNER_JS = CASE_DIR / "cursor_signer.js"

CURSOR_SALT = "L39_CURSOR_SALT_2026"
CURSOR_HMAC_SECRET = b"L39_CURSOR_HMAC_SECRET_2026"
CURSOR_AES_KEY = b"L39_CURSOR_KEY26"
CURSOR_AES_IV = b"L39_CURSOR_IV026"
BATCH_ID = "feed_b2b_2026"
PAGE_SIZE = 5

MOCK_FEED_ITEMS: list[dict[str, Any]] = [
    {"id": f"FEED-{i:03d}", "title": f"B2B 行业供需动态 #{i:02d}", "views": 1200 + i * 73}
    for i in range(1, 26)
]


def encrypt_cursor_py(cursor_obj: dict[str, Any]) -> str:
    raw = json.dumps(cursor_obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    cipher = AES.new(CURSOR_AES_KEY, AES.MODE_CBC, CURSOR_AES_IV)
    return base64.b64encode(cipher.encrypt(pad(raw, 16))).decode("ascii")


def decrypt_cursor_py(cursor_b64: str) -> dict[str, Any]:
    # 严格校验 Base64 合法性（若客户端私自 rstrip('=') 或篡改字节将立刻触发异常）
    raw = base64.b64decode(cursor_b64.encode("ascii"), validate=True)
    if len(raw) == 0 or len(raw) % 16 != 0:
        raise ValueError("invalid cursor block length")
    plain = unpad(AES.new(CURSOR_AES_KEY, AES.MODE_CBC, CURSOR_AES_IV).decrypt(raw), 16)
    obj = json.loads(plain.decode("utf-8"))
    if obj.get("batch_id") != BATCH_ID or "offset" not in obj:
        raise ValueError("cursor payload corrupted")
    return obj


def sign_cursor_query_py(cursor_str: str, ts: int) -> dict[str, Any]:
    canonical = f"{cursor_str}|{ts}|{CURSOR_SALT}"
    sig = hmac.new(CURSOR_HMAC_SECRET, canonical.encode("utf-8"), hashlib.sha256).hexdigest()
    return {"cursor": cursor_str, "ts": ts, "sign": sig}


class _CursorFeedHandler(BaseHTTPRequestHandler):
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
        if parsed.path != "/api/feed":
            self._send_json(404, {"code": 404, "error": "not_found"})
            return

        qs = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
        cursor_str = str(qs.get("cursor", [""])[0])
        ts_raw = str(qs.get("ts", ["0"])[0])
        got_sign = str(qs.get("sign", [""])[0]).strip().lower()

        if not ts_raw.isdigit() or not got_sign:
            self._send_json(403, {"code": 403, "error": "missing_sign"})
            return

        ts_val = int(ts_raw)
        expected = sign_cursor_query_py(cursor_str, ts_val)["sign"]
        if not hmac.compare_digest(got_sign, expected):
            self._send_json(403, {"code": 403, "error": "invalid_sign"})
            return

        if cursor_str == "":
            offset = 0
        else:
            try:
                cur_data = decrypt_cursor_py(cursor_str)
                if int(cur_data.get("exp", 0)) < int(time.time()):
                    self._send_json(400, {"code": 400, "error": "cursor_expired"})
                    return
                offset = int(cur_data["offset"])
            except Exception:
                self._send_json(400, {"code": 400, "error": "invalid_cursor"})
                return

        items = MOCK_FEED_ITEMS[offset : offset + PAGE_SIZE]
        next_offset = offset + len(items)
        has_more = next_offset < len(MOCK_FEED_ITEMS)
        next_cursor = (
            encrypt_cursor_py(
                {
                    "offset": next_offset,
                    "last_id": items[-1]["id"],
                    "batch_id": BATCH_ID,
                    "exp": int(time.time()) + 300,
                }
            )
            if has_more
            else None
        )
        self._send_json(
            200,
            {
                "code": 0,
                "items": items,
                "has_more": has_more,
                "next_cursor": next_cursor,
            },
        )


def _get_feed(base_url: str, params: dict[str, Any]) -> tuple[int, dict[str, Any]]:
    qs = urllib.parse.urlencode(params)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(f"{base_url}/api/feed?{qs}", timeout=5) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as err:
        return err.code, json.loads(err.read().decode("utf-8"))


def main() -> None:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")

    node = NodeRunner(SIGNER_JS)

    # 1) Python vs Node 跨语言游标加解密与 HMAC 签名一致性验算
    sample_cur_obj = {"offset": 5, "last_id": "FEED-005", "batch_id": BATCH_ID, "exp": 1900000000}
    py_cur = encrypt_cursor_py(sample_cur_obj)
    node_cur = node.call("encryptCursor", sample_cur_obj)
    assert py_cur == node_cur and node.call("decryptCursor", py_cur) == sample_cur_obj
    assert sign_cursor_query_py(py_cur, 1700000000) == node.call("signCursorQuery", py_cur, 1700000000)

    server = ThreadingHTTPServer(("127.0.0.1", 0), _CursorFeedHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base_url = f"http://127.0.0.1:{port}"

    try:
        now_ts = int(time.time())

        # 2) 负向验证 A：缺签名 -> HTTP 403
        st_unauth, _ = _get_feed(base_url, {"cursor": "", "ts": now_ts})
        assert st_unauth == 403

        # 3) 负向验证 B：私自把不透明游标截掉末尾 '=' 或篡改 -> 即使重算签名也返回 HTTP 400 invalid_cursor
        tampered_cur = py_cur.rstrip("=")[:-2] + "!!"
        st_bad_cur, body_bad_cur = _get_feed(base_url, sign_cursor_query_py(tampered_cur, now_ts))
        assert st_bad_cur == 400 and body_bad_cur.get("error") == "invalid_cursor"

        # 4) 断线续采 Checkpoint 实战（全在临时目录中执行，零仓库残留）
        with tempfile.TemporaryDirectory(prefix="l39_cursor_ckpt_") as tmp_dir:
            ckpt_file = Path(tmp_dir) / "checkpoint.json"

            # === Phase 1：采集第 1–2 页后模拟中断并落盘 checkpoint.json ===
            cursor = ""
            p1_items: list[dict[str, Any]] = []
            seen_ids: set[str] = set()
            for page_idx in range(1, 3):
                st, resp = _get_feed(base_url, sign_cursor_query_py(cursor, now_ts + page_idx))
                assert st == 200 and resp["code"] == 0
                for it in resp["items"]:
                    if it["id"] not in seen_ids:
                        seen_ids.add(it["id"])
                        p1_items.append(it)
                cursor = str(resp["next_cursor"])

            ckpt_file.write_text(
                json.dumps(
                    {
                        "next_cursor": cursor,
                        "fetched_ids": sorted(seen_ids),
                        "items": p1_items,
                        "pages_done": 2,
                    },
                    ensure_ascii=False,
                ),
                encoding="utf-8",
            )
            assert len(p1_items) == 10

            # === Phase 2：重新加载 checkpoint.json，从断点游标续采第 3–5 页 ===
            saved = json.loads(ckpt_file.read_text(encoding="utf-8"))
            resumed_cursor: str | None = saved["next_cursor"]
            all_items: list[dict[str, Any]] = list(saved["items"])
            resumed_seen: set[str] = set(saved["fetched_ids"])
            resumed_pages = 0

            while resumed_cursor is not None:
                resumed_pages += 1
                # 第 3 页使用 NodeRunner 签名，第 4–5 页使用纯 Python，顺带验证双端无缝续接
                params = (
                    node.call("signCursorQuery", resumed_cursor, now_ts + 10 + resumed_pages)
                    if resumed_pages == 1
                    else sign_cursor_query_py(resumed_cursor, now_ts + 10 + resumed_pages)
                )
                st, resp = _get_feed(base_url, params)
                assert st == 200 and resp["code"] == 0
                for it in resp["items"]:
                    if it["id"] not in resumed_seen:
                        resumed_seen.add(it["id"])
                        all_items.append(it)
                resumed_cursor = resp["next_cursor"] if resp["has_more"] else None

            expected_ids = [f"FEED-{i:03d}" for i in range(1, 26)]
            got_ids = [it["id"] for it in all_items]
            assert got_ids == expected_ids, f"续采结果不完整或乱序: len={len(got_ids)}"

        print("[L39 加密不透明游标分页 + 断线续采 Checkpoint 实战] PASS")
        print("  跨语言互验     : Python == Node (AES 加密游标 & HMAC-SHA256 100% 逐字节一致)")
        print(f"  负向拦截验证   : 缺签名 -> HTTP {st_unauth} | 破坏游标 -> HTTP {st_bad_cur} ({body_bad_cur['error']})")
        print("  断线续采闭环   : Phase1 采 P1-P2(10条) 写 checkpoint -> Phase2 读断点续采 P3-P5(15条)")
        print(f"  完整性终验     : 共 25/25 条全量唯一 (0重复, 0漏采) | 首={got_ids[0]}, 尾={got_ids[-1]}")
    finally:
        server.shutdown()
        server.server_close()


if __name__ == "__main__":
    main()
