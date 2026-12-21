"""
L55 实战验证脚本：SourceMap Base64-VLQ 还原定位 + 网站前端 v1->v2 改版 15 秒 Diff 热修靶场

运行方式（在仓库根目录）：
    .venv/Scripts/python.exe 02_js_reverse/cases/L55_sourcemap_and_minified_diff_lab/mock_server_and_client.py

本脚本 100% 本地自闭环（绑定 127.0.0.1 随机空闲端口，绕过系统代理，零临时文件残留）：
    1. 启动双版本模拟站点：
       - `GET /api/v1/items?page=<p>&ts=<ts>`       （旧版校验 `X-Sig-V1` + `SALT_V1_2025`）
       - `GET /api/v2/items?page=<p>&ts=<ts>&ver=2` （改版升级 `X-Sig-V2` + `SALT_V2_2026` + `&ver=2`）
    2. 模拟真实生产报警：老爬虫在 `/api/v1/items` 仍返回 200，切到改版后的 `/api/v2/items` 立刻吃 HTTP 403；
    3. SourceMap Base64-VLQ 秒定位：解析内存版 `site_v2.js.map`，把压缩代码偏移量反查回 `src/api/signer.ts` 第 2/3/5 行原符号；
    4. 15 秒 Diff 热修：自动比对 `site_v1_min.js` vs `site_v2_min.js` 揪出新盐值/新 Header/新参数，
       热修 Python 签名函数并与 `NodeRunner(site_v2_min.js)` 逐字节对齐，重新采集 `/api/v2/items` 两页全部 HTTP 200！
"""

from __future__ import annotations

import hashlib
import hmac
import json
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

CASE_DIR = Path(__file__).resolve().parent
JS_REVERSE_ROOT = CASE_DIR.parents[1]
for p in (str(CASE_DIR), str(JS_REVERSE_ROOT)):
    if p not in sys.path:
        sys.path.insert(0, p)

from sourcemap_vlq import build_demo_v2_sourcemap, diff_minified_js, lookup_original_position
from toolkit.node_runner import NodeRunner

V1_JS = CASE_DIR / "site_v1_min.js"
V2_JS = CASE_DIR / "site_v2_min.js"

MOCK_ITEMS: list[dict[str, Any]] = [
    {"id": f"HOT-{i:02d}", "title": title}
    for i, title in enumerate(
        [
            "SourceMap Base64-VLQ 坐标回溯",
            "压缩单行 JS 字符串字面量 Diff",
            "15 秒外科手术式改版热修",
            "Golden Fixture 双端回归校验",
            "零停机平滑迁移 v1 -> v2 接口",
            "全套 55 关生产维护收官验证",
        ],
        start=1,
    )
]


def sign_v1_py(page: int, ts: int) -> dict[str, str]:
    raw = f"page={page}&ts={ts}&salt=SALT_V1_2025"
    return {"X-Sig-V1": hashlib.sha256(raw.encode("utf-8")).hexdigest(), "X-Ts": str(ts)}


def sign_v2_hotfixed_py(page: int, ts: int, *, salt: str, header_name: str, ver: str) -> dict[str, str]:
    raw = f"page={page}&ts={ts}&ver={ver}&salt={salt}"
    return {header_name: hashlib.sha256(raw.encode("utf-8")).hexdigest(), "X-Ts": str(ts)}


class _VersionedSiteHandler(BaseHTTPRequestHandler):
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
        qs = urllib.parse.parse_qs(parsed.query)
        try:
            page = int(qs.get("page", ["1"])[0])
            ts = int(qs.get("ts", ["0"])[0])
        except ValueError:
            self._send_json(400, {"code": 400, "msg": "bad query"})
            return

        if parsed.path == "/api/v1/items":
            got = str(self.headers.get("X-Sig-V1", "")).strip()
            exp = sign_v1_py(page, ts)["X-Sig-V1"]
            if not hmac.compare_digest(got, exp):
                self._send_json(403, {"code": 403, "msg": "invalid X-Sig-V1"})
                return
            self._send_json(200, {"code": 0, "ver": 1, "items": MOCK_ITEMS[:3]})
            return

        if parsed.path == "/api/v2/items":
            ver = str(qs.get("ver", [""])[0])
            got = str(self.headers.get("X-Sig-V2", "")).strip()
            exp = sign_v2_hotfixed_py(page, ts, salt="SALT_V2_2026", header_name="X-Sig-V2", ver="2")["X-Sig-V2"]
            if ver != "2" or not hmac.compare_digest(got, exp):
                self._send_json(403, {"code": 403, "msg": "v2 upgrade requires X-Sig-V2 + ver=2 + SALT_V2_2026"})
                return
            start = (page - 1) * 3
            self._send_json(200, {"code": 0, "ver": 2, "items": MOCK_ITEMS[start : start + 3]})
            return

        self._send_json(404, {"code": 404, "msg": "not found"})


def _get_json(url: str, headers: dict[str, str]) -> tuple[int, dict[str, Any]]:
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    req = urllib.request.Request(url, headers=headers, method="GET")
    try:
        with opener.open(req, timeout=5) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as err:
        return err.code, json.loads(err.read().decode("utf-8"))


def main() -> None:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")

    server = ThreadingHTTPServer(("127.0.0.1", 0), _VersionedSiteHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base_url = f"http://127.0.0.1:{port}"

    try:
        now_ts = int(time.time())

        # 1) 旧版爬虫在 v1 接口正常，但打到改版后的 v2 接口立刻吃 HTTP 403
        v1_hdrs = sign_v1_py(1, now_ts)
        st_v1_ok, _ = _get_json(f"{base_url}/api/v1/items?page=1&ts={now_ts}", v1_hdrs)
        st_v2_fail, _ = _get_json(f"{base_url}/api/v2/items?page=1&ts={now_ts}", v1_hdrs)
        assert st_v1_ok == 200 and st_v2_fail == 403

        # 2) SourceMap v3 Base64-VLQ 定位原 TypeScript 源码与符号名
        v1_code = V1_JS.read_text(encoding="utf-8").strip()
        v2_code = V2_JS.read_text(encoding="utf-8").strip()
        smap = build_demo_v2_sourcemap(v2_code)
        salt_loc = lookup_original_position(smap, 1, v2_code.index('"SALT_V2_2026"'))
        fn_loc = lookup_original_position(smap, 1, v2_code.index("function g("))
        assert salt_loc is not None and salt_loc["name"] == "SIGN_SALT" and salt_loc["orig_line"] == 2
        assert fn_loc is not None and fn_loc["name"] == "buildSignedHeaders" and fn_loc["orig_line"] == 5

        # 3) 自动 Diff site_v1_min.js vs site_v2_min.js 提取改版变更项
        diff = diff_minified_js(v1_code, v2_code)
        pair_map = dict(diff["changed_pairs"])
        new_salt = pair_map["SALT_V1_2025"]
        new_hdr = pair_map["X-Sig-V1"]
        new_ver = "2"
        assert "&ver=" in diff["added_literals"]

        # 4) 热修后的 Python v2 签名器与 NodeRunner(site_v2_min.js) 双端对齐并恢复采集 2 页 HTTP 200
        node_v2 = NodeRunner(V2_JS)
        py_v2_p1 = sign_v2_hotfixed_py(1, now_ts, salt=new_salt, header_name=new_hdr, ver=new_ver)
        js_v2_p1 = node_v2.call("buildHeaders", 1, now_ts)
        assert py_v2_p1 == js_v2_p1, f"热修 Python 与 site_v2_min.js 不一致: {py_v2_p1} vs {js_v2_p1}"

        st_p1, resp_p1 = _get_json(f"{base_url}/api/v2/items?page=1&ts={now_ts}&ver={new_ver}", py_v2_p1)
        js_v2_p2 = node_v2.call("buildHeaders", 2, now_ts + 1)
        st_p2, resp_p2 = _get_json(f"{base_url}/api/v2/items?page=2&ts={now_ts + 1}&ver={new_ver}", js_v2_p2)
        assert st_p1 == 200 and st_p2 == 200

        all_items = resp_p1["items"] + resp_p2["items"]
        assert len(all_items) == 6

        print("[L55 SourceMap Base64-VLQ 定位 + 网站 v1->v2 改版 15 秒 Diff 热修实战] PASS")
        print(f"  改版报警现象   : 旧版爬虫打 /api/v1/items -> HTTP {st_v1_ok} | 打 /api/v2/items -> HTTP {st_v2_fail}")
        print(
            f"  VLQ 源码回溯   : col={salt_loc['gen_col']} -> {salt_loc['source']}:{salt_loc['orig_line']} ({salt_loc['name']}) | "
            f"fn -> line {fn_loc['orig_line']} ({fn_loc['name']})"
        )
        print(f"  自动 Diff 定位 : {diff['changed_pairs']} + 新增参数 '&ver={new_ver}'")
        print(
            f"  热修恢复采集   : Py == site_v2_min.js 100% 一致 | /api/v2/items P1/P2 全部 HTTP 200 (共 {len(all_items)} 条)"
        )
    finally:
        server.shutdown()
        server.server_close()


if __name__ == "__main__":
    main()
