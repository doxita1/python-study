"""
L65 — 工程交付质检压轴：自动化「ast_workbench 反混淆 + cipher_trial 验证 + Golden Fixture 双语回归测试框架」

把本仓库最核心的工程质检能力串成一条一键执行的商业交付验收流水线（零额外依赖、零仓库残留文件）：
  Gate 1 · AST 自动化反混淆：调用 `toolkit/ast_workbench.js --passes all --json` 还原 7 层混淆 JS 到临时目录
  Gate 2 · 5 组 Golden Fixture 三引擎回归：验证 原混淆 JS == 反混淆 JS == 纯 Python 100% 逐字节一致
  Gate 3 · 响应密文盲测校验：调用 `toolkit/cipher_trial.py` 自动确认 AES-128-CBC + PKCS7 配方并还原 JSON
  Gate 4 · 联机正反例回归矩阵：本地临时端口服务端验证 3 项反例（篡改签名 403 / 过期时间戳 401 / 损坏密文 400）+ 2 页正向采回 (200)
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import subprocess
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
PROJECT_ROOT = CASE_DIR.parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from toolkit.cipher_trial import trial_decrypt  # noqa: E402
from toolkit.node_runner import NodeRunner  # noqa: E402

OBF_TARGET_JS = CASE_DIR / "obf_client_target.js"
AST_WORKBENCH_JS = PROJECT_ROOT / "toolkit" / "ast_workbench.js"

# 教学演示专用虚拟密钥（非任何真实系统凭证）
SIGN_SECRET = "hmac_qa_salt_2026"
RESP_AES_KEY = "QaRespKey#16Byte"
RESP_AES_IV = "QaRespIv##16Byte"
TIME_WINDOW_SEC = 120

# 5 组确定性 Golden Fixtures（覆盖中文 UTF-8、无序键、数字/布尔值、空关键词、特殊符号）
GOLDEN_FIXTURES: list[dict[str, Any]] = [
    {"name": "F1_中文关键词", "params": {"page": 1, "kw": "咖啡豆", "sort": "desc"}, "ts": 1760000101, "nonce": "gf01"},
    {"name": "F2_键名乱序", "params": {"z_tag": "vip", "a_cat": "tech", "m_limit": 20}, "ts": 1760000102, "nonce": "gf02"},
    {"name": "F3_空字符串边界", "params": {"page": 2, "kw": "", "region": "华东"}, "ts": 1760000103, "nonce": "gf03"},
    {"name": "F4_符号与空格", "params": {"q": "A+B/C 100%", "page": 3}, "ts": 1760000104, "nonce": "gf04"},
    {"name": "F5_单字段极简", "params": {"id": 99001}, "ts": 1760000105, "nonce": "gf05"},
]

MOCK_RECORDS: dict[int, list[dict[str, Any]]] = {
    1: [
        {"sku": "QA-101", "title": "手冲耶加雪菲", "price": 88.0},
        {"sku": "QA-102", "title": "哥伦比亚瑰夏", "price": 168.0},
        {"sku": "QA-103", "title": "云南保山小粒", "price": 62.5},
    ],
    2: [
        {"sku": "QA-201", "title": "巴西喜拉多", "price": 74.0},
        {"sku": "QA-202", "title": "肯尼亚AA水洗", "price": 112.0},
        {"sku": "QA-203", "title": "曼特宁深度烘焙", "price": 95.0},
    ],
}


def py_sign_request(params: dict[str, Any], ts: int | str, nonce: str) -> str:
    """反混淆还原后的纯 Python 等价签名实现。"""
    sorted_keys = sorted(params.keys())
    canonical = "&".join(f"{k}={params[k]}" for k in sorted_keys)
    base = f"{canonical}|ts={ts}|nonce={nonce}|ver=v2"
    digest = hmac.new(SIGN_SECRET.encode("utf-8"), base.encode("utf-8"), hashlib.sha256).hexdigest()[:32]
    return f"qa_v2_{digest}"


def encrypt_aes_cbc_b64(obj: dict[str, Any]) -> str:
    raw = json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    cipher = AES.new(RESP_AES_KEY.encode("utf-8"), AES.MODE_CBC, iv=RESP_AES_IV.encode("utf-8"))
    return base64.b64encode(cipher.encrypt(pad(raw, 16))).decode("ascii")


def decrypt_aes_cbc_b64(cipher_b64: str) -> dict[str, Any]:
    raw = base64.b64decode(cipher_b64.encode("ascii"), validate=True)
    if len(raw) == 0 or len(raw) % 16 != 0:
        raise ValueError("密文长度不是 16 的整数倍")
    cipher = AES.new(RESP_AES_KEY.encode("utf-8"), AES.MODE_CBC, iv=RESP_AES_IV.encode("utf-8"))
    plain = unpad(cipher.decrypt(raw), 16)
    return json.loads(plain.decode("utf-8"))


class QATargetHandler(BaseHTTPRequestHandler):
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
        if self.path != "/api/qa/records":
            self._send_json(404, {"code": 404, "error": "not_found"})
            return

        length = int(self.headers.get("Content-Length", "0"))
        try:
            body = json.loads(self.rfile.read(length).decode("utf-8"))
        except Exception:
            self._send_json(400, {"code": 400, "error": "invalid_json"})
            return

        # 1. 校验可选加密过滤体（损坏密文必须返回 HTTP 400）
        enc_filter = body.get("enc_filter")
        if enc_filter is not None:
            try:
                _ = decrypt_aes_cbc_b64(str(enc_filter))
            except Exception:
                self._send_json(400, {"code": 400, "error": "corrupted_cipher_payload"})
                return

        params = body.get("params") or {}
        ts_raw = self.headers.get("X-QA-Ts", "")
        nonce = self.headers.get("X-QA-Nonce", "")
        client_sign = self.headers.get("X-QA-Sign", "")

        try:
            ts_int = int(ts_raw)
        except ValueError:
            self._send_json(401, {"code": 401, "error": "invalid_timestamp"})
            return

        # 2. 校验时间窗（超时返回 HTTP 401）
        now_ts = int(time.time())
        if abs(now_ts - ts_int) > TIME_WINDOW_SEC:
            self._send_json(401, {"code": 401, "error": "timestamp_expired"})
            return

        # 3. 校验 HMAC 签名（篡改签名返回 HTTP 403）
        expected_sign = py_sign_request(params, ts_int, nonce)
        if not hmac.compare_digest(expected_sign, client_sign):
            self._send_json(403, {"code": 403, "error": "invalid_signature"})
            return

        page = int(params.get("page", 1))
        items = MOCK_RECORDS.get(page, [])
        enc_data = encrypt_aes_cbc_b64({"page": page, "count": len(items), "items": items})
        self._send_json(200, {"code": 200, "page": page, "enc_data": enc_data})


def post_json(
    opener: urllib.request.OpenerDirector,
    url: str,
    payload: dict[str, Any],
    headers: dict[str, str],
) -> tuple[int, dict[str, Any]]:
    raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=raw,
        headers={"Content-Type": "application/json; charset=utf-8", **headers},
        method="POST",
    )
    try:
        with opener.open(req, timeout=5) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read().decode("utf-8"))


def run_ast_workbench(in_js: Path, out_js: Path) -> dict[str, Any]:
    if not AST_WORKBENCH_JS.exists():
        raise FileNotFoundError(f"未找到 AST 工作台脚本: {AST_WORKBENCH_JS}")
    proc = subprocess.run(
        [
            "node",
            str(AST_WORKBENCH_JS),
            "--in",
            str(in_js),
            "--out",
            str(out_js),
            "--passes",
            "all",
            "--json",
        ],
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=20,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"ast_workbench.js 执行失败 (rc={proc.returncode}): {proc.stderr.strip() or proc.stdout.strip()}")
    result = json.loads(proc.stdout.strip())
    if not result.get("ok") or not out_js.exists():
        raise RuntimeError(f"ast_workbench.js 返回异常: {result}")
    return result


def main() -> None:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")

    server = ThreadingHTTPServer(("127.0.0.1", 0), QATargetHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    api_url = f"http://127.0.0.1:{port}/api/qa/records"

    try:
        # 全部反混淆临时产物严格写入系统临时目录，退出后自动销毁，不在仓库留下任何垃圾文件
        with tempfile.TemporaryDirectory(prefix="l65_qa_harness_") as tmp_dir:
            clean_js = Path(tmp_dir) / "clean_client_target.js"

            # ---------------- Gate 1: AST 多 Pass 自动反混淆 ----------------
            wb_report = run_ast_workbench(OBF_TARGET_JS, clean_js)
            stats = wb_report["stats"]
            passes_run = wb_report["passes_run"]
            assert stats["nodes_after"] < stats["nodes_before"], (
                f"反混淆后 AST 节点数应减少: before={stats['nodes_before']}, after={stats['nodes_after']}"
            )

            # ---------------- Gate 2: 5 组 Golden Fixture 三引擎逐字节回归 ----------------
            obf_runner = NodeRunner(OBF_TARGET_JS)
            clean_runner = NodeRunner(clean_js)
            for fx in GOLDEN_FIXTURES:
                sig_obf = obf_runner.call("signRequest", fx["params"], fx["ts"], fx["nonce"])
                sig_clean = clean_runner.call("signRequest", fx["params"], fx["ts"], fx["nonce"])
                sig_py = py_sign_request(fx["params"], fx["ts"], fx["nonce"])
                assert sig_obf == sig_clean == sig_py, (
                    f"Golden Fixture {fx['name']} 不一致: obf={sig_obf}, clean={sig_clean}, py={sig_py}"
                )

            # ---------------- Gate 3 & 4: 联机正反例矩阵 + cipher_trial 盲测验证 ----------------
            now_ts = int(time.time())

            # 反例 1: 篡改签名 -> HTTP 403
            p1_params = {"page": 1, "kw": "咖啡豆", "sort": "desc"}
            good_sig = py_sign_request(p1_params, now_ts, "neg_tamper")
            bad_sig = good_sig[:-1] + ("0" if good_sig[-1] != "0" else "1")
            st_403, body_403 = post_json(
                opener,
                api_url,
                {"params": p1_params},
                {"X-QA-Ts": str(now_ts), "X-QA-Nonce": "neg_tamper", "X-QA-Sign": bad_sig},
            )
            assert st_403 == 403 and body_403["error"] == "invalid_signature"

            # 反例 2: 过期时间戳（600 秒前，即使签名本身算法正确也必须被拒）-> HTTP 401
            old_ts = now_ts - 600
            old_sig = py_sign_request(p1_params, old_ts, "neg_expired")
            st_401, body_401 = post_json(
                opener,
                api_url,
                {"params": p1_params},
                {"X-QA-Ts": str(old_ts), "X-QA-Nonce": "neg_expired", "X-QA-Sign": old_sig},
            )
            assert st_401 == 401 and body_401["error"] == "timestamp_expired"

            # 反例 3: 损坏请求密文（非法 Base64 / 截断密文）-> HTTP 400
            st_400, body_400 = post_json(
                opener,
                api_url,
                {"params": p1_params, "enc_filter": "!!!not_valid_cipher!!!"},
                {"X-QA-Ts": str(now_ts), "X-QA-Nonce": "neg_cipher", "X-QA-Sign": py_sign_request(p1_params, now_ts, "neg_cipher")},
            )
            assert st_400 == 400 and body_400["error"] == "corrupted_cipher_payload"

            # 正例 Page 1（Python 引擎 + 合法加密过滤器）-> HTTP 200 + cipher_trial 自动盲测验密
            valid_enc_filter = encrypt_aes_cbc_b64({"channel": "qa_pipeline", "strict": True})
            st_p1, resp_p1 = post_json(
                opener,
                api_url,
                {"params": p1_params, "enc_filter": valid_enc_filter},
                {"X-QA-Ts": str(now_ts), "X-QA-Nonce": "pos_p1", "X-QA-Sign": py_sign_request(p1_params, now_ts, "pos_p1")},
            )
            assert st_p1 == 200 and "enc_data" in resp_p1

            # 使用 toolkit/cipher_trial.py 自动盲测确认响应加密配方
            trial_hits = trial_decrypt(resp_p1["enc_data"], RESP_AES_KEY, iv_text=RESP_AES_IV)
            assert trial_hits, "cipher_trial.py 未命中响应解密配方"
            top_recipe = trial_hits[0]
            assert top_recipe["algorithm"] == "AES-128-CBC" and top_recipe["padding"] == "PKCS7" and top_recipe["is_json"] is True
            p1_plain = json.loads(top_recipe["plaintext"])
            assert len(p1_plain["items"]) == 3

            # 正例 Page 2（使用刚刚反混淆出的 temp_clean.js 通过 NodeRunner 实时签名）-> HTTP 200
            p2_params = {"page": 2, "kw": "咖啡豆", "sort": "desc"}
            p2_sig = clean_runner.call("signRequest", p2_params, now_ts, "pos_p2")
            st_p2, resp_p2 = post_json(
                opener,
                api_url,
                {"params": p2_params, "enc_filter": valid_enc_filter},
                {"X-QA-Ts": str(now_ts), "X-QA-Nonce": "pos_p2", "X-QA-Sign": p2_sig},
            )
            assert st_p2 == 200 and "enc_data" in resp_p2
            p2_plain = decrypt_aes_cbc_b64(resp_p2["enc_data"])
            assert len(p2_plain["items"]) == 3

            all_items = p1_plain["items"] + p2_plain["items"]
            assert len(all_items) == 6

        print("========== [L65 第65关工程交付质检证书 | QA HARNESS CERTIFICATE] PASS ==========")
        print(
            f"  Gate 1 AST 反混淆    : {len(passes_run)} Passes 执行完毕 | "
            f"AST 节点 {stats['nodes_before']} -> {stats['nodes_after']} | 行数 {stats['lines_before']} -> {stats['lines_after']}"
        )
        print(f"  Gate 2 Golden 回归   : {len(GOLDEN_FIXTURES)}/{len(GOLDEN_FIXTURES)} 组固件 100% 逐字节一致 (原混淆JS == 反混淆JS == 纯Python)")
        print(
            f"  Gate 3 密文自动验真  : cipher_trial Top-1 命中 {top_recipe['algorithm']} + {top_recipe['padding']} "
            f"(JSON={top_recipe['is_json']}, score={top_recipe['score']})"
        )
        print(
            f"  Gate 4 联机回归矩阵  : 篡改签名->{st_403} | 过期时间窗->{st_401} | 损坏密文->{st_400} | "
            f"正向2页采回->{st_p1}/{st_p2} (共 {len(all_items)} 条)"
        )
        print(f"  交付样本与清理状态   : {all_items[0]['sku']}..{all_items[-1]['sku']} | 临时反混淆产物已自动清理=True")
    finally:
        server.shutdown()
        server.server_close()


if __name__ == "__main__":
    main()
