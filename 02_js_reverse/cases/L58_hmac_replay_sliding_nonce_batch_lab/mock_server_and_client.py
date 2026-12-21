"""
L58: 批量嵌套 JSON 接口 —— 递归深度排序规范化签名 + Idempotency-Key 幂等防重实战。

本地随机端口服务端（POST /api/batch/query）：
- 接收深度嵌套 JSON（含 filters[] 对象数组、嵌套 range 字典、中文、布尔值、整数）
- 校验 X-Batch-Sign = HMAC-SHA256(secret, recursive_canonical_json + "|" + Idempotency-Key + "|" + X-Timestamp)
- 维护服务端 Idempotency-Key 幂等缓存：
  - 首次提交某 Idempotency-Key -> 执行业务写入（write_count += 1），返回 X-Idempotent-Replay: false
  - 相同 Idempotency-Key + 相同载荷重放 -> 直接返回缓存结果，不重复写入（write_count 不变），返回 X-Idempotent-Replay: true
  - 相同 Idempotency-Key 但载荷被改 -> 返回 HTTP 409 idempotency_conflict

本脚本依次验证：
1. 深度嵌套乱序 JSON：Python 与 Node (NodeRunner) 递归规范化字符串与 HMAC-SHA256 100% 字节一致
2. 反例：仅排序顶层键（naive top-level sort）-> 服务端拒绝（HTTP 403 invalid_canonical_sign）
3. 正例 Batch 1（Python）：首次执行（HTTP 200, X-Idempotent-Replay: false, write_count=1）-> 立即重试同一 Idempotency-Key（HTTP 200, X-Idempotent-Replay: true, write_count 仍为 1！）
4. 正例 Batch 2（NodeRunner）：更换新 Idempotency-Key 执行新批次（HTTP 200, X-Idempotent-Replay: false, write_count=2）
"""

from __future__ import annotations

import hashlib
import hmac
import json
import sys
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

CASE_DIR = Path(__file__).resolve().parent
MODULE_ROOT = CASE_DIR.parents[1]
if str(MODULE_ROOT) not in sys.path:
    sys.path.insert(0, str(MODULE_ROOT))

from toolkit.node_runner import NodeRunner  # noqa: E402

DEMO_HMAC_SECRET = "L58#BatchCanonicalDemoSecret2026"


def recursive_canonical_json(value: Any) -> str:
    """10 行核心：递归深度排序规范化 JSON（保留数组顺序，所有嵌套 dict 键按字典序排序）。"""
    if isinstance(value, dict):
        items = [
            f"{json.dumps(k, ensure_ascii=False)}:{recursive_canonical_json(value[k])}"
            for k in sorted(value.keys())
        ]
        return "{" + ",".join(items) + "}"
    if isinstance(value, list):
        return "[" + ",".join(recursive_canonical_json(elem) for elem in value) + "]"
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


def naive_top_level_canonical_json(obj: dict[str, Any]) -> str:
    """反例实现：仅排序最外层键，保留嵌套字典原始插入顺序，会在嵌套 JSON 接口上验签失败。"""
    top_sorted = {k: obj[k] for k in sorted(obj.keys())}
    return json.dumps(top_sorted, ensure_ascii=False, separators=(",", ":"), sort_keys=False)


def compute_hmac_sign(canonical_json: str, idempotency_key: str, timestamp: str) -> str:
    signing_str = f"{canonical_json}|{idempotency_key}|{timestamp}"
    return hmac.new(
        DEMO_HMAC_SECRET.encode("utf-8"),
        signing_str.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


class IdempotentBatchStore:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.write_count = 0
        self._cache: dict[str, dict[str, Any]] = {}

    def execute_or_replay(
        self, idempotency_key: str, canonical_body: str, payload: dict[str, Any]
    ) -> tuple[int, bool, dict[str, Any]]:
        body_digest = hashlib.sha256(canonical_body.encode("utf-8")).hexdigest()
        with self._lock:
            cached = self._cache.get(idempotency_key)
            if cached is not None:
                if cached["body_digest"] != body_digest:
                    return 409, False, {"error": "idempotency_conflict"}
                return 200, True, cached["response"]

            self.write_count += 1
            write_seq = self.write_count
            filters = payload.get("filters", [])
            results = [
                {
                    "idx": i + 1,
                    "category": f.get("category", "未知"),
                    "price_span": f"{f.get('range', {}).get('min', 0)}~{f.get('range', {}).get('max', 0)}",
                    "active": bool(f.get("active", False)),
                }
                for i, f in enumerate(filters)
            ]
            response = {
                "code": 0,
                "batch_id": payload.get("batch_id"),
                "write_seq": write_seq,
                "matched_count": len(results),
                "results": results,
            }
            self._cache[idempotency_key] = {
                "body_digest": body_digest,
                "response": response,
            }
            return 200, False, response


def make_handler(store: IdempotentBatchStore):
    class BatchQueryHandler(BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args) -> None:
            return

        def _send_json(
            self, status: int, payload: dict, extra_headers: dict[str, str] | None = None
        ) -> None:
            body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            for k, v in (extra_headers or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self) -> None:
            if self.path != "/api/batch/query":
                self._send_json(404, {"error": "not_found"})
                return

            idem_key = self.headers.get("Idempotency-Key", "")
            ts = self.headers.get("X-Timestamp", "")
            client_sig = self.headers.get("X-Batch-Sign", "")
            if not idem_key or not ts or not client_sig:
                self._send_json(403, {"error": "missing_required_headers"})
                return

            length = int(self.headers.get("Content-Length", "0"))
            try:
                payload = json.loads(self.rfile.read(length).decode("utf-8"))
            except json.JSONDecodeError:
                self._send_json(400, {"error": "invalid_json"})
                return

            # 服务端始终按递归深度排序规范化 JSON 重新验签
            canonical = recursive_canonical_json(payload)
            expected_sig = compute_hmac_sign(canonical, idem_key, ts)
            if not hmac.compare_digest(expected_sig, client_sig):
                self._send_json(403, {"error": "invalid_canonical_sign"})
                return

            status, is_replay, resp_body = store.execute_or_replay(idem_key, canonical, payload)
            self._send_json(
                status,
                resp_body,
                extra_headers={"X-Idempotent-Replay": "true" if is_replay else "false"},
            )

    return BatchQueryHandler


def post_batch(
    opener: urllib.request.OpenerDirector,
    url: str,
    raw_body: str,
    idem_key: str,
    ts: str,
    sign: str,
) -> tuple[int, dict, str]:
    req = urllib.request.Request(
        url,
        data=raw_body.encode("utf-8"),
        method="POST",
        headers={
            "Content-Type": "application/json; charset=utf-8",
            "Idempotency-Key": idem_key,
            "X-Timestamp": ts,
            "X-Batch-Sign": sign,
        },
    )
    try:
        with opener.open(req, timeout=5) as resp:
            replay_hdr = resp.headers.get("X-Idempotent-Replay", "")
            return resp.status, json.loads(resp.read().decode("utf-8")), replay_hdr
    except urllib.error.HTTPError as exc:
        replay_hdr = exc.headers.get("X-Idempotent-Replay", "") if exc.headers else ""
        return exc.code, json.loads(exc.read().decode("utf-8")), replay_hdr


def main() -> None:
    runner = NodeRunner(CASE_DIR / "canonical_batch_sign.js")
    store = IdempotentBatchStore()
    server = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(store))
    port = server.server_address[1]
    api_url = f"http://127.0.0.1:{port}/api/batch/query"
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    try:
        # 构造深度嵌套乱序载荷（顶层、数组内字典、range 子字典均故意打乱键顺序）
        batch1_payload = {
            "options": {"include_tax": False, "limit": 20, "currency": "CNY"},
            "meta": {"tags": ["双十一", "热销"], "strict": True, "region": "华东"},
            "batch_id": "BATCH-2026-01",
            "filters": [
                {"range": {"max": 500, "min": 100}, "category": "数码配件", "active": True},
                {"active": False, "range": {"max": 1200, "min": 300}, "category": "人体工学椅"},
                {"category": "机械键盘", "active": True, "range": {"max": 899, "min": 199}},
            ],
        }
        ts1 = str(int(time.time()))
        idem1 = "idem-batch-001"

        # 1. 验证 Python 与 Node 递归规范化 JSON 与 HMAC-SHA256 100% 字节一致
        py_canon = recursive_canonical_json(batch1_payload)
        py_sig = compute_hmac_sign(py_canon, idem1, ts1)
        js_res = runner.call("signBatchRequest", batch1_payload, idem1, ts1)
        assert py_canon == js_res["canonical"], "Recursive canonical JSON mismatch!"
        assert py_sig == js_res["signature"], "Batch HMAC-SHA256 mismatch!"

        # 2. 反例：仅排序顶层键（不递归排序 filters[] 与 range{}）-> HTTP 403 invalid_canonical_sign
        naive_canon = naive_top_level_canonical_json(batch1_payload)
        assert naive_canon != py_canon
        naive_sig = compute_hmac_sign(naive_canon, idem1, ts1)
        raw_body1 = json.dumps(batch1_payload, ensure_ascii=False, separators=(",", ":"))
        st_bad, r_bad, _ = post_batch(opener, api_url, raw_body1, idem1, ts1, naive_sig)
        assert st_bad == 403 and r_bad["error"] == "invalid_canonical_sign"

        # 3. 正例 Batch 1（Python 首次提交）-> HTTP 200, X-Idempotent-Replay: false, write_seq=1
        st_b1, r_b1, replay_b1 = post_batch(opener, api_url, raw_body1, idem1, ts1, py_sig)
        assert st_b1 == 200 and replay_b1 == "false" and r_b1["write_seq"] == 1 and store.write_count == 1

        # 4. 模拟超时重试：重复发送同一 Idempotency-Key -> HTTP 200, X-Idempotent-Replay: true, 服务端零重复写入！
        st_rep, r_rep, replay_rep = post_batch(opener, api_url, raw_body1, idem1, ts1, py_sig)
        writes_after_retry = store.write_count
        assert st_rep == 200 and replay_rep == "true" and r_rep == r_b1 and writes_after_retry == 1

        # 5. 正例 Batch 2（NodeRunner 签名 + 全新 Idempotency-Key）-> HTTP 200, write_seq=2
        batch2_payload = {
            "meta": {"strict": True, "region": "华南", "tags": ["次日达"]},
            "batch_id": "BATCH-2026-02",
            "filters": [
                {"range": {"max": 399, "min": 59}, "active": True, "category": "桌面收纳"},
                {"category": "显示器支架", "range": {"max": 699, "min": 149}, "active": True},
                {"active": True, "category": "降噪耳机", "range": {"max": 1999, "min": 499}},
            ],
            "options": {"limit": 10, "currency": "CNY", "include_tax": True},
        }
        ts2 = str(int(time.time()))
        idem2 = "idem-batch-002"
        js_b2 = runner.call("signBatchRequest", batch2_payload, idem2, ts2)
        raw_body2 = json.dumps(batch2_payload, ensure_ascii=False, separators=(",", ":"))
        st_b2, r_b2, replay_b2 = post_batch(opener, api_url, raw_body2, idem2, ts2, js_b2["signature"])
        assert st_b2 == 200 and replay_b2 == "false" and r_b2["write_seq"] == 2 and store.write_count == 2

        print("[L58 Recursive Canonical JSON HMAC + Idempotency-Key Lab] PASS")
        print(f"  1. Python == Node recursive canonical JSON & HMAC parity: 100% MATCH (len={len(py_canon)})")
        print(f"  2. Trap check (top-level-only sort): HTTP {st_bad} ({r_bad['error']})")
        print(f"  3. Batch 1 (Python): HTTP {st_b1} | replay={replay_b1} | write_seq={r_b1['write_seq']} | matched={r_b1['matched_count']}")
        print(f"  4. Batch 1 Retry (same Idempotency-Key): HTTP {st_rep} | replay={replay_rep} | server_writes={writes_after_retry} (0 duplicates)")
        print(f"  5. Batch 2 (NodeRunner, new key): HTTP {st_b2} | replay={replay_b2} | write_seq={r_b2['write_seq']} | first='{r_b2['results'][0]['category']}'")
    finally:
        server.shutdown()
        server.server_close()


if __name__ == "__main__":
    main()
