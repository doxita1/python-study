"""
L31 实战案例：Multipart/Form-Data 文件上传 + 原始二进制 SHA-256 摘要加签靶场

运行方式（在仓库根目录）：
    .venv/Scripts/python.exe 02_js_reverse/cases/L31_multipart_upload_sign_lab/mock_server_and_client.py

本靶场零外部磁盘文件残留（纯内存上传 CSV + 含非 UTF-8 字节的模拟 PDF 二进制），使用标准库
`email.parser.BytesParser`（彻底告别 Python 3.13 已移除的 `cgi` 模块！）解析真实 multipart/form-data：
    1. 校验 Python == Node (upload_sign.js via NodeRunner) 的二进制 SHA-256 与 X-Upload-Sign 逐字节一致；
    2. 负向测试：上传前篡改文件 1 字节 -> 服务端精准拦截 HTTP 403 (file_hash_mismatch)；
    3. 正向实测：使用 requests.post(..., data=..., files=..., headers=...) 上传 2 份内存文档均返回 HTTP 200！
"""

from __future__ import annotations

import base64
import email.parser
import email.policy
import hashlib
import hmac
import json
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import requests

MODULE_ROOT = Path(__file__).resolve().parents[2]
if str(MODULE_ROOT) not in sys.path:
    sys.path.insert(0, str(MODULE_ROOT))

from toolkit.node_runner import NodeRunner

CASE_DIR = Path(__file__).resolve().parent
UPLOAD_SIGN_JS = CASE_DIR / "upload_sign.js"
UPLOAD_SIGN_SECRET = b"UPLOAD_MULTIPART_SECRET_2026"


def sign_upload_py(biz_type: str, filename: str, file_sha256: str, ts: int | str) -> str:
    canonical = f"{biz_type}|{filename}|{file_sha256}|{ts}".encode("utf-8")
    return hmac.new(UPLOAD_SIGN_SECRET, canonical, hashlib.sha256).hexdigest()


def parse_multipart_stdlib(content_type: str, raw_body: bytes) -> tuple[dict[str, str], dict[str, tuple[str, bytes]]]:
    """用 Python 标准库 email.parser 解析 multipart/form-data（兼容 Python 3.12+/3.13+）"""
    mime_blob = f"Content-Type: {content_type}\r\nMIME-Version: 1.0\r\n\r\n".encode("utf-8") + raw_body
    msg = email.parser.BytesParser(policy=email.policy.default).parsebytes(mime_blob)
    if not msg.is_multipart():
        raise ValueError("请求体不是合法 multipart/form-data")

    fields: dict[str, str] = {}
    files: dict[str, tuple[str, bytes]] = {}
    for part in msg.iter_parts():
        field_name = part.get_param("name", header="content-disposition")
        filename = part.get_filename()
        payload = part.get_payload(decode=True) or b""
        if not field_name:
            continue
        if filename is not None:
            files[field_name] = (filename, payload)
        else:
            fields[field_name] = payload.decode("utf-8")
    return fields, files


class _MultipartUploadHandler(BaseHTTPRequestHandler):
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
        if self.path != "/api/docs/upload":
            self._send_json(404, {"code": 404, "msg": "not found"})
            return

        content_type = self.headers.get("Content-Type", "")
        length = int(self.headers.get("Content-Length", "0"))
        raw_body = self.rfile.read(length)

        try:
            fields, files = parse_multipart_stdlib(content_type, raw_body)
        except Exception as exc:
            self._send_json(400, {"code": 400, "msg": f"multipart parse error: {exc}"})
            return

        if "file" not in files:
            self._send_json(400, {"code": 400, "msg": "missing file field"})
            return

        biz_type = fields.get("biz_type", "")
        filename, file_bytes = files["file"]

        ts_str = self.headers.get("X-Timestamp", "")
        recv_sha256 = self.headers.get("X-File-Sha256", "")
        recv_sign = self.headers.get("X-Upload-Sign", "")

        try:
            if abs(int(time.time()) - int(ts_str)) > 60:
                self._send_json(401, {"code": 401, "msg": "timestamp expired"})
                return
        except ValueError:
            self._send_json(401, {"code": 401, "msg": "invalid timestamp"})
            return

        # 1. 强校验上传二进制字节的真实 SHA-256
        actual_sha256 = hashlib.sha256(file_bytes).hexdigest()
        if recv_sha256 != actual_sha256:
            self._send_json(403, {"code": 403, "msg": "file_hash_mismatch"})
            return

        # 2. 强校验业务参数 + 文件名 + 摘要绑定的 HMAC 签名
        expected_sign = sign_upload_py(biz_type, filename, actual_sha256, ts_str)
        if recv_sign != expected_sign:
            self._send_json(403, {"code": 403, "msg": "invalid_upload_sign"})
            return

        self._send_json(
            200,
            {
                "code": 0,
                "msg": "uploaded",
                "biz_type": biz_type,
                "filename": filename,
                "size": len(file_bytes),
                "server_sha256": actual_sha256,
            },
        )


def main() -> None:
    server = ThreadingHTTPServer(("127.0.0.1", 0), _MultipartUploadHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    upload_url = f"http://127.0.0.1:{port}/api/docs/upload"
    runner = NodeRunner(UPLOAD_SIGN_JS)

    try:
        # 准备两份纯内存二进制测试文档（绝不往仓库落临时文件！）
        csv_bytes = "\ufeffid,title,budget\n1,智慧园区采集,48.5\n2,政务目录清洗,35.0\n".encode("utf-8")
        # 故意包含非 UTF-8 原始二进制字节 \x80\xff\x00\xfe，证明必须按原始 bytes 算 SHA-256！
        pdf_bytes = b"%PDF-1.7\n%\x80\xff\x00\xfe\n1 0 obj << /Title (BidSpec2026) >> endobj\n%%EOF\n"

        # 1) 验证 Python == Node (upload_sign.js) 原始二进制 SHA-256 与 X-Upload-Sign 逐字节一致
        now_ts = str(int(time.time()))
        py_pdf_sha = hashlib.sha256(pdf_bytes).hexdigest()
        js_pdf_sha = runner.call("sha256FromBase64", base64.b64encode(pdf_bytes).decode("ascii"))
        assert py_pdf_sha == js_pdf_sha

        py_pdf_sign = sign_upload_py("tender_pdf", "bid_spec_2026.pdf", py_pdf_sha, now_ts)
        js_built = runner.call("buildUploadHeaders", "tender_pdf", "bid_spec_2026.pdf", py_pdf_sha, now_ts)
        assert py_pdf_sign == js_built["sign"]

        # 使用 requests.Session 且 trust_env=False 绕过系统代理
        sess = requests.Session()
        sess.trust_env = False

        # 2) 负向验证：对 CSV 算好摘要后篡改 1 字节再上传 -> HTTP 403 file_hash_mismatch!
        csv_sha = hashlib.sha256(csv_bytes).hexdigest()
        csv_sign = sign_upload_py("order_csv", "orders_q1.csv", csv_sha, now_ts)
        tampered_csv = csv_bytes + b"!"
        r_bad = sess.post(
            upload_url,
            data={"biz_type": "order_csv"},
            files={"file": ("orders_q1.csv", tampered_csv, "text/csv")},
            headers={"X-Timestamp": now_ts, "X-File-Sha256": csv_sha, "X-Upload-Sign": csv_sign},
            timeout=5,
        )
        assert r_bad.status_code == 403 and r_bad.json().get("msg") == "file_hash_mismatch"

        # 3) 正向上传文档 1 (CSV，纯 Python 签名) & 文档 2 (含非 UTF-8 字节的 PDF，Node 签名)
        r_csv = sess.post(
            upload_url,
            data={"biz_type": "order_csv"},
            files={"file": ("orders_q1.csv", csv_bytes, "text/csv")},
            headers={"X-Timestamp": now_ts, "X-File-Sha256": csv_sha, "X-Upload-Sign": csv_sign},
            timeout=5,
        )
        assert r_csv.status_code == 200 and r_csv.json()["server_sha256"] == csv_sha

        r_pdf = sess.post(
            upload_url,
            data={"biz_type": "tender_pdf"},
            files={"file": ("bid_spec_2026.pdf", pdf_bytes, "application/pdf")},
            headers=js_built["headers"],
            timeout=5,
        )
        assert r_pdf.status_code == 200 and r_pdf.json()["server_sha256"] == py_pdf_sha

        print("[L31 Multipart/Form-Data 文件上传二进制摘要签名靶场] 全链路验证 PASS")
        print("  跨端验签   : Python == Node(upload_sign.js) 二进制 SHA-256 与 HMAC-SHA256 逐字节一致")
        print(f"  篡改拦截   : 修改上传文件 1 字节 -> HTTP {r_bad.status_code} ({r_bad.json().get('msg')})")
        print(f"  上传成功 1 : {r_csv.json()['filename']} ({r_csv.json()['size']}B) -> HTTP {r_csv.status_code} | sha256={csv_sha[:20]}...")
        print(f"  上传成功 2 : {r_pdf.json()['filename']} ({r_pdf.json()['size']}B, 含非UTF-8字节) -> HTTP {r_pdf.status_code} | sha256={py_pdf_sha[:20]}...")
    finally:
        server.shutdown()
        server.server_close()


if __name__ == "__main__":
    main()
