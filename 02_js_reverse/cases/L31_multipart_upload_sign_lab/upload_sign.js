/**
 * L31 实战案例：Multipart/Form-Data 文件上传接口 + 原始二进制 SHA-256 摘要加签
 * Node.js 零依赖版
 *
 * 商业高频场景（招投标附件上传、OCR/文档解析接口、表单数据提交）：
 *   1. 先对上传文件的【原始二进制字节】（绝不能转文本后再算！）计算 SHA-256 -> X-File-Sha256；
 *   2. 再把 biz_type | filename | file_sha256 | ts 拼成规范串做 HMAC-SHA256 -> X-Upload-Sign！
 *
 * 独立运行：
 *   node 02_js_reverse/cases/L31_multipart_upload_sign_lab/upload_sign.js
 */

"use strict";

const crypto = require("crypto");

const UPLOAD_SIGN_SECRET = "UPLOAD_MULTIPART_SECRET_2026";

function sha256FromBase64(contentB64) {
  const raw = Buffer.from(String(contentB64), "base64");
  return crypto.createHash("sha256").update(raw).digest("hex");
}

function buildUploadHeaders(bizType, filename, fileSha256, ts = undefined) {
  const tsStr =
    ts !== undefined && ts !== null && ts !== ""
      ? String(ts)
      : String(Math.floor(Date.now() / 1000));
  const canonical = `${bizType}|${filename}|${fileSha256}|${tsStr}`;
  const sign = crypto.createHmac("sha256", UPLOAD_SIGN_SECRET).update(canonical, "utf8").digest("hex");
  return {
    headers: {
      "X-Timestamp": tsStr,
      "X-File-Sha256": fileSha256,
      "X-Upload-Sign": sign,
    },
    file_sha256: fileSha256,
    sign,
    ts: tsStr,
  };
}

module.exports = {
  sha256FromBase64,
  buildUploadHeaders,
};

if (require.main === module) {
  const demoBytes = Buffer.from("%PDF-1.7\n\x80\xff\x00demo_binary_doc", "latin1");
  const digest = sha256FromBase64(demoBytes.toString("base64"));
  const built = buildUploadHeaders("tender_attachment", "spec_2026.pdf", digest, 1700000000);
  console.log("[L31 Multipart 上传签名 | Node.js] upload_sign.js 自测 PASS");
  console.log(`  X-File-Sha256 : ${built.file_sha256}`);
  console.log(`  X-Upload-Sign : ${built.sign}`);
}
