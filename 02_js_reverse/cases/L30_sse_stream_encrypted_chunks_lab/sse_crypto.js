/**
 * L30 实战案例：SSE (`text/event-stream`) 签名鉴权 + AES-128-CBC 分片密文加解密
 * Node.js 零依赖版（与同目录 mock_server_and_client.py 100% 逐字节一致）
 *
 * 独立运行：
 *   node 02_js_reverse/cases/L30_sse_stream_encrypted_chunks_lab/sse_crypto.js
 */

"use strict";

const crypto = require("crypto");

const SSE_SIGN_SECRET = "SSE_STREAM_SECRET_2026";
const SSE_SIGN_SALT = "SSE_V30_SALT";
const AES_KEY = Buffer.from("SseStreamKey16By", "utf8"); // 16 字节 -> AES-128-CBC
const AES_IV = Buffer.from("SseStreamIv16Byt", "utf8");  // 16 字节 IV

/**
 * 计算 SSE 流连接鉴权头 X-Stream-Sign（包含 Last-Event-ID，断线续传时必须用新 ID 重签！）
 */
function signStreamRequest(topic, ts, lastEventId = "0") {
  const tsStr = String(ts ?? Math.floor(Date.now() / 1000));
  const lid = String(lastEventId ?? "0");
  const raw = `${topic}|${tsStr}|${lid}|${SSE_SIGN_SALT}`;
  const sign = crypto.createHmac("sha256", SSE_SIGN_SECRET).update(raw, "utf8").digest("hex");
  return { topic: String(topic), ts: tsStr, last_event_id: lid, sign };
}

function encryptChunk(plainUtf8) {
  const cipher = crypto.createCipheriv("aes-128-cbc", AES_KEY, AES_IV);
  const enc = Buffer.concat([cipher.update(String(plainUtf8), "utf8"), cipher.final()]);
  return enc.toString("base64");
}

function decryptChunk(cipherB64) {
  const decipher = crypto.createDecipheriv("aes-128-cbc", AES_KEY, AES_IV);
  const dec = Buffer.concat([decipher.update(Buffer.from(String(cipherB64), "base64")), decipher.final()]);
  return dec.toString("utf8");
}

module.exports = {
  signStreamRequest,
  encryptChunk,
  decryptChunk,
};

if (require.main === module) {
  const sig = signStreamRequest("ai_report", 1700000000, "2");
  const ct = encryptChunk("【分片3】SSE 增量流加密测试");
  const pt = decryptChunk(ct);
  if (pt !== "【分片3】SSE 增量流加密测试") {
    throw new Error("SSE 分片加解密自测失败");
  }
  console.log("[L30 SSE 加密流 | Node.js] sse_crypto.js 自测 PASS");
  console.log(`  X-Stream-Sign : topic=${sig.topic} | Last-Event-ID=${sig.last_event_id} -> ${sig.sign.slice(0, 32)}...`);
  console.log(`  分片 AES-CBC  : ${ct.slice(0, 36)}... -> 解密='${pt}'`);
}
