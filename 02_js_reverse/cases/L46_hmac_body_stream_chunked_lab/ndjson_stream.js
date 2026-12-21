/**
 * L46 实战案例：Transfer-Encoding: chunked + 逐行加密 NDJSON 流式响应加解密模块
 * Node.js 零依赖版（与同目录 mock_server_and_client.py 100% 逐字节对齐）
 *
 * 独立运行：
 *   node 02_js_reverse/cases/L46_hmac_body_stream_chunked_lab/ndjson_stream.js
 */

"use strict";

const crypto = require("crypto");

const NDJSON_SIGN_SECRET = "NDJSON_STREAM_SECRET_2026";
const NDJSON_SIGN_SALT = "NDJSON_V46_SALT";
const LINE_MAC_SECRET = "NDJSON_LINE_MAC_KEY_2026";
const AES_KEY = Buffer.from("NdjsonAesKey16By", "utf8"); // 16 字节 -> AES-128-CBC
const AES_IV = Buffer.from("NdjsonAesIv16Byt", "utf8");  // 16 字节 IV

function sortKeysDeep(value) {
  if (Array.isArray(value)) return value.map(sortKeysDeep);
  if (value !== null && typeof value === "object") {
    const out = {};
    for (const k of Object.keys(value).sort()) {
      out[k] = sortKeysDeep(value[k]);
    }
    return out;
  }
  return value;
}

function canonicalJson(obj) {
  return JSON.stringify(sortKeysDeep(obj));
}

function signNdjsonQuery(queryStr, ts) {
  const tsStr = String(ts ?? Math.floor(Date.now() / 1000));
  const raw = `${queryStr}|${tsStr}|${NDJSON_SIGN_SALT}`;
  const sign = crypto.createHmac("sha256", NDJSON_SIGN_SECRET).update(raw, "utf8").digest("hex");
  return { query: String(queryStr), ts: tsStr, sign };
}

function encryptNdjsonRow(rowObj, seq) {
  const cipher = crypto.createCipheriv("aes-128-cbc", AES_KEY, AES_IV);
  const ctB64 = Buffer.concat([
    cipher.update(canonicalJson(rowObj), "utf8"),
    cipher.final(),
  ]).toString("base64");
  const mac = crypto
    .createHmac("sha256", LINE_MAC_SECRET)
    .update(`${seq}|${ctB64}`, "utf8")
    .digest("hex")
    .slice(0, 32);
  return { seq: Number(seq), cipher: ctB64, mac };
}

function decryptNdjsonRow(seq, cipherB64, macHex) {
  const expectedMac = crypto
    .createHmac("sha256", LINE_MAC_SECRET)
    .update(`${seq}|${cipherB64}`, "utf8")
    .digest("hex")
    .slice(0, 32);
  if (macHex !== expectedMac) {
    throw new Error(`第 ${seq} 行 NDJSON MAC 校验失败`);
  }
  const decipher = crypto.createDecipheriv("aes-128-cbc", AES_KEY, AES_IV);
  const plain = Buffer.concat([
    decipher.update(Buffer.from(cipherB64, "base64")),
    decipher.final(),
  ]).toString("utf8");
  return JSON.parse(plain);
}

module.exports = {
  signNdjsonQuery,
  encryptNdjsonRow,
  decryptNdjsonRow,
};

if (require.main === module) {
  const sig = signNdjsonQuery("logs_2026", 1700000000);
  const row = { id: "LOG-01", msg: "逐行加密流式传输", score: 98 };
  const enc = encryptNdjsonRow(row, 1);
  const dec = decryptNdjsonRow(enc.seq, enc.cipher, enc.mac);
  if (dec.id !== row.id) throw new Error("NDJSON 单行加解密自测失败");
  console.log("[L46 Chunked 加密 NDJSON 流 | Node.js] ndjson_stream.js 自测 PASS");
  console.log(`  请求签名 : X-Ndjson-Sign=${sig.sign.slice(0, 32)}...`);
  console.log(`  单行封装 : seq=${enc.seq} | mac=${enc.mac} | 解密=${dec.id} (${dec.msg})`);
}
