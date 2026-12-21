/**
 * ============================================================================
 * L15 实战靶标：商业加密接口前端加签与响应解密模块（target_sign.js）
 * ============================================================================
 *
 * 模拟真实商业接单中常见的“请求 HMAC-SHA256 防篡改签名 + 响应 AES-128-CBC 加密”组合：
 *   - buildSignedHeaders(apiPath, page, ts): 生成 X-Timestamp 与 X-Sign 请求头
 *   - encryptApiData(payloadObj)           : 模拟服务端加密业务列表（AES-128-CBC + PKCS7 + Base64）
 *   - decryptApiData(cipherB64)            : 模拟前端响应拦截器解密密文还原 JSON
 *
 * 直接运行自测：
 *   node 02_js_reverse/cases/L15_commercial_order_e2e_lab/target_sign.js
 */

"use strict";

const crypto = require("crypto");

const HMAC_SECRET = "L15_ORDER_API_HMAC_KEY_2026";
const AES_KEY = Buffer.from("L15_AES128_KEY26", "utf8"); // 16 bytes -> AES-128
const AES_IV = Buffer.from("L15_AES128_IV026", "utf8"); // 16 bytes

function buildSignedHeaders(apiPath, page, ts) {
  const pathStr = String(apiPath || "/api/v1/commercial/items");
  const pageNum = Number(page);
  const tsNum = Number(ts);
  const canonical = `GET|${pathStr}|page=${pageNum}|ts=${tsNum}`;
  const sign = crypto
    .createHmac("sha256", HMAC_SECRET)
    .update(canonical, "utf8")
    .digest("hex");

  return {
    "X-Timestamp": String(tsNum),
    "X-Sign": sign,
  };
}

function encryptApiData(payloadObj) {
  const plain = JSON.stringify(payloadObj);
  const cipher = crypto.createCipheriv("aes-128-cbc", AES_KEY, AES_IV);
  const encrypted = Buffer.concat([cipher.update(plain, "utf8"), cipher.final()]);
  return encrypted.toString("base64");
}

function decryptApiData(cipherB64) {
  const raw = Buffer.from(String(cipherB64), "base64");
  const decipher = crypto.createDecipheriv("aes-128-cbc", AES_KEY, AES_IV);
  const decrypted = Buffer.concat([decipher.update(raw), decipher.final()]);
  return JSON.parse(decrypted.toString("utf8"));
}

module.exports = {
  buildSignedHeaders,
  encryptApiData,
  decryptApiData,
};

if (require.main === module) {
  const headers = buildSignedHeaders("/api/v1/commercial/items", 1, 1700000000);
  const sample = { page: 1, items: [{ item_id: "ORD-101", price: "¥ 1,299.50元" }] };
  const enc = encryptApiData(sample);
  const dec = decryptApiData(enc);
  if (dec.items[0].item_id !== "ORD-101") {
    throw new Error("AES round-trip verification failed!");
  }
  console.log("[L15 target_sign.js] HMAC 加签 + AES-128-CBC 响应加解密自测 PASS");
  console.log(`  X-Sign    : ${headers["X-Sign"]}`);
  console.log(`  密文样例  : ${enc.slice(0, 44)}... (还原 item_id=${dec.items[0].item_id})`);
}
