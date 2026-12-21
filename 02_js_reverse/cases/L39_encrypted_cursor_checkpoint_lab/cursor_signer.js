/**
 * ============================================================================
 * L39 实战靶标：加密不透明游标（next_cursor）+ HMAC 防篡改签名模块（cursor_signer.js）
 * ============================================================================
 *
 * 模拟瀑布流/社媒/B2B 平台高频的“无页码不透明游标分页”协议：
 *   - 每次响应返回 AES-128-CBC 加密的 Base64 `next_cursor`，内部封装 {offset, last_id, batch_id, exp}；
 *   - 请求下一页时必须原样透传 `cursor`（严禁私自去掉末尾 `=` 或重复 URL 编码！），
 *     并携带 `sign = HMAC-SHA256(cursor + "|" + ts + "|L39_CURSOR_SALT_2026", SECRET)`。
 *
 * 直接运行自测：
 *   node 02_js_reverse/cases/L39_encrypted_cursor_checkpoint_lab/cursor_signer.js
 */

"use strict";

const crypto = require("crypto");

const CURSOR_SALT = "L39_CURSOR_SALT_2026";
const CURSOR_HMAC_SECRET = "L39_CURSOR_HMAC_SECRET_2026";
const CURSOR_AES_KEY = Buffer.from("L39_CURSOR_KEY26", "utf8"); // 16 bytes
const CURSOR_AES_IV = Buffer.from("L39_CURSOR_IV026", "utf8"); // 16 bytes

function encryptCursor(cursorObj) {
  const plain = JSON.stringify(cursorObj);
  const cipher = crypto.createCipheriv("aes-128-cbc", CURSOR_AES_KEY, CURSOR_AES_IV);
  return Buffer.concat([cipher.update(plain, "utf8"), cipher.final()]).toString("base64");
}

function decryptCursor(cursorB64) {
  const raw = Buffer.from(String(cursorB64), "base64");
  const decipher = crypto.createDecipheriv("aes-128-cbc", CURSOR_AES_KEY, CURSOR_AES_IV);
  const plain = Buffer.concat([decipher.update(raw), decipher.final()]).toString("utf8");
  return JSON.parse(plain);
}

function signCursorQuery(cursorStr, ts) {
  const cur = String(cursorStr || "");
  const tsNum = Number(ts);
  const canonical = `${cur}|${tsNum}|${CURSOR_SALT}`;
  const sign = crypto
    .createHmac("sha256", CURSOR_HMAC_SECRET)
    .update(canonical, "utf8")
    .digest("hex");
  return {
    cursor: cur,
    ts: tsNum,
    sign,
  };
}

module.exports = {
  encryptCursor,
  decryptCursor,
  signCursorQuery,
};

if (require.main === module) {
  const curB64 = encryptCursor({ offset: 5, last_id: "FEED-005", batch_id: "feed_b2b_2026", exp: 1900000000 });
  const dec = decryptCursor(curB64);
  const signed = signCursorQuery(curB64, 1700000000);
  if (dec.offset !== 5 || dec.last_id !== "FEED-005") {
    throw new Error("Cursor encrypt/decrypt round-trip failed!");
  }
  console.log("[L39 cursor_signer.js] 加密不透明游标 + HMAC 签名自测 PASS");
  console.log(`  opaque cursor : ${curB64.slice(0, 36)}... (len=${curB64.length})`);
  console.log(`  HMAC sign     : ${signed.sign}`);
}
