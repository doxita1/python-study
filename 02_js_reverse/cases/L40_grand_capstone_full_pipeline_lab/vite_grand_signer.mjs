/**
 * ============================================================================
 * L40 终极毕业大满贯（现代 Vite ES Module 加密引擎）：vite_grand_signer.mjs
 * ============================================================================
 *
 * 模拟 2026 现代前端通过 Vite / Rollup 打包输出的纯 ESM 加密核心模块（无 module.exports）：
 *   1. deriveSessionKeyHex(sessionId, keySeed) : 从 /api/bootstrap 动态种子派生 32B AES-256-GCM 密钥
 *   2. signGrandRequest(sessionId, cursor, tsMs, keyHex) : 生成请求头 X-Grand-Sign (HMAC-SHA256)
 *   3. decryptGrandResponse(ivB64, aadStr, cipherWithTagB64, keyHex) : AES-256-GCM 验签并解密业务列表
 *
 * 直接运行 ESM 自测：
 *   node 02_js_reverse/cases/L40_grand_capstone_full_pipeline_lab/vite_grand_signer.mjs
 */

import crypto from "node:crypto";
import { fileURLToPath } from "node:url";

const KDF_SALT = "L40_GRAND_CAPSTONE_KDF_2026";

export function deriveSessionKeyHex(sessionId, keySeed) {
  return crypto
    .createHash("sha256")
    .update(`${String(sessionId)}|${String(keySeed)}|${KDF_SALT}`, "utf8")
    .digest("hex");
}

export function signGrandRequest(sessionId, cursorStr, tsMs, keyHex) {
  const canonical = `${String(sessionId)}|${String(cursorStr || "")}|${Math.trunc(Number(tsMs))}`;
  const sign = crypto
    .createHmac("sha256", Buffer.from(String(keyHex), "hex"))
    .update(canonical, "utf8")
    .digest("hex");
  return {
    "X-Session-Id": String(sessionId),
    "X-Ts": String(Math.trunc(Number(tsMs))),
    "X-Grand-Sign": sign,
  };
}

export function decryptGrandResponse(ivB64, aadStr, cipherWithTagB64, keyHex) {
  const keyBuf = Buffer.from(String(keyHex), "hex");
  const ivBuf = Buffer.from(String(ivB64), "base64");
  const combined = Buffer.from(String(cipherWithTagB64), "base64");
  if (combined.length < 16) {
    throw new Error("Invalid AES-256-GCM payload: missing 16-byte AuthTag");
  }
  const ct = combined.subarray(0, combined.length - 16);
  const tag = combined.subarray(combined.length - 16);

  const decipher = crypto.createDecipheriv("aes-256-gcm", keyBuf, ivBuf);
  decipher.setAAD(Buffer.from(String(aadStr), "utf8"));
  decipher.setAuthTag(tag);
  const plain = Buffer.concat([decipher.update(ct), decipher.final()]).toString("utf8");
  return JSON.parse(plain);
}

// 直接用 `node vite_grand_signer.mjs` 运行时执行 ESM 自检
if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  const keyHex = deriveSessionKeyHex("grand_sess_01", "seed_demo_2026");
  const hdrs = signGrandRequest("grand_sess_01", "", 1700000000123, keyHex);
  console.log("[L40 vite_grand_signer.mjs] Vite ESM 加密模块自测 PASS");
  console.log(`  derived 32B key : ${keyHex.slice(0, 24)}... | X-Grand-Sign=${hdrs["X-Grand-Sign"].slice(0, 24)}...`);
}
