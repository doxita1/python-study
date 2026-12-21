/**
 * L61: 64 位神秘哈希排坑 —— SHA3-256 / HMAC-SHA3-256 & BLAKE2s-256（Node.js 内置 crypto，零依赖）
 *
 * 重点注意：
 * 1. SHA-256、SM3、SHA3-256、BLAKE2s-256 的输出全部是 64 位十六进制（32 字节）！
 *    单看长度根本分不出来，必须通过测试向量（如 "123456"）或源码关键词快速辨认。
 * 2. Node.js 24 内置 crypto 原生支持 "sha3-256" 与 "blake2s256"，与 Python 标准库
 *    hashlib.sha3_256 / hashlib.blake2s 产出 100% 逐字节相同的结果。
 */

"use strict";

const crypto = require("crypto");

const DEMO_SHA3_SECRET = "L61#ModernHashSecret2026";

function sha3_256Hex(text) {
  return crypto.createHash("sha3-256").update(text, "utf8").digest("hex");
}

function hmacSha3_256Hex(text, secret = DEMO_SHA3_SECRET) {
  return crypto
    .createHmac("sha3-256", Buffer.from(secret, "utf8"))
    .update(text, "utf8")
    .digest("hex");
}

function blake2s256Hex(text) {
  return crypto.createHash("blake2s256").update(text, "utf8").digest("hex");
}

/**
 * 为 POST /api/v1/quotes 生成 X-Blake2-Digest 与 X-Sha3-Sign 请求头（供 NodeRunner 调用）
 */
function signModernRequest(payload) {
  const { method, path, timestamp, body_text, secret = DEMO_SHA3_SECRET } = payload;
  const blake2Digest = blake2s256Hex(body_text);
  const canonical = `${method.toUpperCase()}\n${path}\n${timestamp}\n${blake2Digest}`;
  const sha3Sign = hmacSha3_256Hex(canonical, secret);
  return {
    blake2_digest: blake2Digest,
    sha3_sign: sha3Sign,
    sha3_body_hash: sha3_256Hex(body_text),
  };
}

module.exports = {
  DEMO_SHA3_SECRET,
  sha3_256Hex,
  hmacSha3_256Hex,
  blake2s256Hex,
  signModernRequest,
};

if (require.main === module) {
  const expectedSha3 = "d7190eb194ff9494625514b6d178c87f99c5973e28c398969d2233f2960a573e";
  const expectedBlake2 = "ba2649757ec72ed0b9bd8b3063687767946145f13abcb38e2718fdaad6c771e0";
  const actualSha3 = sha3_256Hex("123456");
  const actualBlake2 = blake2s256Hex("123456");

  if (actualSha3 !== expectedSha3 || actualBlake2 !== expectedBlake2) {
    throw new Error("SHA3-256 / BLAKE2s-256 reference vector mismatch!");
  }

  const signed = signModernRequest({
    method: "POST",
    path: "/api/v1/quotes",
    timestamp: "1760000000",
    body_text: JSON.stringify({ page: 1, symbol: "黄金现货-CNY" }),
  });

  console.log("[L61 JS Self-Test] PASS");
  console.log(`  Vector '123456' SHA3-256 & BLAKE2s-256: MATCH (64 hex chars each)`);
  console.log(`  Sample headers: blake2_len=${signed.blake2_digest.length} | hmac_sha3_len=${signed.sha3_sign.length}`);
}
