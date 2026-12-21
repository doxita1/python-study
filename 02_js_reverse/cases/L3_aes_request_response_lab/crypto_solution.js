/**
 * L3 实战案例：AES-128-CBC 请求加密 + SHA256 签名 + AES 响应解密（Node.js 零依赖版）
 *
 * 与同目录 crypto_solution.py 算法 100% 逐字节一致：
 *   - 对称加密：AES-128-CBC + PKCS7 填充（Node crypto 默认自动 PKCS7 填充）+ Base64
 *   - 签名算法：SHA256(`${payload}.${ts}.${SIGN_SALT}`) -> 64 位小写 hex
 *
 * 独立运行：
 *   node 02_js_reverse/cases/L3_aes_request_response_lab/crypto_solution.js
 *   node 02_js_reverse/cases/L3_aes_request_response_lab/crypto_solution.js --build '{"page":1,"page_size":3}' 1700000000
 *   node 02_js_reverse/cases/L3_aes_request_response_lab/crypto_solution.js --decrypt '<base64_cipher>'
 */

"use strict";

const crypto = require("crypto");

const AES_KEY = Buffer.from("StudyPy2026Key16", "utf8"); // 16 字节 -> AES-128
const AES_IV = Buffer.from("InitVector16Byte", "utf8");  // 16 字节 -> CBC IV
const SIGN_SALT = "ORDER_LAB_SALT_2026";

/**
 * 递归按 key 字母序排序后序列化，保证与 Python sort_keys=True 输出完全一致
 */
function sortKeysDeep(value) {
  if (Array.isArray(value)) {
    return value.map(sortKeysDeep);
  }
  if (value !== null && typeof value === "object") {
    const sorted = {};
    for (const k of Object.keys(value).sort()) {
      sorted[k] = sortKeysDeep(value[k]);
    }
    return sorted;
  }
  return value;
}

function canonicalJson(data) {
  return JSON.stringify(sortKeysDeep(data));
}

function aesEncryptJson(data, key = AES_KEY, iv = AES_IV) {
  const cipher = crypto.createCipheriv("aes-128-cbc", key, iv);
  const plain = canonicalJson(data);
  const encrypted = Buffer.concat([cipher.update(plain, "utf8"), cipher.final()]);
  return encrypted.toString("base64");
}

function aesDecryptJson(cipherB64, key = AES_KEY, iv = AES_IV) {
  const decipher = crypto.createDecipheriv("aes-128-cbc", key, iv);
  const decrypted = Buffer.concat([
    decipher.update(Buffer.from(cipherB64, "base64")),
    decipher.final(),
  ]);
  return JSON.parse(decrypted.toString("utf8"));
}

function signRequest(encryptedPayload, timestamp, salt = SIGN_SALT) {
  const raw = `${encryptedPayload}.${timestamp}.${salt}`;
  return crypto.createHash("sha256").update(raw, "utf8").digest("hex");
}

function buildSignedRequest(businessParams, timestamp = Math.floor(Date.now() / 1000)) {
  const ts = Number(timestamp);
  const payload = aesEncryptJson(businessParams);
  const sign = signRequest(payload, ts);
  return { payload, ts, sign };
}

module.exports = {
  canonicalJson,
  aesEncryptJson,
  aesDecryptJson,
  signRequest,
  buildSignedRequest,
};

if (require.main === module) {
  const args = process.argv.slice(2);

  if (args[0] === "--build") {
    const params = JSON.parse(args[1] || "{}");
    const ts = args[2] ? Number(args[2]) : Math.floor(Date.now() / 1000);
    process.stdout.write(JSON.stringify(buildSignedRequest(params, ts)) + "\n");
  } else if (args[0] === "--decrypt") {
    const plain = aesDecryptJson(args[1] || "");
    process.stdout.write(JSON.stringify(plain) + "\n");
  } else {
    const sample = { category: "python_freelance", page: 1, page_size: 3 };
    const req = buildSignedRequest(sample, 1700000000);
    const recovered = aesDecryptJson(req.payload);
    if (canonicalJson(recovered) !== canonicalJson(sample)) {
      throw new Error("Node AES 往返加解密校验失败");
    }
    console.log("[L3 AES-CBC | Node.js] 加密签名与解密模块自测 PASS");
    console.log(`  明文参数 : ${canonicalJson(sample)}`);
    console.log(`  AES密文  : ${req.payload.slice(0, 36)}... (len=${req.payload.length})`);
    console.log(`  SHA256签 : ${req.sign.slice(0, 32)}... (len=${req.sign.length})`);
  }
}
