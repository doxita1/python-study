/**
 * ============================================================================
 * L27 企业级信封加密（Node.js 版）：RSA-OAEP-SHA256 + AES-256-GCM 双向加解密
 * ============================================================================
 *
 * 完整实现现代金融/政务/SaaS 常见的信封加密协议（零外部依赖，仅用 Node 内置 crypto）：
 *   1. 客户端每次请求随机生成 32 字节一次性 AES-256 会话密钥；
 *   2. 用服务端 RSA 公钥以 **RSA-OAEP (SHA-256)** 包装会话密钥 -> `encKey`；
 *      （注意：默认 SHA-1 与 SHA-256 绝不兼容，是实战头号坑！）
 *   3. 用该会话密钥以 **AES-256-GCM**（12B IV + AAD + 尾部拼 16B AuthTag）加密请求 JSON -> `cipher`；
 *   4. 服务端解包同一会话密钥并反向用 AES-256-GCM 加密响应，客户端原地验签解密！
 *
 * 直接运行自测：
 *   node 02_js_reverse/cases/L27_envelope_oaep_gcm_lab/envelope_crypto.js
 */

"use strict";

const crypto = require("crypto");

const REQ_AAD = "L27|POST|/api/secure/orders";
const RESP_AAD = "L27|RESP|/api/secure/orders";

function rsaOaepSha256Encrypt(rawBuf, publicKeyPem) {
  return crypto
    .publicEncrypt(
      {
        key: publicKeyPem,
        padding: crypto.constants.RSA_PKCS1_OAEP_PADDING,
        oaepHash: "sha256",
      },
      rawBuf
    )
    .toString("base64");
}

function rsaOaepSha256Decrypt(cipherB64, privateKeyPem) {
  return crypto.privateDecrypt(
    {
      key: privateKeyPem,
      padding: crypto.constants.RSA_PKCS1_OAEP_PADDING,
      oaepHash: "sha256",
    },
    Buffer.from(String(cipherB64), "base64")
  );
}

/**
 * AES-256-GCM 加密：返回 Base64(ciphertext || 16B authTag)，与 WebCrypto & Python 对齐。
 */
function aes256GcmEncrypt(obj, sessionKeyBuf, ivBuf, aadStr) {
  const cipher = crypto.createCipheriv("aes-256-gcm", sessionKeyBuf, ivBuf);
  cipher.setAAD(Buffer.from(String(aadStr), "utf8"));
  const ct = Buffer.concat([cipher.update(JSON.stringify(obj), "utf8"), cipher.final()]);
  const tag = cipher.getAuthTag(); // 固定 16 字节
  return Buffer.concat([ct, tag]).toString("base64");
}

/**
 * AES-256-GCM 解密：自动拆分尾部 16B AuthTag 并校验 AAD 完整性。
 */
function aes256GcmDecrypt(cipherWithTagB64, sessionKeyBuf, ivBuf, aadStr) {
  const combined = Buffer.from(String(cipherWithTagB64), "base64");
  if (combined.length < 16) {
    throw new Error("Invalid AES-GCM payload: shorter than 16-byte AuthTag");
  }
  const ct = combined.subarray(0, combined.length - 16);
  const tag = combined.subarray(combined.length - 16);

  const decipher = crypto.createDecipheriv("aes-256-gcm", sessionKeyBuf, ivBuf);
  decipher.setAAD(Buffer.from(String(aadStr), "utf8"));
  decipher.setAuthTag(tag);
  const plain = Buffer.concat([decipher.update(ct), decipher.final()]).toString("utf8");
  return JSON.parse(plain);
}

/** 构造完整信封加密请求，同时返回 sessionKeyHex 供后续解密服务端响应 */
function buildEnvelopeRequest(payloadObj, publicKeyPem, sessionKeyHex = null, ivHex = null) {
  const sessionKeyBuf = sessionKeyHex
    ? Buffer.from(sessionKeyHex, "hex")
    : crypto.randomBytes(32);
  const ivBuf = ivHex ? Buffer.from(ivHex, "hex") : crypto.randomBytes(12);

  const encKey = rsaOaepSha256Encrypt(sessionKeyBuf, publicKeyPem);
  const cipher = aes256GcmEncrypt(payloadObj, sessionKeyBuf, ivBuf, REQ_AAD);

  return {
    body: {
      encKey,
      iv: ivBuf.toString("base64"),
      aad: REQ_AAD,
      cipher,
    },
    sessionKeyHex: sessionKeyBuf.toString("hex"),
  };
}

/** 使用本次请求的临时 AES-256 会话密钥解密服务端 GCM 密文响应 */
function decryptEnvelopeResponse(respObj, sessionKeyHex) {
  const sessionKeyBuf = Buffer.from(String(sessionKeyHex), "hex");
  const ivBuf = Buffer.from(String(respObj.iv), "base64");
  const aadStr = String(respObj.aad || RESP_AAD);
  return aes256GcmDecrypt(respObj.cipher, sessionKeyBuf, ivBuf, aadStr);
}

module.exports = {
  REQ_AAD,
  RESP_AAD,
  rsaOaepSha256Encrypt,
  rsaOaepSha256Decrypt,
  aes256GcmEncrypt,
  aes256GcmDecrypt,
  buildEnvelopeRequest,
  decryptEnvelopeResponse,
};

if (require.main === module) {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("rsa", {
    modulusLength: 2048,
    publicKeyEncoding: { type: "spki", format: "pem" },
    privateKeyEncoding: { type: "pkcs8", format: "pem" },
  });
  const sample = { page: 1, category: "enterprise_orders", ts: 1700000000 };
  const built = buildEnvelopeRequest(sample, publicKey);
  const unwrappedKey = rsaOaepSha256Decrypt(built.body.encKey, privateKey);
  const decrypted = aes256GcmDecrypt(
    built.body.cipher,
    unwrappedKey,
    Buffer.from(built.body.iv, "base64"),
    built.body.aad
  );
  if (decrypted.category !== sample.category) {
    throw new Error("Node envelope round-trip verification failed!");
  }
  console.log("[L27 envelope_crypto.js] RSA-OAEP-SHA256 + AES-256-GCM 信封加密自测 PASS");
  console.log(`  encKey(OAEP-SHA256): ${built.body.encKey.slice(0, 36)}... (len=${built.body.encKey.length})`);
  console.log(`  cipher(AES-256-GCM): ${built.body.cipher.slice(0, 36)}... (往返解密 OK)`);
}
