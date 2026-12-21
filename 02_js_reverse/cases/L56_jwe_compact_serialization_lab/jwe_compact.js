/**
 * L56: RFC 7516 JWE Compact Serialization（5 段式密文令牌）Node.js 零依赖实现
 *
 * 算法组合：alg = "RSA-OAEP-256"（RSA-2048 OAEP + SHA-256），enc = "A256GCM"（AES-256-GCM）
 * 五段结构：<b64url(protected_header)>.<b64url(encrypted_cek)>.<b64url(iv12)>.<b64url(ciphertext)>.<b64url(tag16)>
 * 关键规范：AES-256-GCM 的 AAD 必须是第 1 段 Base64URL 字符串的 ASCII 字节（Buffer.from(protectedB64, "ascii")）！
 */

"use strict";

const crypto = require("crypto");

function toBase64UrlNoPad(buf) {
  return Buffer.from(buf)
    .toString("base64")
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/g, "");
}

function fromBase64UrlNoPad(str) {
  let padded = str.replace(/-/g, "+").replace(/_/g, "/");
  while (padded.length % 4 !== 0) {
    padded += "=";
  }
  return Buffer.from(padded, "base64");
}

/**
 * 加载 JWK（来自 /api/jwks）或 PEM 格式的 RSA 公钥
 * @param {object|string} pubKeyInput
 * @returns {crypto.KeyObject}
 */
function loadPublicKey(pubKeyInput) {
  if (typeof pubKeyInput === "string") {
    return crypto.createPublicKey(pubKeyInput);
  }
  return crypto.createPublicKey({ key: pubKeyInput, format: "jwk" });
}

/**
 * RFC 7516 JWE Compact 加密（RSA-OAEP-256 + A256GCM）
 * @param {string} plaintextUtf8
 * @param {object|string} pubKeyInput - JWK 对象或 SPKI PEM
 * @param {string} [kid="demo-rsa-2026"]
 * @returns {string} 5 段式 JWE 字符串
 */
function encryptJweCompact(plaintextUtf8, pubKeyInput, kid = "demo-rsa-2026") {
  const pubKey = loadPublicKey(pubKeyInput);
  const protectedHeader = {
    alg: "RSA-OAEP-256",
    enc: "A256GCM",
    kid,
  };
  const protectedB64 = toBase64UrlNoPad(Buffer.from(JSON.stringify(protectedHeader), "utf8"));
  const aad = Buffer.from(protectedB64, "ascii");

  // 1. 生成 32 字节（256-bit）随机内容加密密钥 CEK 与 12 字节 GCM IV
  const cek = crypto.randomBytes(32);
  const iv = crypto.randomBytes(12);

  // 2. 用服务端 RSA-2048 公钥（RSA-OAEP-256）包裹 CEK
  const encryptedCek = crypto.publicEncrypt(
    {
      key: pubKey,
      padding: crypto.constants.RSA_PKCS1_OAEP_PADDING,
      oaepHash: "sha256",
    },
    cek
  );

  // 3. 用 CEK + IV + AAD 执行 AES-256-GCM 加密并提取 16 字节 Auth Tag
  const cipher = crypto.createCipheriv("aes-256-gcm", cek, iv);
  cipher.setAAD(aad);
  const ciphertext = Buffer.concat([cipher.update(plaintextUtf8, "utf8"), cipher.final()]);
  const tag = cipher.getAuthTag();

  return [
    protectedB64,
    toBase64UrlNoPad(encryptedCek),
    toBase64UrlNoPad(iv),
    toBase64UrlNoPad(ciphertext),
    toBase64UrlNoPad(tag),
  ].join(".");
}

/**
 * RFC 7516 JWE Compact 解密（RSA-OAEP-256 + A256GCM）
 * @param {string} jweToken
 * @param {string} privatePem - PKCS#8 / PKCS#1 PEM 私钥
 * @returns {{header: object, plaintext: string}}
 */
function decryptJweCompact(jweToken, privatePem) {
  const parts = jweToken.split(".");
  if (parts.length !== 5) {
    throw new Error(`Invalid JWE compact serialization: expected 5 segments, got ${parts.length}`);
  }
  const [protectedB64, encCekB64, ivB64, ctB64, tagB64] = parts;
  const header = JSON.parse(fromBase64UrlNoPad(protectedB64).toString("utf8"));
  if (header.alg !== "RSA-OAEP-256" || header.enc !== "A256GCM") {
    throw new Error(`Unsupported JWE alg/enc: ${header.alg}/${header.enc}`);
  }

  const privKey = crypto.createPrivateKey(privatePem);
  const cek = crypto.privateDecrypt(
    {
      key: privKey,
      padding: crypto.constants.RSA_PKCS1_OAEP_PADDING,
      oaepHash: "sha256",
    },
    fromBase64UrlNoPad(encCekB64)
  );

  const iv = fromBase64UrlNoPad(ivB64);
  const ciphertext = fromBase64UrlNoPad(ctB64);
  const tag = fromBase64UrlNoPad(tagB64);
  const aad = Buffer.from(protectedB64, "ascii");

  const decipher = crypto.createDecipheriv("aes-256-gcm", cek, iv);
  decipher.setAAD(aad);
  decipher.setAuthTag(tag);
  const plaintext = Buffer.concat([decipher.update(ciphertext), decipher.final()]).toString("utf8");

  return { header, plaintext };
}

module.exports = {
  toBase64UrlNoPad,
  fromBase64UrlNoPad,
  encryptJweCompact,
  decryptJweCompact,
};

if (require.main === module) {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
  const jwkPub = { ...publicKey.export({ format: "jwk" }), kid: "demo-rsa-2026" };
  const privPem = privateKey.export({ format: "pem", type: "pkcs8" }).toString();

  const sample = JSON.stringify({ page: 1, product: "RFC7516-五段式JWE测试", price: 299.0 });
  const jwe = encryptJweCompact(sample, jwkPub, "demo-rsa-2026");
  const segments = jwe.split(".");
  if (segments.length !== 5) {
    throw new Error("Expected 5 JWE segments");
  }

  const decoded = decryptJweCompact(jwe, privPem);
  if (decoded.plaintext !== sample) {
    throw new Error("JWE decrypt mismatch");
  }

  // 验证篡改第 1 段 Protected Header 会破坏 AES-GCM AAD 校验
  const badHeaderB64 = toBase64UrlNoPad(
    Buffer.from(JSON.stringify({ alg: "RSA-OAEP-256", enc: "A256GCM", kid: "tampered" }), "utf8")
  );
  const tamperedJwe = [badHeaderB64, ...segments.slice(1)].join(".");
  let aadBlocked = false;
  try {
    decryptJweCompact(tamperedJwe, privPem);
  } catch (_err) {
    aadBlocked = true;
  }
  if (!aadBlocked) {
    throw new Error("Tampered JWE protected header MUST fail AAD check!");
  }

  console.log("[L56 JS Self-Test] PASS");
  console.log(`  JWE compact segments=${segments.length} | alg=${decoded.header.alg} | enc=${decoded.header.enc}`);
  console.log("  Round-trip encrypt/decrypt: OK | Tampered protected header AAD check: BLOCKED");
}
