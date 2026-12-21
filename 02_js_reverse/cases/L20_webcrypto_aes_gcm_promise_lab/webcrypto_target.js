/**
 * L20 实战案例：2026 现代前端 Web Crypto API (`crypto.subtle`) PBKDF2 + AES-256-GCM 异步加解密
 *
 * 为什么现代新站点越来越少引 CryptoJS，改用浏览器原生 `window.crypto.subtle`？
 *   1. 零第三方库体积、硬件加速、全异步 Promise；
 *   2. AES-GCM 自带完整性认证标签（AuthTag 16 字节），篡改密文或 AAD 任意 1 字节都会解密失败！
 *   3. Node.js 19+/24 内置了与 Chrome 浏览器 100% 同源的 `globalThis.crypto.subtle`！
 *
 * 【跨语言核心大坑】：
 *   浏览器 `crypto.subtle.encrypt("AES-GCM", ...)` 返回的 ArrayBuffer 实际上是：
 *     `[密文 ciphertext] + [尾部 16 字节 AuthTag]` 拼在一起的！
 *   Python pycryptodome 必须先切片 `ct, tag = raw[:-16], raw[-16:]` 再调 `decrypt_and_verify(ct, tag)`！
 *
 * 独立运行：
 *   node 02_js_reverse/cases/L20_webcrypto_aes_gcm_promise_lab/webcrypto_target.js
 */

"use strict";

const { subtle } = globalThis.crypto;
const encoder = new TextEncoder();
const decoder = new TextDecoder();

const PASSPHRASE = "WebCrypto_Lab20_Passphrase";
const PBKDF2_SALT = "L20_PBKDF2_SALT_2026";
const PBKDF2_ITERATIONS = 10000;
const DEFAULT_AAD = "lab20:v1:webcrypto";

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

async function deriveAesKey(passphrase = PASSPHRASE, saltStr = PBKDF2_SALT, iterations = PBKDF2_ITERATIONS) {
  const keyMaterial = await subtle.importKey(
    "raw",
    encoder.encode(passphrase),
    { name: "PBKDF2" },
    false,
    ["deriveKey", "deriveBits"]
  );
  return subtle.deriveKey(
    {
      name: "PBKDF2",
      salt: encoder.encode(saltStr),
      iterations,
      hash: "SHA-256",
    },
    keyMaterial,
    { name: "AES-GCM", length: 256 },
    true,
    ["encrypt", "decrypt"]
  );
}

/**
 * 导出 PBKDF2 派生的 32 字节密钥十六进制（用于与 Python hashlib.pbkdf2_hmac 逐字节核对）
 */
async function deriveAes256KeyHex(passphrase = PASSPHRASE, saltStr = PBKDF2_SALT, iterations = PBKDF2_ITERATIONS) {
  const key = await deriveAesKey(passphrase, saltStr, iterations);
  const raw = await subtle.exportKey("raw", key);
  return Buffer.from(raw).toString("hex");
}

/**
 * 异步 Web Crypto AES-256-GCM 加密（支持自定义 12 字节 IV 以便双端验算）
 * 返回：{ iv: 24位Hex(12B), aad: string, data: Base64(ciphertext || tag16) }
 */
async function encryptPayload(plainObj, ivHex = undefined, aadStr = DEFAULT_AAD) {
  const key = await deriveAesKey();
  const iv = ivHex
    ? Uint8Array.from(Buffer.from(ivHex, "hex"))
    : globalThis.crypto.getRandomValues(new Uint8Array(12));
  if (iv.byteLength !== 12) {
    throw new Error("AES-GCM 标准推荐 IV 长度必须为 12 字节（24 位 Hex）");
  }

  const plainBytes = encoder.encode(canonicalJson(plainObj));
  const aadBytes = encoder.encode(aadStr);

  // subtle.encrypt 返回值 = ciphertext || authTag(16 bytes)
  const combinedBuf = await subtle.encrypt(
    {
      name: "AES-GCM",
      iv,
      additionalData: aadBytes,
      tagLength: 128,
    },
    key,
    plainBytes
  );

  const combined = Buffer.from(combinedBuf);
  return {
    iv: Buffer.from(iv).toString("hex"),
    aad: aadStr,
    data: combined.toString("base64"),
    cipher_len: combined.length - 16,
    tag_len: 16,
  };
}

/**
 * 异步 Web Crypto AES-256-GCM 解密（同时校验 16 字节 AuthTag 与 AAD）
 */
async function decryptPayload(ivHex, dataB64, aadStr = DEFAULT_AAD) {
  const key = await deriveAesKey();
  const iv = Uint8Array.from(Buffer.from(ivHex, "hex"));
  const combined = Uint8Array.from(Buffer.from(dataB64, "base64"));
  const aadBytes = encoder.encode(aadStr);

  const plainBuf = await subtle.decrypt(
    {
      name: "AES-GCM",
      iv,
      additionalData: aadBytes,
      tagLength: 128,
    },
    key,
    combined
  );
  return JSON.parse(decoder.decode(plainBuf));
}

module.exports = {
  PASSPHRASE,
  PBKDF2_SALT,
  PBKDF2_ITERATIONS,
  DEFAULT_AAD,
  canonicalJson,
  deriveAes256KeyHex,
  encryptPayload,
  decryptPayload,
};

if (require.main === module) {
  (async () => {
    const keyHex = await deriveAes256KeyHex();
    const fixedIv = "00112233445566778899aabb";
    const sample = { page: 1, page_size: 3, query: "WebCrypto现代前端" };
    const enc = await encryptPayload(sample, fixedIv, DEFAULT_AAD);
    const dec = await decryptPayload(enc.iv, enc.data, enc.aad);
    if (canonicalJson(dec) !== canonicalJson(sample)) {
      throw new Error("Web Crypto AES-256-GCM 自测还原失败");
    }
    console.log("[L20 Web Crypto API | Node.js crypto.subtle] PBKDF2 + AES-256-GCM 自测 PASS");
    console.log(`  PBKDF2 密钥 : ${keyHex.slice(0, 32)}... (32 bytes / AES-256)`);
    console.log(`  密文结构    : iv=12B | ciphertext=${enc.cipher_len}B + 尾部AuthTag=${enc.tag_len}B (免PKCS7填充)`);
    console.log(`  Base64 密文 : ${enc.data.slice(0, 40)}... (len=${enc.data.length})`);
  })().catch((err) => {
    console.error(`[L20 webcrypto_target] 失败: ${err.message}`);
    process.exit(1);
  });
}
