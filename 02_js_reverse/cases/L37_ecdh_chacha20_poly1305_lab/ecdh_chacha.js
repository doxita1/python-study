/**
 * L37 实战案例：2026 前沿现代密码套件 —— ECDH (P-256) + HKDF-SHA256 + ChaCha20-Poly1305
 * Node.js v24 原生 built-in `crypto` 零依赖实现
 *
 * 完整协商与传输流水线：
 *   1. 客户端与服务端各自生成临时 P-256 椭圆曲线密钥对，交换未压缩公钥 (`04` + 32B X + 32B Y = 130 位 Hex)；
 *   2. 双方用各自私钥 + 对方公钥独立算出相同的 32 字节 ECDH 共享秘密（前向安全，公钥明文传输也不怕窃听！）；
 *   3. 通过 RFC 5869 `HKDF-SHA256(sharedSecret, salt, info)` 派生出均匀分布的 32 字节会话密钥；
 *   4. 使用 RFC 8439 `ChaCha20-Poly1305`（12 字节 Nonce + AAD + 尾部 16 字节 Poly1305 AuthTag）双向加密数据！
 *
 * 独立运行：
 *   node 02_js_reverse/cases/L37_ecdh_chacha20_poly1305_lab/ecdh_chacha.js
 */

"use strict";

const crypto = require("crypto");

const HKDF_SALT = Buffer.from("L37_ECDH_HKDF_SALT_2026", "utf8");
const HKDF_INFO = Buffer.from("lab37:ecdh-p256:chacha20-poly1305:v1", "utf8");
const DEFAULT_AAD = "lab37:stream:v1";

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

/**
 * 生成临时 P-256 (prime256v1 / SECP256R1) 密钥对（返回私钥 Hex 与 130 位 04 开头未压缩公钥 Hex）
 */
function generateEcdhKeypair() {
  const ecdh = crypto.createECDH("prime256v1");
  ecdh.generateKeys();
  return {
    private_hex: ecdh.getPrivateKey("hex"),
    public_hex: ecdh.getPublicKey("hex", "uncompressed"),
  };
}

/**
 * 根据己方私钥 Hex + 对端未压缩公钥 Hex，执行 ECDH + HKDF-SHA256 派生 32 字节会话密钥
 */
function deriveSessionKeyHex(myPrivateHex, peerPublicHex) {
  const ecdh = crypto.createECDH("prime256v1");
  ecdh.setPrivateKey(Buffer.from(myPrivateHex, "hex"));
  const sharedSecret = ecdh.computeSecret(Buffer.from(peerPublicHex, "hex"));
  const derived = crypto.hkdfSync("sha256", sharedSecret, HKDF_SALT, HKDF_INFO, 32);
  return Buffer.from(derived).toString("hex");
}

/**
 * ChaCha20-Poly1305 加密（12 字节 Nonce + AAD + 尾部 16 字节 Tag 拼接后 Base64）
 */
function chachaEncrypt(plainObj, keyHex32, nonceHex24 = undefined, aadStr = DEFAULT_AAD) {
  const keyBuf = Buffer.from(keyHex32, "hex");
  const nonceBuf = nonceHex24 ? Buffer.from(nonceHex24, "hex") : crypto.randomBytes(12);
  if (keyBuf.length !== 32) throw new Error("ChaCha20-Poly1305 密钥必须为 32 字节");
  if (nonceBuf.length !== 12) throw new Error("ChaCha20-Poly1305 Nonce 必须为 12 字节（24 位 Hex）");

  const cipher = crypto.createCipheriv("chacha20-poly1305", keyBuf, nonceBuf, { authTagLength: 16 });
  cipher.setAAD(Buffer.from(aadStr, "utf8"));
  const ct = Buffer.concat([cipher.update(canonicalJson(plainObj), "utf8"), cipher.final()]);
  const tag = cipher.getAuthTag();
  const combined = Buffer.concat([ct, tag]);

  return {
    nonce: nonceBuf.toString("hex"),
    aad: aadStr,
    data: combined.toString("base64"),
    cipher_len: ct.length,
    tag_len: tag.length,
  };
}

/**
 * ChaCha20-Poly1305 解密（拆分末尾 16 字节 Poly1305 AuthTag 并验证 AAD）
 */
function chachaDecrypt(dataB64, keyHex32, nonceHex24, aadStr = DEFAULT_AAD) {
  const keyBuf = Buffer.from(keyHex32, "hex");
  const nonceBuf = Buffer.from(nonceHex24, "hex");
  const combined = Buffer.from(dataB64, "base64");
  if (combined.length < 16) throw new Error("密文过短，缺少 16 字节 Poly1305 AuthTag");

  const ct = combined.subarray(0, combined.length - 16);
  const tag = combined.subarray(combined.length - 16);

  const decipher = crypto.createDecipheriv("chacha20-poly1305", keyBuf, nonceBuf, { authTagLength: 16 });
  decipher.setAAD(Buffer.from(aadStr, "utf8"));
  decipher.setAuthTag(tag);
  const plain = Buffer.concat([decipher.update(ct), decipher.final()]).toString("utf8");
  return JSON.parse(plain);
}

module.exports = {
  DEFAULT_AAD,
  generateEcdhKeypair,
  deriveSessionKeyHex,
  chachaEncrypt,
  chachaDecrypt,
};

if (require.main === module) {
  const alice = generateEcdhKeypair();
  const bob = generateEcdhKeypair();
  const keyA = deriveSessionKeyHex(alice.private_hex, bob.public_hex);
  const keyB = deriveSessionKeyHex(bob.private_hex, alice.public_hex);
  if (keyA !== keyB) throw new Error("ECDH + HKDF 双方派生密钥不一致！");

  const sample = { page: 1, suite: "ECDH-P256+ChaCha20-Poly1305" };
  const enc = chachaEncrypt(sample, keyA, "11223344556677889900aabb");
  const dec = chachaDecrypt(enc.data, keyB, enc.nonce, enc.aad);
  if (dec.suite !== sample.suite) throw new Error("ChaCha20-Poly1305 自测解密失败");

  console.log("[L37 ECDH-P256 + HKDF + ChaCha20-Poly1305 | Node.js] 自测 PASS");
  console.log(`  公钥格式 : ${alice.public_hex.slice(0, 26)}... (len=${alice.public_hex.length}, 04 未压缩点)`);
  console.log(`  HKDF密钥 : ${keyA.slice(0, 32)}... (双方独立协商一致, 32B)`);
  console.log(`  密文封装 : nonce=12B | ct=${enc.cipher_len}B + Poly1305 tag=${enc.tag_len}B`);
}
