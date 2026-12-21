/**
 * L57: scrypt (N/r/p) 内存困难型慢哈希 KDF + AES-256-GCM 跨语言对齐（Node.js 内置 crypto）
 *
 * 重点注意：
 * 1. 内存计算公式：scrypt 约消耗 128 * N * r 字节内存（N=16384, r=8 -> 16 MiB），
 *    务必显式提高 maxmem（如 64 * 1024 * 1024），避免较大 N 触发 ERR_CRYPTO_INVALID_SCRYPT_PARAMS。
 * 2. 服务端下发的 salt_hex（32 位十六进制）必须 Buffer.from(saltHex, "hex") 解为 16 字节原始盐，
 *    不能直接按 UTF-8 字符串传给 scryptSync！
 */

"use strict";

const crypto = require("crypto");

const DEFAULT_MAXMEM = 64 * 1024 * 1024;

/**
 * 派生指定长度的 scrypt 密钥（Hex 输出）
 * @param {string} passphrase
 * @param {string} saltHex - 十六进制编码的原始盐字节
 * @param {number} [N=16384]
 * @param {number} [r=8]
 * @param {number} [p=1]
 * @param {number} [dkLen=32]
 * @returns {string}
 */
function deriveKeyHex(passphrase, saltHex, N = 16384, r = 8, p = 1, dkLen = 32) {
  const saltBuf = Buffer.from(saltHex, "hex");
  const dk = crypto.scryptSync(Buffer.from(passphrase, "utf8"), saltBuf, dkLen, {
    N,
    r,
    p,
    maxmem: DEFAULT_MAXMEM,
  });
  return dk.toString("hex");
}

/**
 * 打包发送给 /api/kdf/vault 的加密载荷 + X-Kdf-Proof
 */
function encryptVaultPayload(payload) {
  const { passphrase, session_id, salt_hex, N, r, p, dkLen, plaintext } = payload;
  const keyBuf = Buffer.from(deriveKeyHex(passphrase, salt_hex, N, r, p, dkLen), "hex");
  const iv = crypto.randomBytes(12);
  const ivHex = iv.toString("hex");

  const cipher = crypto.createCipheriv("aes-256-gcm", keyBuf, iv);
  cipher.setAAD(Buffer.from(session_id, "ascii"));
  const ciphertext = Buffer.concat([cipher.update(plaintext, "utf8"), cipher.final()]);
  const tag = cipher.getAuthTag();

  const proof = crypto
    .createHmac("sha256", keyBuf)
    .update(`${session_id}|${ivHex}`, "utf8")
    .digest("hex");

  return {
    proof,
    iv_hex: ivHex,
    ciphertext_hex: ciphertext.toString("hex"),
    tag_hex: tag.toString("hex"),
  };
}

/**
 * 解密 /api/kdf/vault 返回的 AES-256-GCM 密文响应
 */
function decryptVaultPayload(payload) {
  const { passphrase, session_id, salt_hex, N, r, p, dkLen, iv_hex, ciphertext_hex, tag_hex } = payload;
  const keyBuf = Buffer.from(deriveKeyHex(passphrase, salt_hex, N, r, p, dkLen), "hex");
  const decipher = crypto.createDecipheriv("aes-256-gcm", keyBuf, Buffer.from(iv_hex, "hex"));
  decipher.setAAD(Buffer.from(session_id, "ascii"));
  decipher.setAuthTag(Buffer.from(tag_hex, "hex"));
  const plain = Buffer.concat([
    decipher.update(Buffer.from(ciphertext_hex, "hex")),
    decipher.final(),
  ]).toString("utf8");
  return plain;
}

module.exports = {
  deriveKeyHex,
  encryptVaultPayload,
  decryptVaultPayload,
};

if (require.main === module) {
  // RFC 7914 Section 12 官方标准测试向量 2: scrypt("password", "NaCl", N=1024, r=8, p=16, dkLen=64)
  const rfcSaltHex = Buffer.from("NaCl", "utf8").toString("hex");
  const rfcDk = deriveKeyHex("password", rfcSaltHex, 1024, 8, 16, 64);
  const rfcExpected =
    "fdbabe1c9d3472007856e7190d01e9fe7c6ad7cbc8237830e77376634b373162" +
    "2eaf30d92e22a3886ff109279d9830dac727afb94a83ee6d8360cbdfa2cc0640";
  if (rfcDk !== rfcExpected) {
    throw new Error("RFC 7914 Test Vector 2 mismatch!");
  }

  const demoSalt = "00112233445566778899aabbccddeeff";
  const packed = encryptVaultPayload({
    passphrase: "demo-vault-passphrase",
    session_id: "sess_demo_01",
    salt_hex: demoSalt,
    N: 16384,
    r: 8,
    p: 1,
    dkLen: 32,
    plaintext: JSON.stringify({ page: 1, title: "scrypt 慢哈希测试" }),
  });
  const dec = decryptVaultPayload({
    passphrase: "demo-vault-passphrase",
    session_id: "sess_demo_01",
    salt_hex: demoSalt,
    N: 16384,
    r: 8,
    p: 1,
    dkLen: 32,
    iv_hex: packed.iv_hex,
    ciphertext_hex: packed.ciphertext_hex,
    tag_hex: packed.tag_hex,
  });
  if (!dec.includes("scrypt 慢哈希测试")) {
    throw new Error("Vault round-trip mismatch!");
  }

  console.log("[L57 JS Self-Test] PASS");
  console.log("  RFC 7914 Vector 2 (N=1024, r=8, p=16, dkLen=64): MATCH");
  console.log(`  Demo N=16384 AES-256-GCM round-trip: OK (proof_len=${packed.proof.length})`);
}
