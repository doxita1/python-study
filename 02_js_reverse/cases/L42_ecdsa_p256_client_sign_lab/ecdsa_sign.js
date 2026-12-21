/**
 * L42 实战案例：客户端 ECDSA (P-256 / SHA-256) 签名 —— 浏览器 Web Crypto 原生 IEEE P1363 (64B r||s)
 * Node.js v24 原生 `globalThis.crypto.subtle`（与 Chrome 浏览器 100% 同源！）
 *
 * 逆向头号隐形大坑：
 *   - 浏览器 `crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, ...)` 输出的是
 *     固定 **64 字节 IEEE P1363 原始拼接 (`32B r || 32B s`)**！
 *   - Python `cryptography` 与 OpenSSL 默认输出的是 **70~72 字节变长 ASN.1 DER 编码**！
 *   - 如果直接把 Python 算出的 DER 签名发给只认 Web Crypto P1363 的后端，长度不对立刻报 400/403！
 *
 * 独立运行：
 *   node 02_js_reverse/cases/L42_ecdsa_p256_client_sign_lab/ecdsa_sign.js
 */

"use strict";

const { subtle } = globalThis.crypto;
const encoder = new TextEncoder();

async function generateP256Keypair() {
  const pair = await subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" },
    true,
    ["sign", "verify"]
  );
  const privateJwk = await subtle.exportKey("jwk", pair.privateKey);
  const publicSpki = await subtle.exportKey("spki", pair.publicKey);
  return {
    private_jwk: privateJwk,
    public_spki_b64: Buffer.from(publicSpki).toString("base64"),
  };
}

/**
 * 浏览器同款 Web Crypto ECDSA-P256-SHA256 签名 -> 严格 64 字节 IEEE P1363 (r || s) Base64
 */
async function signP1363WebCrypto(messageUtf8, privateJwk) {
  const privKey = await subtle.importKey(
    "jwk",
    privateJwk,
    { name: "ECDSA", namedCurve: "P-256" },
    false,
    ["sign"]
  );
  const sigBuf = await subtle.sign(
    { name: "ECDSA", hash: "SHA-256" },
    privKey,
    encoder.encode(String(messageUtf8))
  );
  const raw = Buffer.from(sigBuf);
  if (raw.length !== 64) {
    throw new Error(`预期 Web Crypto P1363 长度为 64 字节，实际为 ${raw.length}`);
  }
  return raw.toString("base64");
}

/**
 * 浏览器同款 Web Crypto ECDSA 验签（接收 64B P1363 Base64 签名 + SPKI Base64 公钥）
 */
async function verifyP1363WebCrypto(messageUtf8, sigP1363B64, publicSpkiB64) {
  const pubKey = await subtle.importKey(
    "spki",
    Buffer.from(publicSpkiB64, "base64"),
    { name: "ECDSA", namedCurve: "P-256" },
    false,
    ["verify"]
  );
  return subtle.verify(
    { name: "ECDSA", hash: "SHA-256" },
    pubKey,
    Buffer.from(sigP1363B64, "base64"),
    encoder.encode(String(messageUtf8))
  );
}

module.exports = {
  generateP256Keypair,
  signP1363WebCrypto,
  verifyP1363WebCrypto,
};

if (require.main === module) {
  (async () => {
    const kp = await generateP256Keypair();
    const msg = "/api/v5/signed-tx|1700000000|{\"page\":1}";
    // 演示 ECDSA 含随机数 k：同一明文连续签两次，签名字符串不同，但都是 64B 且均验签通过！
    const sig1 = await signP1363WebCrypto(msg, kp.private_jwk);
    const sig2 = await signP1363WebCrypto(msg, kp.private_jwk);
    const ok1 = await verifyP1363WebCrypto(msg, sig1, kp.public_spki_b64);
    const ok2 = await verifyP1363WebCrypto(msg, sig2, kp.public_spki_b64);
    if (!ok1 || !ok2 || sig1 === sig2) {
      throw new Error("Node Web Crypto ECDSA 自测异常");
    }
    console.log("[L42 ECDSA-P256 | Node.js crypto.subtle] IEEE P1363(64B) 自测 PASS");
    console.log(`  随机 k 特性 : 同明文两次签名不同 (sig1 != sig2)，但均验签 PASS`);
    console.log(`  P1363 长度  : ${Buffer.from(sig1, "base64").length} bytes (固定 32B r || 32B s)`);
    console.log(`  签名预览    : ${sig1.slice(0, 44)}...`);
  })().catch((err) => {
    console.error(`[L42 ecdsa_sign] 失败: ${err.message}`);
    process.exit(1);
  });
}
