/**
 * L52: Ed25519 确定性非对称数字签名（Node.js 内置 crypto，零第三方依赖）
 *
 * 重点注意：
 * 1. Node.js 调用 Ed25519 时，crypto.sign(null, data, privateKey) 的第一个参数必须传 null！
 *    原因：PureEdDSA (Ed25519) 算法内部自带 SHA-512 哈希，不支持外部再套 digest 算法名。
 * 2. Ed25519 是完全确定性签名（Deterministic）：相同私钥 + 相同消息，Python 与 Node 每次产出的 64 字节签名 100% 逐字节相同！
 * 3. 本文件内置的 32 字节种子为 RFC 8032 Section 7.1 公开标准测试向量（仅用于教学演示）。
 */

"use strict";

const crypto = require("crypto");

// RFC 8032 Section 7.1 Test Vector 1 公开教学种子（非任何真实业务密钥）
const RFC8032_DEMO_SEED_HEX =
  "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";
const RFC8032_EMPTY_MSG_EXPECTED_SIG =
  "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155" +
  "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b";

// RFC 8410 Ed25519 PKCS#8 DER 固定前缀（16 字节）与 SPKI DER 固定前缀（12 字节）
const ED25519_PKCS8_PREFIX = Buffer.from("302e020100300506032b657004220420", "hex");
const ED25519_SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");

/**
 * 将 32 字节原始私钥种子包装为标准 PKCS#8 PEM，并派生对应 SPKI 公钥 PEM
 * @param {string} seedHex
 * @returns {{private_pem: string, public_pem: string, public_raw_hex: string}}
 */
function keypairFromSeedHex(seedHex = RFC8032_DEMO_SEED_HEX) {
  const seedBuf = Buffer.from(seedHex, "hex");
  if (seedBuf.length !== 32) {
    throw new Error("Ed25519 raw private seed must be exactly 32 bytes");
  }
  const pkcs8Der = Buffer.concat([ED25519_PKCS8_PREFIX, seedBuf]);
  const privKey = crypto.createPrivateKey({ key: pkcs8Der, format: "der", type: "pkcs8" });
  const pubKey = crypto.createPublicKey(privKey);
  const spkiDer = pubKey.export({ format: "der", type: "spki" });
  const pubRawHex = spkiDer.subarray(ED25519_SPKI_PREFIX.length).toString("hex");

  return {
    private_pem: privKey.export({ format: "pem", type: "pkcs8" }).toString(),
    public_pem: pubKey.export({ format: "pem", type: "spki" }).toString(),
    public_raw_hex: pubRawHex,
  };
}

/**
 * 对 UTF-8 字符串消息执行 Ed25519 确定性签名，返回 128 位十六进制（64 字节）
 * @param {string} message
 * @param {string} privatePem
 * @returns {string}
 */
function signMessageHex(message, privatePem) {
  const privKey = crypto.createPrivateKey(privatePem);
  const sigBuf = crypto.sign(null, Buffer.from(message, "utf8"), privKey);
  return sigBuf.toString("hex");
}

/**
 * 使用 SPKI 公钥 PEM 校验 Ed25519 十六进制签名
 * @param {string} message
 * @param {string} sigHex
 * @param {string} publicPem
 * @returns {boolean}
 */
function verifyMessageHex(message, sigHex, publicPem) {
  const pubKey = crypto.createPublicKey(publicPem);
  const sigBuf = Buffer.from(sigHex, "hex");
  if (sigBuf.length !== 64) {
    return false;
  }
  return crypto.verify(null, Buffer.from(message, "utf8"), pubKey, sigBuf);
}

/**
 * 组装 API 请求规范待签串（Detached Signature 模式）
 * 格式：METHOD\nPATH\nTIMESTAMP\nNONCE\nSHA256_HEX(BODY)
 */
function buildCanonicalString(method, path, timestamp, nonce, bodyText) {
  const bodyHash = crypto.createHash("sha256").update(bodyText, "utf8").digest("hex");
  const canonical = `${method.toUpperCase()}\n${path}\n${timestamp}\n${nonce}\n${bodyHash}`;
  return { canonical, body_sha256: bodyHash };
}

/**
 * 对完整 API 请求生成 Detached Ed25519 签名（供 Python 通过 NodeRunner 调用）
 */
function signApiRequest(payload) {
  const { method, path, timestamp, nonce, body_text, private_pem } = payload;
  const { canonical, body_sha256 } = buildCanonicalString(
    method,
    path,
    timestamp,
    nonce,
    body_text
  );
  const signatureHex = signMessageHex(canonical, private_pem);
  return {
    canonical,
    body_sha256,
    signature_hex: signatureHex,
    sig_bytes: signatureHex.length / 2,
  };
}

module.exports = {
  RFC8032_DEMO_SEED_HEX,
  keypairFromSeedHex,
  signMessageHex,
  verifyMessageHex,
  buildCanonicalString,
  signApiRequest,
};

if (require.main === module) {
  const kp = keypairFromSeedHex(RFC8032_DEMO_SEED_HEX);
  const emptySig = signMessageHex("", kp.private_pem);
  if (emptySig !== RFC8032_EMPTY_MSG_EXPECTED_SIG) {
    throw new Error("RFC 8032 Test Vector 1 signature mismatch!");
  }

  const sig1 = signMessageHex("order=5201&amount=199", kp.private_pem);
  const sig2 = signMessageHex("order=5201&amount=199", kp.private_pem);
  if (sig1 !== sig2 || sig1.length !== 128) {
    throw new Error("Ed25519 must be deterministic 64-byte signature!");
  }

  const okVerify = verifyMessageHex("order=5201&amount=199", sig1, kp.public_pem);
  const tamperVerify = verifyMessageHex("order=5201&amount=999", sig1, kp.public_pem);
  if (!okVerify || tamperVerify) {
    throw new Error("Ed25519 verify / tamper check failed!");
  }

  console.log("[L52 JS Self-Test] PASS");
  console.log(`  RFC 8032 Vector 1 match: true (sig_bytes=${emptySig.length / 2})`);
  console.log(`  Deterministic double-sign equal: ${sig1 === sig2}`);
  console.log(`  Verify valid=${okVerify}, tampered=${tamperVerify}`);
}
