/**
 * L62: 单字段打包密文黑盒 —— Encrypt-then-MAC (Base64(IV[16B] || AES-128-CBC-CT[16k B] || HMAC-SHA256[32B]))
 *
 * 重点注意：
 * 1. 加密密钥（encKey, 16B）与认证密钥（macKey, 32B）严格分离。
 * 2. HMAC-SHA256 覆盖的是 (IV || Ciphertext) 的原始字节，而非明文！
 * 3. 解密时必须先用 crypto.timingSafeEqual 常量时间校验末尾 32 字节 MAC，
 *    MAC 不通过直接抛错，绝对不能先调 AES 解密/去填充（彻底杜绝 Padding Oracle 漏洞）。
 */

"use strict";

const crypto = require("crypto");

const DEMO_ENC_KEY_UTF8 = "L62DemoEncKey016"; // 16 字节教学加密密钥
const DEMO_MAC_KEY_UTF8 = "L62DemoMacKeyForHmacSha256_32Chr"; // 32 字节教学 MAC 密钥

/**
 * 打包 Encrypt-then-MAC 单字段 Base64 密文
 * @param {string} plaintextUtf8
 * @param {string|null} [ivHexOverride] - 可选固定 16 字节 IV（用于跨语言字节一致性校验）
 * @param {string} [encKeyUtf8]
 * @param {string} [macKeyUtf8]
 * @returns {string}
 */
function sealEtmBase64(
  plaintextUtf8,
  ivHexOverride = null,
  encKeyUtf8 = DEMO_ENC_KEY_UTF8,
  macKeyUtf8 = DEMO_MAC_KEY_UTF8
) {
  const encKey = Buffer.from(encKeyUtf8, "utf8");
  const macKey = Buffer.from(macKeyUtf8, "utf8");
  const iv = ivHexOverride ? Buffer.from(ivHexOverride, "hex") : crypto.randomBytes(16);
  if (iv.length !== 16) {
    throw new Error("IV must be exactly 16 bytes");
  }

  const cipher = crypto.createCipheriv("aes-128-cbc", encKey, iv);
  const ct = Buffer.concat([cipher.update(plaintextUtf8, "utf8"), cipher.final()]);

  const ivAndCt = Buffer.concat([iv, ct]);
  const mac = crypto.createHmac("sha256", macKey).update(ivAndCt).digest();
  return Buffer.concat([ivAndCt, mac]).toString("base64");
}

/**
 * 拆解并严格先验 MAC 再解密 Encrypt-then-MAC 单字段 Base64 密文
 * @param {string} blobBase64
 * @param {string} [encKeyUtf8]
 * @param {string} [macKeyUtf8]
 * @returns {string}
 */
function openEtmBase64(
  blobBase64,
  encKeyUtf8 = DEMO_ENC_KEY_UTF8,
  macKeyUtf8 = DEMO_MAC_KEY_UTF8
) {
  const raw = Buffer.from(blobBase64, "base64");
  if (raw.length < 64 || (raw.length - 48) % 16 !== 0) {
    throw new Error(`Invalid EtM blob length: ${raw.length}`);
  }

  const iv = raw.subarray(0, 16);
  const ct = raw.subarray(16, raw.length - 32);
  const tag = raw.subarray(raw.length - 32);
  const ivAndCt = raw.subarray(0, raw.length - 32);

  // 第 1 步：必须先常量时间验证 HMAC-SHA256，不通过绝不执行 AES 解密！
  const expectedMac = crypto
    .createHmac("sha256", Buffer.from(macKeyUtf8, "utf8"))
    .update(ivAndCt)
    .digest();
  if (!crypto.timingSafeEqual(expectedMac, tag)) {
    throw new Error("mac_verification_failed");
  }

  // 第 2 步：MAC 通过后再执行 AES-128-CBC-PKCS7 解密
  const decipher = crypto.createDecipheriv("aes-128-cbc", Buffer.from(encKeyUtf8, "utf8"), iv);
  return Buffer.concat([decipher.update(ct), decipher.final()]).toString("utf8");
}

module.exports = {
  DEMO_ENC_KEY_UTF8,
  DEMO_MAC_KEY_UTF8,
  sealEtmBase64,
  openEtmBase64,
};

if (require.main === module) {
  const sample = JSON.stringify({ page: 1, account: "企业对公户-EtM", amount: 8800.5 });
  const blob = sealEtmBase64(sample);
  const raw = Buffer.from(blob, "base64");
  const opened = openEtmBase64(blob);
  if (opened !== sample) {
    throw new Error("EtM round-trip failed!");
  }

  // 翻转密文区 1 bit -> 必须在 AES 解密之前被 MAC 拦截
  const tampered = Buffer.from(raw);
  tampered[20] ^= 0x01;
  let macBlocked = false;
  try {
    openEtmBase64(tampered.toString("base64"));
  } catch (err) {
    macBlocked = String(err.message).includes("mac_verification_failed");
  }
  if (!macBlocked) {
    throw new Error("Tampered EtM blob MUST fail MAC verification!");
  }

  console.log("[L62 JS Self-Test] PASS");
  console.log(`  Packed blob raw_len=${raw.length} (16B IV + ${raw.length - 48}B CT + 32B MAC)`);
  console.log("  Round-trip seal/open: OK | 1-bit CT flip blocked before AES decrypt: true");
}
