/**
 * L53: 冷门对称加密排坑 —— AES-128-CFB / AES-128-OFB / AES-128-CBC + ZeroPadding
 *
 * 使用项目已有依赖 crypto-js（位于 02_js_reverse/node_modules/crypto-js，无需额外安装）。
 *
 * 重点注意：
 * 1. CryptoJS.mode.CFB 使用的是 128-bit 分组反馈（等价于 Python pycryptodome 的 segment_size=128，而非默认 8！）
 * 2. 流模式（CFB / OFB）显式传入 padding: CryptoJS.pad.NoPadding，避免 CryptoJS 默认偷偷附加 PKCS7 填充。
 * 3. CryptoJS.pad.ZeroPadding 用 0x00 补齐至 16 字节整数倍（若原文刚好是 16 字节整数倍则补 0 字节）。
 */

"use strict";

const CryptoJS = require("crypto-js");

const DEMO_KEY_UTF8 = "L53DemoAesKey128"; // 16 字节教学演示密钥
const DEMO_IV_UTF8 = "L53InitVector016"; // 16 字节教学演示 IV

function _parseKeyIv(keyUtf8, ivUtf8) {
  return {
    key: CryptoJS.enc.Utf8.parse(keyUtf8),
    iv: CryptoJS.enc.Utf8.parse(ivUtf8),
  };
}

/** AES-128-CFB (128-bit segment) + NoPadding -> Hex 密文 */
function encryptCfbHex(plaintext, keyUtf8 = DEMO_KEY_UTF8, ivUtf8 = DEMO_IV_UTF8) {
  const { key, iv } = _parseKeyIv(keyUtf8, ivUtf8);
  const encrypted = CryptoJS.AES.encrypt(plaintext, key, {
    iv,
    mode: CryptoJS.mode.CFB,
    padding: CryptoJS.pad.NoPadding,
  });
  return encrypted.ciphertext.toString(CryptoJS.enc.Hex);
}

function decryptCfbHex(cipherHex, keyUtf8 = DEMO_KEY_UTF8, ivUtf8 = DEMO_IV_UTF8) {
  const { key, iv } = _parseKeyIv(keyUtf8, ivUtf8);
  const cipherParams = CryptoJS.lib.CipherParams.create({
    ciphertext: CryptoJS.enc.Hex.parse(cipherHex),
  });
  const decrypted = CryptoJS.AES.decrypt(cipherParams, key, {
    iv,
    mode: CryptoJS.mode.CFB,
    padding: CryptoJS.pad.NoPadding,
  });
  return decrypted.toString(CryptoJS.enc.Utf8);
}

/** AES-128-OFB + NoPadding -> Hex 密文 */
function encryptOfbHex(plaintext, keyUtf8 = DEMO_KEY_UTF8, ivUtf8 = DEMO_IV_UTF8) {
  const { key, iv } = _parseKeyIv(keyUtf8, ivUtf8);
  const encrypted = CryptoJS.AES.encrypt(plaintext, key, {
    iv,
    mode: CryptoJS.mode.OFB,
    padding: CryptoJS.pad.NoPadding,
  });
  return encrypted.ciphertext.toString(CryptoJS.enc.Hex);
}

function decryptOfbHex(cipherHex, keyUtf8 = DEMO_KEY_UTF8, ivUtf8 = DEMO_IV_UTF8) {
  const { key, iv } = _parseKeyIv(keyUtf8, ivUtf8);
  const cipherParams = CryptoJS.lib.CipherParams.create({
    ciphertext: CryptoJS.enc.Hex.parse(cipherHex),
  });
  const decrypted = CryptoJS.AES.decrypt(cipherParams, key, {
    iv,
    mode: CryptoJS.mode.OFB,
    padding: CryptoJS.pad.NoPadding,
  });
  return decrypted.toString(CryptoJS.enc.Utf8);
}

/** AES-128-CBC + ZeroPadding -> Hex 密文 */
function encryptCbcZeroHex(plaintext, keyUtf8 = DEMO_KEY_UTF8, ivUtf8 = DEMO_IV_UTF8) {
  const { key, iv } = _parseKeyIv(keyUtf8, ivUtf8);
  const encrypted = CryptoJS.AES.encrypt(plaintext, key, {
    iv,
    mode: CryptoJS.mode.CBC,
    padding: CryptoJS.pad.ZeroPadding,
  });
  return encrypted.ciphertext.toString(CryptoJS.enc.Hex);
}

function decryptCbcZeroHex(cipherHex, keyUtf8 = DEMO_KEY_UTF8, ivUtf8 = DEMO_IV_UTF8) {
  const { key, iv } = _parseKeyIv(keyUtf8, ivUtf8);
  const cipherParams = CryptoJS.lib.CipherParams.create({
    ciphertext: CryptoJS.enc.Hex.parse(cipherHex),
  });
  const decrypted = CryptoJS.AES.decrypt(cipherParams, key, {
    iv,
    mode: CryptoJS.mode.CBC,
    padding: CryptoJS.pad.ZeroPadding,
  });
  return decrypted.toString(CryptoJS.enc.Utf8);
}

/** 一次返回三种模式加密结果（方便 Python NodeRunner 一次性比对） */
function encryptAllModes(plaintext, keyUtf8 = DEMO_KEY_UTF8, ivUtf8 = DEMO_IV_UTF8) {
  return {
    cfb_hex: encryptCfbHex(plaintext, keyUtf8, ivUtf8),
    ofb_hex: encryptOfbHex(plaintext, keyUtf8, ivUtf8),
    cbc_zero_hex: encryptCbcZeroHex(plaintext, keyUtf8, ivUtf8),
  };
}

module.exports = {
  DEMO_KEY_UTF8,
  DEMO_IV_UTF8,
  encryptCfbHex,
  decryptCfbHex,
  encryptOfbHex,
  decryptOfbHex,
  encryptCbcZeroHex,
  decryptCbcZeroHex,
  encryptAllModes,
};

if (require.main === module) {
  const sample = JSON.stringify({
    page: 1,
    category: "冷门加密排坑-中文UTF8",
    price: 128.5,
  });
  const all = encryptAllModes(sample);
  const decCfb = decryptCfbHex(all.cfb_hex);
  const decOfb = decryptOfbHex(all.ofb_hex);
  const decZero = decryptCbcZeroHex(all.cbc_zero_hex);

  if (decCfb !== sample || decOfb !== sample || decZero !== sample) {
    throw new Error("CryptoJS round-trip decrypt mismatch!");
  }

  console.log("[L53 JS Self-Test] PASS");
  console.log(`  UTF-8 payload bytes=${Buffer.from(sample, "utf8").length}`);
  console.log(`  CFB-128 hex_len=${all.cfb_hex.length} | OFB hex_len=${all.ofb_hex.length} | CBC-Zero hex_len=${all.cbc_zero_hex.length}`);
  console.log("  Round-trip decrypt (CFB / OFB / CBC+ZeroPadding): 3/3 OK");
}
