/**
 * 05 — 国密算法对照（Node.js sm-crypto 版）：SM2 / SM3 / SM4
 *
 * 【与 Python gmssl 对齐注意事项】
 *   1. `sm4.encrypt(msg, keyHex, ...)` 要求 key 和 iv 必须是「十六进制 Hex 字符串」（32 位 Hex = 16 字节），
 *      不是普通 ASCII 文本！直接传 ASCII 密钥会报错或得到错误结果；
 *   2. `sm2.doEncrypt(msg, pubKeyHex, 1)` 第 3 个参数 `1` 表示 C1C3C2（对应 gmssl 的 mode=1）；
 *   3. `sm2.doDecrypt(cipherHex, privKeyHex, 1)` 接收不带 `"04"` 前缀的 C1C3C2 十六进制密文。
 *
 * 运行方式：
 *   node 02_js_reverse/algorithms/05_guomi_sm2_sm3_sm4.js
 *   node 02_js_reverse/algorithms/05_guomi_sm2_sm3_sm4.js --json
 */

"use strict";

const fs = require("fs");
const { sm2, sm3, sm4 } = require("sm-crypto");

const SAMPLE_PLAINTEXT = "guomi_demo_国密算法教学_2026";

// 将 16 字节 ASCII 密钥/IV 转为 sm-crypto 要求的 32 位 Hex 字符串
const SM4_KEY_HEX = Buffer.from("1234567890abcdef", "utf8").toString("hex");
const SM4_IV_HEX = Buffer.from("fedcba0987654321", "utf8").toString("hex");

// 与 Python 版一致的本地教学演示 SM2 密钥对（严禁用于真实生产环境）
const SM2_PUBLIC_KEY_HEX =
  "04422c0bf6e154dc420ddb5eef418f097069578e7cdadb66929fdf34ceca5e80eb" +
  "62ec1c8fd6b59e971990f938c147791316a414a8e7402c5e9cd464065bf155f8";
const SM2_PRIVATE_KEY_HEX =
  "a3488e08e55a29a3c9d7b28b897afbb45a5064e457f1281e035d4a070be76508";

const CIPHER_MODE_C1C3C2 = 1;

function strip04(hexStr) {
  return hexStr.toLowerCase().startsWith("04") ? hexStr.slice(2) : hexStr;
}

function runAll() {
  // 1. SM3 哈希（UTF-8 字符串输入）
  const sm3Hex = sm3(SAMPLE_PLAINTEXT);

  // 2. SM4-ECB（默认 PKCS7 填充）
  const sm4EcbHex = sm4.encrypt(SAMPLE_PLAINTEXT, SM4_KEY_HEX);
  const sm4EcbDec = sm4.decrypt(sm4EcbHex, SM4_KEY_HEX);

  // 3. SM4-CBC（默认 PKCS7 填充）
  const sm4CbcHex = sm4.encrypt(SAMPLE_PLAINTEXT, SM4_KEY_HEX, {
    mode: "cbc",
    iv: SM4_IV_HEX,
  });
  const sm4CbcDec = sm4.decrypt(sm4CbcHex, SM4_KEY_HEX, {
    mode: "cbc",
    iv: SM4_IV_HEX,
  });

  // 4. SM2 加解密（C1C3C2）
  const sm2CipherHex = sm2.doEncrypt(SAMPLE_PLAINTEXT, SM2_PUBLIC_KEY_HEX, CIPHER_MODE_C1C3C2);
  const sm2SelfDec = sm2.doDecrypt(sm2CipherHex, SM2_PRIVATE_KEY_HEX, CIPHER_MODE_C1C3C2);

  return {
    sm3_hex: sm3Hex,
    sm4_ecb_hex: sm4EcbHex,
    sm4_ecb_decrypted: sm4EcbDec,
    sm4_cbc_hex: sm4CbcHex,
    sm4_cbc_decrypted: sm4CbcDec,
    sm2_cipher_c1c3c2_hex: sm2CipherHex,
    sm2_self_decrypted: sm2SelfDec,
  };
}

function verifyCross(peerData) {
  const ctHex = strip04(peerData.sm2_cipher_c1c3c2_hex);
  const plain = sm2.doDecrypt(ctHex, SM2_PRIVATE_KEY_HEX, CIPHER_MODE_C1C3C2);
  return { sm2_cross_decrypted: plain };
}

module.exports = { runAll, verifyCross };

if (require.main === module) {
  if (process.argv.includes("--verify-cross")) {
    const peer = JSON.parse(fs.readFileSync(0, "utf8"));
    console.log(JSON.stringify(verifyCross(peer)));
  } else {
    const result = runAll();
    if (process.argv.includes("--json")) {
      console.log(JSON.stringify(result));
    } else {
      console.log("=== 05 国密算法 SM2/SM3/SM4 对照（Node.js sm-crypto）===");
      for (const [k, v] of Object.entries(result)) {
        const preview = v.length <= 72 ? v : `${v.slice(0, 68)}...(${v.length})`;
        console.log(`  ${k.padEnd(24)}: ${preview}`);
      }
    }
  }
}
