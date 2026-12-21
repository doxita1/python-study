/**
 * 03 — 对称加密算法对照（Node.js CryptoJS 版）：AES-128/256 (CBC/ECB) / DES / 3DES
 *
 * 【小白最常踩的 CryptoJS 坑】
 *   ❌ 错误写法：`CryptoJS.AES.encrypt(msg, "1234567890abcdef")`
 *      —— 当第二个参数是普通字符串时，CryptoJS 会把它当成 OpenSSL Passphrase 走加盐派生（Salted__），
 *         每次加密结果都不一样，和 Python 根本对不上！
 *   ✅ 正确写法：先用 `CryptoJS.enc.Utf8.parse(key)`（或 Hex/Base64.parse）转成 WordArray！
 *
 * 运行方式：
 *   node 02_js_reverse/algorithms/03_symmetric_aes_des.js
 *   node 02_js_reverse/algorithms/03_symmetric_aes_des.js --json
 */

"use strict";

const CryptoJS = require("crypto-js");

const SAMPLE_PLAINTEXT = '{"user":"student","course":"JS逆向","page":1}';

const AES_128_KEY = CryptoJS.enc.Utf8.parse("1234567890abcdef");
const AES_256_KEY = CryptoJS.enc.Utf8.parse("1234567890abcdef1234567890abcdef");
const AES_IV = CryptoJS.enc.Utf8.parse("abcdef1234567890");

const DES_KEY = CryptoJS.enc.Utf8.parse("8bytekey");
const DES_IV = CryptoJS.enc.Utf8.parse("12345678");

const DES3_KEY = CryptoJS.enc.Utf8.parse("12345678abcdefgh87654321");
const DES3_IV = CryptoJS.enc.Utf8.parse("87654321");

function runAll() {
  // 1. AES-128-CBC (PKCS7)
  const aes128CbcEnc = CryptoJS.AES.encrypt(SAMPLE_PLAINTEXT, AES_128_KEY, {
    iv: AES_IV,
    mode: CryptoJS.mode.CBC,
    padding: CryptoJS.pad.Pkcs7,
  });
  const aes128CbcB64 = aes128CbcEnc.toString(); // 默认输出 Base64
  const aes128CbcHex = aes128CbcEnc.ciphertext.toString(CryptoJS.enc.Hex);
  const aes128CbcDec = CryptoJS.AES.decrypt(aes128CbcB64, AES_128_KEY, {
    iv: AES_IV,
    mode: CryptoJS.mode.CBC,
    padding: CryptoJS.pad.Pkcs7,
  }).toString(CryptoJS.enc.Utf8);

  // 2. AES-128-ECB (PKCS7，无需 IV)
  const aes128EcbEnc = CryptoJS.AES.encrypt(SAMPLE_PLAINTEXT, AES_128_KEY, {
    mode: CryptoJS.mode.ECB,
    padding: CryptoJS.pad.Pkcs7,
  });
  const aes128EcbB64 = aes128EcbEnc.toString();
  const aes128EcbDec = CryptoJS.AES.decrypt(aes128EcbB64, AES_128_KEY, {
    mode: CryptoJS.mode.ECB,
    padding: CryptoJS.pad.Pkcs7,
  }).toString(CryptoJS.enc.Utf8);

  // 3. AES-256-CBC (Hex 输出与解密)
  const aes256CbcEnc = CryptoJS.AES.encrypt(SAMPLE_PLAINTEXT, AES_256_KEY, {
    iv: AES_IV,
    mode: CryptoJS.mode.CBC,
    padding: CryptoJS.pad.Pkcs7,
  });
  const aes256CbcHex = aes256CbcEnc.ciphertext.toString(CryptoJS.enc.Hex);
  // 解密 Hex 密文时，需要先包一层 { ciphertext: CryptoJS.enc.Hex.parse(hexStr) }
  const aes256CbcDec = CryptoJS.AES.decrypt(
    { ciphertext: CryptoJS.enc.Hex.parse(aes256CbcHex) },
    AES_256_KEY,
    {
      iv: AES_IV,
      mode: CryptoJS.mode.CBC,
      padding: CryptoJS.pad.Pkcs7,
    }
  ).toString(CryptoJS.enc.Utf8);

  // 4. DES-CBC
  const desEnc = CryptoJS.DES.encrypt(SAMPLE_PLAINTEXT, DES_KEY, {
    iv: DES_IV,
    mode: CryptoJS.mode.CBC,
    padding: CryptoJS.pad.Pkcs7,
  });
  const desB64 = desEnc.toString();
  const desDec = CryptoJS.DES.decrypt(desB64, DES_KEY, {
    iv: DES_IV,
    mode: CryptoJS.mode.CBC,
    padding: CryptoJS.pad.Pkcs7,
  }).toString(CryptoJS.enc.Utf8);

  // 5. TripleDES (3DES-CBC)
  const des3Enc = CryptoJS.TripleDES.encrypt(SAMPLE_PLAINTEXT, DES3_KEY, {
    iv: DES3_IV,
    mode: CryptoJS.mode.CBC,
    padding: CryptoJS.pad.Pkcs7,
  });
  const des3B64 = des3Enc.toString();
  const des3Dec = CryptoJS.TripleDES.decrypt(des3B64, DES3_KEY, {
    iv: DES3_IV,
    mode: CryptoJS.mode.CBC,
    padding: CryptoJS.pad.Pkcs7,
  }).toString(CryptoJS.enc.Utf8);

  return {
    aes_128_cbc_b64: aes128CbcB64,
    aes_128_cbc_hex: aes128CbcHex,
    aes_128_cbc_decrypted: aes128CbcDec,
    aes_128_ecb_b64: aes128EcbB64,
    aes_128_ecb_decrypted: aes128EcbDec,
    aes_256_cbc_hex: aes256CbcHex,
    aes_256_cbc_decrypted: aes256CbcDec,
    des_cbc_b64: desB64,
    des_cbc_decrypted: desDec,
    triple_des_cbc_b64: des3B64,
    triple_des_cbc_decrypted: des3Dec,
  };
}

module.exports = { runAll };

if (require.main === module) {
  const result = runAll();
  if (process.argv.includes("--json")) {
    console.log(JSON.stringify(result));
  } else {
    console.log("=== 03 对称加密对照（Node.js CryptoJS）===");
    for (const [k, v] of Object.entries(result)) {
      console.log(`  ${k.padEnd(25)}: ${v}`);
    }
  }
}
