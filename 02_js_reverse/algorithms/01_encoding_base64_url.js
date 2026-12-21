/**
 * 01 — 常见编码算法对照（Node.js 版）：Base64 / URL-Safe Base64 / 魔改码表 Base64 / Hex / URL 编码
 *
 * 【与浏览器差异提示】
 *   浏览器原生 `btoa("中文")` 会报错（仅支持 Latin1），实际前端常用 CryptoJS 或
 *   `TextEncoder` / `Buffer` 先转 UTF-8 字节再做 Base64。本示例与 Python 版逐字节对齐！
 *
 * 运行方式：
 *   node 02_js_reverse/algorithms/01_encoding_base64_url.js
 *   node 02_js_reverse/algorithms/01_encoding_base64_url.js --json
 */

"use strict";

const SAMPLE_TEXT = "hello JS逆向 & Python 2026! +/=?#";
const HEX_SAMPLE = "study_python_02_js_reverse";

const STANDARD_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const CUSTOM_ALPHABET = "ZYXWVUTSRQPONMLKJIHGFEDCBAzyxwvutsrqponmlkjihgfedcba9876543210-_";

function translateChars(str, fromAlphabet, toAlphabet) {
  let out = "";
  for (const ch of str) {
    const idx = fromAlphabet.indexOf(ch);
    out += idx === -1 ? ch : toAlphabet[idx];
  }
  return out;
}

function customBase64Encode(buf, alphabet = CUSTOM_ALPHABET) {
  const stdB64 = Buffer.from(buf).toString("base64");
  return translateChars(stdB64, STANDARD_ALPHABET, alphabet);
}

function customBase64Decode(encoded, alphabet = CUSTOM_ALPHABET) {
  const stdB64 = translateChars(encoded, alphabet, STANDARD_ALPHABET);
  return Buffer.from(stdB64, "base64");
}

function runAll() {
  const rawBuf = Buffer.from(SAMPLE_TEXT, "utf8");

  // 1. 标准 Base64
  const b64Enc = rawBuf.toString("base64");
  const b64Dec = Buffer.from(b64Enc, "base64").toString("utf8");

  // 2. URL-Safe Base64（去掉末尾 '='）
  const b64UrlEnc = b64Enc.replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  const restored = b64UrlEnc.replace(/-/g, "+").replace(/_/g, "/");
  const pad = "=".repeat((4 - (restored.length % 4)) % 4);
  const b64UrlDec = Buffer.from(restored + pad, "base64").toString("utf8");

  // 3. 魔改码表 Base64
  const customEnc = customBase64Encode(rawBuf);
  const customDec = customBase64Decode(customEnc).toString("utf8");

  // 4. Hex 十六进制编码
  const hexEnc = Buffer.from(HEX_SAMPLE, "utf8").toString("hex");
  const hexDec = Buffer.from(hexEnc, "hex").toString("utf8");

  // 5. URL 编码（encodeURIComponent）
  const urlEnc = encodeURIComponent(SAMPLE_TEXT);
  const urlDec = decodeURIComponent(urlEnc);

  return {
    base64_encode: b64Enc,
    base64_decode: b64Dec,
    base64_url_encode: b64UrlEnc,
    base64_url_decode: b64UrlDec,
    custom_base64_encode: customEnc,
    custom_base64_decode: customDec,
    hex_encode: hexEnc,
    hex_decode: hexDec,
    url_encode_component: urlEnc,
    url_decode_component: urlDec,
  };
}

module.exports = {
  runAll,
  customBase64Encode,
  customBase64Decode,
};

if (require.main === module) {
  const result = runAll();
  if (process.argv.includes("--json")) {
    console.log(JSON.stringify(result));
  } else {
    console.log("=== 01 编码算法对照（Node.js）===");
    for (const [k, v] of Object.entries(result)) {
      console.log(`  ${k.padEnd(22)}: ${v}`);
    }
  }
}
