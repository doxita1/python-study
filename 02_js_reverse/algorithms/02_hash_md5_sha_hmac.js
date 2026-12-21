/**
 * 02 — 摘要哈希与 HMAC 算法对照（Node.js / CryptoJS 版）
 *
 * 【为什么用 crypto-js？】
 *   绝大多数浏览器前端签名源码直接调用 `CryptoJS.MD5(...)` / `CryptoJS.HmacSHA256(...)`，
 *   使用 CryptoJS 可以让你直接把浏览器里的代码与 Python `hashlib` 做 1:1 核对！
 *   （生产脚本若不依赖前端库，也可直接用 Node 内置 `require("crypto")`。）
 *
 * 运行方式：
 *   node 02_js_reverse/algorithms/02_hash_md5_sha_hmac.js
 *   node 02_js_reverse/algorithms/02_hash_md5_sha_hmac.js --json
 */

"use strict";

const CryptoJS = require("crypto-js");

const SAMPLE_TEXT = "page=1&ts=1700000000&word=爬虫逆向";
const SECRET_KEY = "my_hmac_secret_key_2026";
const SAMPLE_PARAMS = {
  page: 1,
  limit: 10,
  keyword: "python逆向",
  ts: 1700000000,
};

function buildSortedQuery(params) {
  return Object.keys(params)
    .sort()
    .map((k) => `${k}=${params[k]}`)
    .join("&");
}

function runAll() {
  // 1. MD5
  const md5Words = CryptoJS.MD5(SAMPLE_TEXT);
  const md5Hex32 = md5Words.toString(CryptoJS.enc.Hex);
  const md5Hex16 = md5Hex32.slice(8, 24);
  const md5B64 = md5Words.toString(CryptoJS.enc.Base64);

  // 2. SHA 家族
  const sha1Hex = CryptoJS.SHA1(SAMPLE_TEXT).toString(CryptoJS.enc.Hex);
  const sha256Hex = CryptoJS.SHA256(SAMPLE_TEXT).toString(CryptoJS.enc.Hex);
  const sha512Hex = CryptoJS.SHA512(SAMPLE_TEXT).toString(CryptoJS.enc.Hex);

  // 3. HMAC
  const hmacMd5Hex = CryptoJS.HmacMD5(SAMPLE_TEXT, SECRET_KEY).toString(CryptoJS.enc.Hex);
  const hmacSha256Words = CryptoJS.HmacSHA256(SAMPLE_TEXT, SECRET_KEY);
  const hmacSha256Hex = hmacSha256Words.toString(CryptoJS.enc.Hex);
  const hmacSha256B64 = hmacSha256Words.toString(CryptoJS.enc.Base64);

  // 4. 商业接口参数排序 + HMAC-SHA256
  const sortedPayload = buildSortedQuery(SAMPLE_PARAMS);
  const apiSign = CryptoJS.HmacSHA256(sortedPayload, SECRET_KEY).toString(CryptoJS.enc.Hex);

  return {
    md5_hex_32: md5Hex32,
    md5_hex_16: md5Hex16,
    md5_b64: md5B64,
    sha1_hex: sha1Hex,
    sha256_hex: sha256Hex,
    sha512_hex: sha512Hex,
    hmac_md5_hex: hmacMd5Hex,
    hmac_sha256_hex: hmacSha256Hex,
    hmac_sha256_b64: hmacSha256B64,
    api_sorted_payload: sortedPayload,
    api_hmac_sha256_sign: apiSign,
  };
}

module.exports = { runAll, buildSortedQuery };

if (require.main === module) {
  const result = runAll();
  if (process.argv.includes("--json")) {
    console.log(JSON.stringify(result));
  } else {
    console.log("=== 02 哈希与 HMAC 对照（Node.js CryptoJS）===");
    for (const [k, v] of Object.entries(result)) {
      console.log(`  ${k.padEnd(22)}: ${v}`);
    }
  }
}
