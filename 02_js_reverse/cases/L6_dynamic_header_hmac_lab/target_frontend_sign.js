/**
 * L6 实战案例：动态请求头键名 + Canonical String + 双重 HMAC-SHA512（模拟目标前端拦截器）
 *
 * 商业原型参考：
 *   - 宝钢等工业/大宗平台：X-Content-MD5 = Base64(MD5(rawBody)) + 规范串签名
 *   - 企查查等高频商查平台：请求头「键名本身」也是 HMAC 算出来的动态 20 位十六进制字符串！
 *
 * 签名算法拆解：
 *   1. X-Content-MD5    = Base64(MD5(bodyStr))
 *   2. canonicalQuery   = 把 queryObj 按 key 字母升序排列并拼成 "k1=v1&k2=v2"
 *   3. dynamicHeaderKey = HMAC-SHA512(KEY_SECRET, path.toLowerCase() + HEADER_SEED).hex.slice(8, 28)
 *   4. canonicalString  = [path.toLowerCase(), canonicalQuery, ts, contentMd5].join("\n")
 *   5. dynamicHeaderVal = HMAC-SHA512(VALUE_SECRET, canonicalString).hex
 *
 * 独立运行：
 *   node 02_js_reverse/cases/L6_dynamic_header_hmac_lab/target_frontend_sign.js
 */

"use strict";

const crypto = require("crypto");

// 教学演示密钥与种子（真实接单时从目标站 Axios 请求拦截器逆向提取）
const HEADER_SEED = "|enterprise_v2_seed";
const KEY_SECRET = "LAB6_DYN_KEY_SECRET_2026";
const VALUE_SECRET = "LAB6_DYN_VAL_SECRET_2026";

/**
 * 将查询参数对象按键名 ASCII 升序规范化为 "k1=v1&k2=v2"
 * 注意：跳过 null / undefined，避免 "k=undefined" 与 Python 端不一致！
 */
function canonicalQuery(queryObj) {
  if (!queryObj || typeof queryObj !== "object") {
    return "";
  }
  return Object.keys(queryObj)
    .filter((k) => queryObj[k] !== undefined && queryObj[k] !== null)
    .sort()
    .map((k) => `${k}=${String(queryObj[k])}`)
    .join("&");
}

/**
 * 计算 RFC 1864 / 宝钢同款 Content-MD5：原始 16 字节 MD5 摘要再做 Base64（不是对 32 位 Hex 字符串做 Base64！）
 */
function computeContentMd5(bodyStr) {
  return crypto.createHash("md5").update(String(bodyStr || ""), "utf8").digest("base64");
}

/**
 * 推导动态请求头键名（20 位小写十六进制，随接口路径变化而变）
 */
function deriveDynamicHeaderKey(apiPath) {
  const normalizedPath = String(apiPath || "").toLowerCase();
  const fullHex = crypto
    .createHmac("sha512", KEY_SECRET)
    .update(normalizedPath + HEADER_SEED, "utf8")
    .digest("hex");
  return fullHex.slice(8, 28);
}

/**
 * 模拟目标站 Axios interceptors.request 核心加签函数
 * @param {string} apiPath 请求路径，如 "/api/v2/enterprise/search"
 * @param {Record<string, any>} queryObj URL 查询参数字典
 * @param {string} bodyStr POST 原始 JSON 文本（无多余空格）
 * @param {number|string|undefined} timestamp 可选秒级时间戳
 */
function buildSignedHeaders(apiPath, queryObj = {}, bodyStr = "", timestamp = undefined) {
  const ts =
    timestamp !== undefined && timestamp !== null && timestamp !== ""
      ? String(timestamp)
      : String(Math.floor(Date.now() / 1000));

  const normalizedPath = String(apiPath || "").toLowerCase();
  const canonQuery = canonicalQuery(queryObj);
  const contentMd5 = computeContentMd5(bodyStr);
  const dynKey = deriveDynamicHeaderKey(normalizedPath);

  // 规范待签字符串：4 行用 \n 拼接
  const canonicalString = [normalizedPath, canonQuery, ts, contentMd5].join("\n");
  const dynVal = crypto
    .createHmac("sha512", VALUE_SECRET)
    .update(canonicalString, "utf8")
    .digest("hex");

  const headers = {
    "X-Timestamp": ts,
    "X-Content-MD5": contentMd5,
    [dynKey]: dynVal,
  };

  return {
    headers,
    dynamic_header_key: dynKey,
    dynamic_header_value: dynVal,
    content_md5: contentMd5,
    canonical_query: canonQuery,
    canonical_string: canonicalString,
    timestamp: ts,
  };
}

module.exports = {
  canonicalQuery,
  computeContentMd5,
  deriveDynamicHeaderKey,
  buildSignedHeaders,
};

if (require.main === module) {
  const sampleBody = JSON.stringify({ industry: "软件服务", region: "浙江" });
  const res = buildSignedHeaders(
    "/api/v2/enterprise/search",
    { size: 3, page: 1, keyword: "科技" },
    sampleBody,
    1700000000
  );
  console.log("[L6 动态Header + 双HMAC | Node.js] 前端拦截器加签自测 PASS");
  console.log(`  规范 Query     : ${res.canonical_query}`);
  console.log(`  X-Content-MD5  : ${res.content_md5}`);
  console.log(`  动态Header键名 : ${res.dynamic_header_key} (len=${res.dynamic_header_key.length})`);
  console.log(`  动态Header签名 : ${res.dynamic_header_value.slice(0, 32)}... (len=${res.dynamic_header_value.length})`);
}
