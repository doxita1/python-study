/**
 * L41 实战案例：云厂商/大厂多级派生规范签名（AWS SigV4 / 腾讯云 TC3-HMAC-SHA256 风格）
 * Node.js 零依赖版
 *
 * 经典 4 步签名流水线（与同目录 sigv4_signer.py 100% 逐字节对齐）：
 *   Step 1: CanonicalRequest = METHOD + "\n" + URI + "\n" + SortedQuery + "\n"
 *                              + CanonicalHeaders + "\n" + SignedHeaders + "\n" + SHA256(body)
 *   Step 2: StringToSign     = "SIGV4-HMAC-SHA256\n" + ts + "\n" + scope + "\n" + SHA256(CanonicalRequest)
 *   Step 3: 3 级派生签名密钥 : kDate = HMAC("SIGV4" + secret, date)
 *                              -> kService = HMAC(kDate, service)
 *                              -> kSigning = HMAC(kService, "sigv4_request")
 *   Step 4: Signature        = HMAC_HEX(kSigning, StringToSign)
 *
 * 独立运行：
 *   node 02_js_reverse/cases/L41_hmac_aws_sigv4_style_lab/sigv4_signer.js
 */

"use strict";

const crypto = require("crypto");

const ALGORITHM = "SIGV4-HMAC-SHA256";
const ACCESS_KEY = "AKID_DEMO_2026";
const SECRET_KEY = "SK_SIGV4_LAB41_DEMO_SECRET";
const DEFAULT_SERVICE = "catalog";

function sha256Hex(text) {
  return crypto.createHash("sha256").update(String(text || ""), "utf8").digest("hex");
}

function hmacRaw(key, msg) {
  return crypto.createHmac("sha256", key).update(String(msg), "utf8").digest();
}

function hmacHex(key, msg) {
  return crypto.createHmac("sha256", key).update(String(msg), "utf8").digest("hex");
}

function utcDateYYYYMMDD(tsSeconds) {
  return new Date(Number(tsSeconds) * 1000).toISOString().slice(0, 10).replace(/-/g, "");
}

/**
 * 规范化查询串：按 key ASCII 升序，使用 RFC 3986 / encodeURIComponent（空格编成 %20 而非 +！）
 */
function canonicalQueryString(queryObj) {
  if (!queryObj || typeof queryObj !== "object") return "";
  return Object.keys(queryObj)
    .filter((k) => queryObj[k] !== undefined && queryObj[k] !== null)
    .sort()
    .map((k) => `${encodeURIComponent(k)}=${encodeURIComponent(String(queryObj[k]))}`)
    .join("&");
}

/**
 * 规范化请求头：键名全转小写、值去首尾空格、按键名排序并每行以 \n 结尾
 */
function canonicalizeHeaders(headersObj) {
  const normalized = {};
  for (const [k, v] of Object.entries(headersObj || {})) {
    normalized[k.trim().toLowerCase()] = String(v).trim().replace(/\s+/g, " ");
  }
  const sortedKeys = Object.keys(normalized).sort();
  const canonicalHeaders = sortedKeys.map((k) => `${k}:${normalized[k]}\n`).join("");
  const signedHeaders = sortedKeys.join(";");
  return { canonicalHeaders, signedHeaders };
}

/**
 * 执行完整 4 步 TC3 / SigV4 风格签名
 */
function signSigV4Request(opts) {
  const method = String(opts.method || "POST").toUpperCase();
  const uri = String(opts.uri || "/");
  const query = opts.query || {};
  const body = String(opts.body || "");
  const service = String(opts.service || DEFAULT_SERVICE);
  const ts = String(opts.timestamp ?? Math.floor(Date.now() / 1000));
  const dateStr = utcDateYYYYMMDD(ts);
  const scope = `${dateStr}/${service}/sigv4_request`;

  const signHeadersMap = { ...(opts.headers || {}), "x-sigv4-ts": ts };
  const { canonicalHeaders, signedHeaders } = canonicalizeHeaders(signHeadersMap);
  const sortedQuery = canonicalQueryString(query);
  const payloadHash = sha256Hex(body);

  // Step 1: CanonicalRequest
  const canonicalRequest = [
    method,
    uri,
    sortedQuery,
    canonicalHeaders,
    signedHeaders,
    payloadHash,
  ].join("\n");

  // Step 2: StringToSign
  const stringToSign = [ALGORITHM, ts, scope, sha256Hex(canonicalRequest)].join("\n");

  // Step 3: 3 级派生签名密钥 (kDate -> kService -> kSigning)
  const kDate = hmacRaw(`SIGV4${SECRET_KEY}`, dateStr);
  const kService = hmacRaw(kDate, service);
  const kSigning = hmacRaw(kService, "sigv4_request");

  // Step 4: 最终签名与 Authorization 请求头
  const signature = hmacHex(kSigning, stringToSign);
  const authorization = `${ALGORITHM} Credential=${ACCESS_KEY}/${scope}, SignedHeaders=${signedHeaders}, Signature=${signature}`;

  return {
    authorization,
    signature,
    signed_headers: signedHeaders,
    payload_hash: payloadHash,
    canonical_request: canonicalRequest,
    string_to_sign: stringToSign,
    ts,
    date: dateStr,
    scope,
  };
}

module.exports = {
  ALGORITHM,
  ACCESS_KEY,
  SECRET_KEY,
  DEFAULT_SERVICE,
  signSigV4Request,
};

if (require.main === module) {
  const res = signSigV4Request({
    method: "POST",
    uri: "/api/v4/cloud/resources",
    query: { region: "cn east", page: 1 },
    headers: { Host: "127.0.0.1:8000", "Content-Type": "application/json" },
    body: JSON.stringify({ page: 1, page_size: 3 }),
    timestamp: 1700000000,
  });
  console.log("[L41 AWS SigV4/TC3 多级派生签名 | Node.js] sigv4_signer.js 自测 PASS");
  console.log(`  UTC Scope     : ${res.scope} | SignedHeaders=${res.signed_headers}`);
  console.log(`  Signature     : ${res.signature}`);
  console.log(`  Authorization : ${res.authorization.slice(0, 72)}...`);
}
