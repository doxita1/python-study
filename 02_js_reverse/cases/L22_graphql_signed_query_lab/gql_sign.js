/**
 * ============================================================================
 * L22 实战靶标：现代 React/Apollo GraphQL 单入口签名与加密 variables 生成器
 * ============================================================================
 *
 * 模拟现代 SPA 网站（全部请求都发往同一个 `POST /graphql`）的 3 层常见校验：
 *   1. operationName 路由（GetAppConfig / SearchProducts / GetProductDetail）
 *   2. Persisted Query `extensions.persistedQuery.sha256Hash`（服务端按白名单哈希校验）
 *   3. `variables.cipher`（AES-128-CBC 加密业务查询参数）+ 请求头 `X-Gql-Sign`（HMAC-SHA256）
 *
 * 直接运行自测：
 *   node 02_js_reverse/cases/L22_graphql_signed_query_lab/gql_sign.js
 */

"use strict";

const crypto = require("crypto");

const GQL_HMAC_SECRET = "L22_GQL_HMAC_SECRET_2026";
const GQL_AES_KEY = Buffer.from("L22_GQL_AES_KEY6", "utf8"); // 16 bytes
const GQL_AES_IV = Buffer.from("L22_GQL_AES_IV06", "utf8"); // 16 bytes

// Apollo Persisted Query：客户端不传冗长 GraphQL 语句，只传注册好的 SHA256 哈希
const SEARCH_QUERY_DOC =
  "query SearchProducts($cipher: String!) { searchProducts(cipher: $cipher) { total items { sku name price } } }";
const DETAIL_QUERY_DOC =
  "query GetProductDetail($sku: String!) { productDetail(sku: $sku) { sku name price stock } }";

const SEARCH_QUERY_HASH = crypto
  .createHash("sha256")
  .update(SEARCH_QUERY_DOC, "utf8")
  .digest("hex");
const DETAIL_QUERY_HASH = crypto
  .createHash("sha256")
  .update(DETAIL_QUERY_DOC, "utf8")
  .digest("hex");

function encryptVariables(varsObj) {
  const plain = JSON.stringify(varsObj);
  const cipher = crypto.createCipheriv("aes-128-cbc", GQL_AES_KEY, GQL_AES_IV);
  return Buffer.concat([cipher.update(plain, "utf8"), cipher.final()]).toString("base64");
}

function decryptVariables(cipherB64) {
  const raw = Buffer.from(String(cipherB64), "base64");
  const decipher = crypto.createDecipheriv("aes-128-cbc", GQL_AES_KEY, GQL_AES_IV);
  const plain = Buffer.concat([decipher.update(raw), decipher.final()]).toString("utf8");
  return JSON.parse(plain);
}

function signGraphqlHeaders(operationName, queryHash, cipherStr, ts) {
  const canonical = `${operationName}|${queryHash}|${cipherStr}|${Number(ts)}`;
  const sign = crypto
    .createHmac("sha256", GQL_HMAC_SECRET)
    .update(canonical, "utf8")
    .digest("hex");
  return {
    "X-Timestamp": String(Number(ts)),
    "X-Gql-Sign": sign,
  };
}

function buildSearchProductsRequest(keyword, page, pageSize, ts) {
  const varsObj = { keyword: String(keyword), page: Number(page), pageSize: Number(pageSize) };
  const cipher = encryptVariables(varsObj);
  const headers = signGraphqlHeaders("SearchProducts", SEARCH_QUERY_HASH, cipher, ts);
  const body = {
    operationName: "SearchProducts",
    variables: { cipher },
    extensions: {
      persistedQuery: {
        version: 1,
        sha256Hash: SEARCH_QUERY_HASH,
      },
    },
  };
  return { headers, body };
}

module.exports = {
  SEARCH_QUERY_HASH,
  DETAIL_QUERY_HASH,
  encryptVariables,
  decryptVariables,
  signGraphqlHeaders,
  buildSearchProductsRequest,
};

if (require.main === module) {
  const req = buildSearchProductsRequest("机械键盘", 1, 3, 1700000000);
  const decoded = decryptVariables(req.body.variables.cipher);
  if (decoded.keyword !== "机械键盘" || decoded.page !== 1) {
    throw new Error("GraphQL variable encryption round-trip failed!");
  }
  console.log("[L22 gql_sign.js] GraphQL Persisted Query + 加密 variables 加签自测 PASS");
  console.log(`  operationName : ${req.body.operationName} | sha256Hash=${SEARCH_QUERY_HASH.slice(0, 16)}...`);
  console.log(`  cipher/sign   : cipher=${req.body.variables.cipher.slice(0, 24)}... | X-Gql-Sign=${req.headers["X-Gql-Sign"].slice(0, 20)}...`);
}
