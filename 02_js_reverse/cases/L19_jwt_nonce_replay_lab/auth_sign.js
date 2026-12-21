/**
 * L19 实战案例：现代 SPA 认证链路（JWT Base64URL 解析 + Nonce + HMAC-SHA256 签名）
 *
 * 商业原型参考：
 *   现代前后端分离 SaaS/门户站常见组合防御：
 *     1. `Authorization: Bearer <jwt>` —— JWT 含唯一会话标识 `jti`，短周期过期返回 `401 token_expired`
 *     2. `X-Nonce` —— 每次请求唯一随机串，服务端记黑名单，重放旧包直接 `409 Replay Detected`
 *     3. `X-Sign`  —— `HMAC-SHA256(jti | nonce | ts | page)`，强绑定当前 JWT 与本次 Nonce！
 *
 * 独立运行：
 *   node 02_js_reverse/cases/L19_jwt_nonce_replay_lab/auth_sign.js
 */

"use strict";

const crypto = require("crypto");

const SIGN_SECRET = "SPA_AUTH_SIGN_KEY_2026";

/**
 * 零依赖解析 JWT 第 2 段 Payload（注意：JWT 使用 Base64URL，字符为 `-` / `_` 且省略尾部 `=`）
 */
function decodeJwtPayload(jwtToken) {
  const parts = String(jwtToken || "").split(".");
  if (parts.length !== 3) {
    throw new Error("无效 JWT：标准格式应为 header.payload.signature 三段");
  }
  const b64 = parts[1].replace(/-/g, "+").replace(/_/g, "/");
  const padLen = (4 - (b64.length % 4)) % 4;
  const jsonStr = Buffer.from(b64 + "=".repeat(padLen), "base64").toString("utf8");
  return JSON.parse(jsonStr);
}

/**
 * 计算与当前 JWT jti + 本次唯一 Nonce 绑定的 X-Sign
 */
function signProtectedRequest(jti, nonce, ts, page) {
  const canonical = `${jti}|${nonce}|${ts}|${page}`;
  return crypto.createHmac("sha256", SIGN_SECRET).update(canonical, "utf8").digest("hex");
}

/**
 * 一键构造完整受保护接口请求头
 */
function buildAuthHeaders(jwtToken, page, nonce = undefined, ts = undefined) {
  const payload = decodeJwtPayload(jwtToken);
  const jti = String(payload.jti || "");
  const tsStr =
    ts !== undefined && ts !== null && ts !== ""
      ? String(ts)
      : String(Math.floor(Date.now() / 1000));
  const nonceStr = nonce ? String(nonce) : crypto.randomBytes(8).toString("hex");
  const sign = signProtectedRequest(jti, nonceStr, tsStr, Number(page));

  return {
    headers: {
      Authorization: `Bearer ${jwtToken}`,
      "X-Nonce": nonceStr,
      "X-Timestamp": tsStr,
      "X-Sign": sign,
    },
    jti,
    nonce: nonceStr,
    ts: tsStr,
    sign,
  };
}

module.exports = {
  decodeJwtPayload,
  signProtectedRequest,
  buildAuthHeaders,
};

if (require.main === module) {
  // 构造一个本地教学用示例 JWT 演示无依赖解码与加签
  const h = Buffer.from(JSON.stringify({ alg: "HS256", typ: "JWT" })).toString("base64url");
  const p = Buffer.from(JSON.stringify({ sub: "guest", jti: "jti_demo_001", quota: 2 })).toString("base64url");
  const fakeJwt = `${h}.${p}.demo_sig_placeholder`;

  const built = buildAuthHeaders(fakeJwt, 1, "nonce_fixed_0001", 1700000000);
  console.log("[L19 JWT + Nonce 签名 | Node.js] auth_sign.js 自测 PASS");
  console.log(`  解码 jti   : ${built.jti} (零依赖 Base64URL 解析成功)`);
  console.log(`  X-Nonce    : ${built.nonce} | X-Timestamp: ${built.ts}`);
  console.log(`  X-Sign     : ${built.sign}`);
}
