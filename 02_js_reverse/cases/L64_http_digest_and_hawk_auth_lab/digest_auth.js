/**
 * L64 — RFC 7616 HTTP Digest Authentication (SHA-256 + qop="auth")
 *
 * 零外部依赖，仅使用 Node.js 内置 crypto 模块。
 * 完整实现：
 *   1. parseWwwAuthenticate(headerValue)   -> 解析服务端 HTTP 401 返回的 WWW-Authenticate 头
 *   2. buildDigestAuthHeader(opts)         -> 计算 HA1 / HA2 / response 并拼接标准 Authorization 头
 *   3. buildDigestFromChallenge(opts)      -> 一步完成解析 + 签名（供 NodeRunner 跨语言调用）
 */

"use strict";

const crypto = require("crypto");

function sha256Hex(text) {
  return crypto.createHash("sha256").update(String(text), "utf8").digest("hex");
}

/**
 * 解析 `WWW-Authenticate: Digest realm="...", qop="auth", nonce="...", algorithm=SHA-256`
 * 兼容带引号值（如 realm="data-portal"）与无引号 token（如 algorithm=SHA-256, stale=true）。
 */
function parseWwwAuthenticate(headerValue) {
  if (!headerValue || typeof headerValue !== "string") {
    throw new Error("WWW-Authenticate 头不能为空");
  }
  const trimmed = headerValue.trim();
  if (!/^Digest\s+/i.test(trimmed)) {
    throw new Error("非 Digest 质询头");
  }
  const body = trimmed.replace(/^Digest\s+/i, "");
  const params = {};
  const pairRegex = /([a-zA-Z0-9_-]+)\s*=\s*(?:"((?:\\.|[^"\\])*)"|([^,\s]+))/g;
  let match;
  while ((match = pairRegex.exec(body)) !== null) {
    const key = match[1].toLowerCase();
    const val = match[2] !== undefined ? match[2].replace(/\\"/g, '"') : match[3];
    params[key] = val;
  }
  return params;
}

/**
 * 格式化 8 位小写十六进制 nc 计数器（RFC 7616 强制要求，如 1 -> "00000001"）。
 */
function formatNc(nc) {
  if (typeof nc === "number") {
    if (!Number.isInteger(nc) || nc < 1) {
      throw new Error("nc 必须是正整数");
    }
    return nc.toString(16).padStart(8, "0");
  }
  const clean = String(nc).trim().toLowerCase();
  if (!/^[0-9a-f]{1,8}$/.test(clean)) {
    throw new Error("nc 必须是合法的十六进制计数器");
  }
  return clean.padStart(8, "0");
}

/**
 * 构造标准 RFC 7616 SHA-256 Authorization: Digest 认证头。
 * 注意字段拼接顺序与 Python 端保持 100% 一致，便于字节级等价验证。
 */
function buildDigestAuthHeader(opts) {
  const {
    username,
    password,
    method,
    uri,
    challenge,
    nc,
    cnonce,
  } = opts;

  const realm = challenge.realm;
  const nonce = challenge.nonce;
  const opaque = challenge.opaque || "";
  const algorithm = (challenge.algorithm || "SHA-256").toUpperCase();
  if (algorithm !== "SHA-256") {
    throw new Error(`当前示例仅实现 SHA-256 算法，收到: ${algorithm}`);
  }

  const qopList = String(challenge.qop || "auth")
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
  const qop = qopList.includes("auth") ? "auth" : qopList[0];
  if (qop !== "auth") {
    throw new Error(`当前示例仅支持 qop=auth，收到: ${qop}`);
  }

  const ncHex = formatNc(nc);
  const upperMethod = String(method || "GET").toUpperCase();
  const ha1 = sha256Hex(`${username}:${realm}:${password}`);
  const ha2 = sha256Hex(`${upperMethod}:${uri}`);
  const response = sha256Hex(`${ha1}:${nonce}:${ncHex}:${cnonce}:${qop}:${ha2}`);

  const parts = [
    `username="${username}"`,
    `realm="${realm}"`,
    `nonce="${nonce}"`,
    `uri="${uri}"`,
    `algorithm=${algorithm}`,
    `qop=${qop}`,
    `nc=${ncHex}`,
    `cnonce="${cnonce}"`,
    `response="${response}"`,
  ];
  if (opaque) {
    parts.push(`opaque="${opaque}"`);
  }

  return {
    header: `Digest ${parts.join(", ")}`,
    ha1,
    ha2,
    response,
    nc: ncHex,
    cnonce,
  };
}

/**
 * 供 Python NodeRunner 直接调用的便捷入口：传入原始 WWW-Authenticate 字符串与请求参数。
 */
function buildDigestFromChallenge(wwwAuthHeader, username, password, method, uri, nc, cnonce) {
  const challenge = parseWwwAuthenticate(wwwAuthHeader);
  return buildDigestAuthHeader({
    username,
    password,
    method,
    uri,
    challenge,
    nc,
    cnonce,
  });
}

module.exports = {
  sha256Hex,
  parseWwwAuthenticate,
  formatNc,
  buildDigestAuthHeader,
  buildDigestFromChallenge,
};

if (require.main === module) {
  const sampleHeader =
    'Digest realm="data-portal", qop="auth", nonce="a1b2c3d4e5f60718293a4b5c6d7e8f90", opaque="9988776655443322", algorithm=SHA-256';
  const result = buildDigestFromChallenge(
    sampleHeader,
    "analyst_demo",
    "DigestLab#2026",
    "GET",
    "/api/digest/orders?page=1",
    1,
    "0a1b2c3d4e5f6071"
  );
  if (result.response.length !== 64 || !result.header.startsWith("Digest ")) {
    throw new Error("Digest 自测结果格式异常");
  }
  console.log("[L64 digest_auth.js] RFC 7616 SHA-256 Digest 客户端引擎自测 PASS");
  console.log(`  nc=${result.nc} | response=${result.response.slice(0, 16)}... (64-hex)`);
}
