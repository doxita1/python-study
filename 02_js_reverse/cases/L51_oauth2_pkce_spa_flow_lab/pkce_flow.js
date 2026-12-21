/**
 * L51: OAuth2 + PKCE (RFC 7636, S256) 浏览器端签名与无填充 Base64URL 实现
 *
 * 核心知识点：
 * 1. code_verifier: 高熵随机字符串（RFC 7636 规定 43~128 位 URL 安全字符）
 * 2. code_challenge: BASE64URL-ENCODE(SHA256(ASCII(code_verifier)))，必须去掉末尾 '=' 填充！
 * 3. state: 防 CSRF 随机数，授权回调必须原样回显并由客户端比对一致
 *
 * 零第三方依赖：仅使用 Node.js 内置 crypto 模块。
 */

"use strict";

const crypto = require("crypto");

/**
 * 将 Buffer 转为无填充 Base64URL（RFC 4648 Section 5 / RFC 7636）
 * 规则：'+' -> '-'，'/' -> '_'，去掉末尾所有 '='
 * @param {Buffer} buf
 * @returns {string}
 */
function toBase64UrlNoPad(buf) {
  return buf
    .toString("base64")
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/g, "");
}

/**
 * 生成符合 RFC 7636 规范的 code_verifier（32 字节随机数 -> 43 字符无填充 Base64URL）
 * @param {number} [byteLength=32]
 * @returns {string}
 */
function generateCodeVerifier(byteLength = 32) {
  if (byteLength < 32 || byteLength > 96) {
    throw new Error("RFC 7636 requires 32~96 random bytes (43~128 Base64URL chars)");
  }
  return toBase64UrlNoPad(crypto.randomBytes(byteLength));
}

/**
 * 生成防 CSRF 的随机 state
 * @param {number} [byteLength=16]
 * @returns {string}
 */
function generateState(byteLength = 16) {
  return toBase64UrlNoPad(crypto.randomBytes(byteLength));
}

/**
 * 正确实现：PKCE S256 -> Base64URL（无 '=' 填充，固定 43 字符）
 * @param {string} codeVerifier
 * @returns {string}
 */
function computeCodeChallengeS256(codeVerifier) {
  const digest = crypto.createHash("sha256").update(codeVerifier, "ascii").digest();
  return toBase64UrlNoPad(digest);
}

/**
 * 反例实现（新手最高频踩坑）：直接用标准 Base64（含 '+'、'/'、末尾 '='，共 44 字符）
 * @param {string} codeVerifier
 * @returns {string}
 */
function computeBadPaddedChallenge(codeVerifier) {
  return crypto.createHash("sha256").update(codeVerifier, "ascii").digest("base64");
}

/**
 * 一键构建一次 OAuth2 + PKCE 授权会话参数（供 Python 通过 NodeRunner 调用）
 * @param {string|null} [verifierOverride]
 * @param {string|null} [stateOverride]
 * @returns {{code_verifier: string, code_challenge: string, code_challenge_method: string, state: string}}
 */
function buildPkceSession(verifierOverride = null, stateOverride = null) {
  const codeVerifier = verifierOverride || generateCodeVerifier(32);
  const state = stateOverride || generateState(16);
  const codeChallenge = computeCodeChallengeS256(codeVerifier);
  return {
    code_verifier: codeVerifier,
    code_challenge: codeChallenge,
    code_challenge_method: "S256",
    state,
  };
}

module.exports = {
  toBase64UrlNoPad,
  generateCodeVerifier,
  generateState,
  computeCodeChallengeS256,
  computeBadPaddedChallenge,
  buildPkceSession,
};

if (require.main === module) {
  // RFC 7636 Appendix B 官方标准测试向量
  const rfcVerifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
  const rfcExpected = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
  const actual = computeCodeChallengeS256(rfcVerifier);
  const badPadded = computeBadPaddedChallenge(rfcVerifier);

  if (actual !== rfcExpected) {
    throw new Error(`RFC 7636 vector mismatch: ${actual} !== ${rfcExpected}`);
  }
  if (!badPadded.endsWith("=") || badPadded.length !== 44) {
    throw new Error("Expected standard Base64 SHA256 digest to be 44 chars ending with '='");
  }

  const session = buildPkceSession();
  console.log("[L51 JS Self-Test] PASS");
  console.log(`  RFC 7636 Appendix B S256 match: true (len=${actual.length}, no '=' padding)`);
  console.log(`  Bad padded Base64 demo: len=${badPadded.length}, ends_with_eq=${badPadded.endsWith("=")}`);
  console.log(`  Random PKCE session ready: verifier_len=${session.code_verifier.length}, challenge_len=${session.code_challenge.length}`);
}
