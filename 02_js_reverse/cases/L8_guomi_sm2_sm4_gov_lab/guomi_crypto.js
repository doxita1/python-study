/**
 * L8 实战案例：政企高频国密全链路（SM3 摘要 + SM2 C1C3C2 信封加密 + SM4-CBC 业务加解密）
 * Node.js sm-crypto 实现
 *
 * 商业原型参考：国家医保局 / 邯郸政务公示 / 四川农机补贴等政企双国密混合架构：
 *   1. 客户端每次请求随机生成 16 字节 SM4 会话密钥 (key) 与初始向量 (iv)；
 *   2. 用服务端公开的 SM2 公钥，按国标 C1C3C2 (mode=1) + "04" 未压缩前缀加密 {key, iv} -> encKey；
 *   3. 用一次性 SM4-CBC 加密业务查询 JSON -> encData；
 *   4. 用 SM3 对 {encData, encKey} + ts + salt 生成防篡改请求头 X-Sm3-Sign；
 *   5. 收到服务端 SM4-CBC 密文响应 encResp 后，用同一次请求的 {key, iv} 解密出明文业务列表！
 *
 * 独立运行：
 *   node 02_js_reverse/cases/L8_guomi_sm2_sm4_gov_lab/guomi_crypto.js
 */

"use strict";

const crypto = require("crypto");
const { sm2, sm3, sm4 } = require("sm-crypto");

// 本地教学演示 SM2 密钥对与加签盐（严禁用于真实生产环境！）
const DEMO_SM2_PUBLIC_KEY =
  "04422c0bf6e154dc420ddb5eef418f097069578e7cdadb66929fdf34ceca5e80eb" +
  "62ec1c8fd6b59e971990f938c147791316a414a8e7402c5e9cd464065bf155f8";
const DEMO_SM2_PRIVATE_KEY =
  "a3488e08e55a29a3c9d7b28b897afbb45a5064e457f1281e035d4a070be76508";
const GOV_SIGN_SALT = "GOV_GUOMI_SALT_2026";

// 国标 SM2 密文顺序：1 = C1C3C2（现代政企默认），0 = 旧版 C1C2C3
const CIPHER_MODE_C1C3C2 = 1;

function sortKeysDeep(value) {
  if (Array.isArray(value)) return value.map(sortKeysDeep);
  if (value !== null && typeof value === "object") {
    const out = {};
    for (const k of Object.keys(value).sort()) {
      out[k] = sortKeysDeep(value[k]);
    }
    return out;
  }
  return value;
}

function canonicalJson(obj) {
  return JSON.stringify(sortKeysDeep(obj));
}

function ensure04(hexStr) {
  const clean = String(hexStr || "").trim().toLowerCase();
  return clean.startsWith("04") ? clean : `04${clean}`;
}

function strip04(hexStr) {
  const clean = String(hexStr || "").trim().toLowerCase();
  return clean.startsWith("04") ? clean.slice(2) : clean;
}

/**
 * SM3 国密摘要签名（64 位小写 Hex，与 Python gmssl sm3_hash 100% 逐字节一致）
 */
function sm3Sign(canonicalBodyStr, timestamp, salt = GOV_SIGN_SALT) {
  return sm3(`${canonicalBodyStr}|${timestamp}|${salt}`);
}

/**
 * SM4-CBC 加密（注意：sm-crypto 要求 keyHex 与 ivHex 必须是 32 位 Hex 字符串 = 16 字节！）
 */
function sm4CbcEncryptHex(plainUtf8, keyHex32, ivHex32) {
  return sm4.encrypt(String(plainUtf8), keyHex32, {
    mode: "cbc",
    iv: ivHex32,
  });
}

function sm4CbcDecryptHex(cipherHex, keyHex32, ivHex32) {
  return sm4.decrypt(String(cipherHex), keyHex32, {
    mode: "cbc",
    iv: ivHex32,
  });
}

/**
 * SM2 公钥加密（国标 C1C3C2，mode=1），默认加 "04" 前缀以对齐 Java BouncyCastle / 政务后端标准
 */
function sm2EncryptC1C3C2(plainUtf8, pubKeyHex = DEMO_SM2_PUBLIC_KEY, with04Prefix = true) {
  const fullPub = ensure04(pubKeyHex);
  const rawC1C3C2 = sm2.doEncrypt(String(plainUtf8), fullPub, CIPHER_MODE_C1C3C2);
  return with04Prefix ? ensure04(rawC1C3C2) : strip04(rawC1C3C2);
}

/**
 * SM2 私钥解密（自动兼容带/不带 "04" 前缀的 C1C3C2 密文）
 */
function sm2DecryptC1C3C2(cipherHex, privKeyHex = DEMO_SM2_PRIVATE_KEY) {
  const bodyHex = strip04(cipherHex);
  const plain = sm2.doDecrypt(bodyHex, privKeyHex, CIPHER_MODE_C1C3C2);
  if (plain === "" || plain === undefined || plain === null) {
    throw new Error("SM2 C1C3C2 解密失败，请检查私钥、04 前缀或 cipherMode(1=C1C3C2)");
  }
  return plain;
}

/**
 * 一键构造政企国密混合信封请求：SM2(会话SM4密钥) + SM4-CBC(业务载荷) + SM3(防篡改签名)
 */
function buildGovRequest(
  businessParams,
  sm2PubKeyHex = DEMO_SM2_PUBLIC_KEY,
  timestamp = undefined,
  sessionKeyHex = undefined,
  sessionIvHex = undefined
) {
  const ts =
    timestamp !== undefined && timestamp !== null && timestamp !== ""
      ? String(timestamp)
      : String(Math.floor(Date.now() / 1000));
  const keyHex = sessionKeyHex || crypto.randomBytes(16).toString("hex");
  const ivHex = sessionIvHex || crypto.randomBytes(16).toString("hex");

  const sessionEnvelope = canonicalJson({ iv: ivHex, key: keyHex });
  const encKey = sm2EncryptC1C3C2(sessionEnvelope, sm2PubKeyHex, true);
  const encData = sm4CbcEncryptHex(canonicalJson(businessParams), keyHex, ivHex);

  const body = { encData, encKey };
  const sm3Signature = sm3Sign(canonicalJson(body), ts, GOV_SIGN_SALT);

  return {
    headers: {
      "X-Timestamp": ts,
      "X-Sm3-Sign": sm3Signature,
    },
    body,
    sessionKeyHex: keyHex,
    sessionIvHex: ivHex,
    sm3Sign: sm3Signature,
  };
}

function decryptGovResponse(encRespHex, sessionKeyHex, sessionIvHex) {
  const plain = sm4CbcDecryptHex(encRespHex, sessionKeyHex, sessionIvHex);
  return JSON.parse(plain);
}

module.exports = {
  DEMO_SM2_PUBLIC_KEY,
  DEMO_SM2_PRIVATE_KEY,
  GOV_SIGN_SALT,
  canonicalJson,
  ensure04,
  strip04,
  sm3Sign,
  sm4CbcEncryptHex,
  sm4CbcDecryptHex,
  sm2EncryptC1C3C2,
  sm2DecryptC1C3C2,
  buildGovRequest,
  decryptGovResponse,
};

if (require.main === module) {
  const sampleQuery = { page: 1, page_size: 3, province: "四川" };
  const req = buildGovRequest(sampleQuery, DEMO_SM2_PUBLIC_KEY, 1700000000);
  const decSession = JSON.parse(sm2DecryptC1C3C2(req.body.encKey, DEMO_SM2_PRIVATE_KEY));
  const decBody = JSON.parse(sm4CbcDecryptHex(req.body.encData, decSession.key, decSession.iv));
  if (decBody.province !== "四川" || !req.body.encKey.startsWith("04")) {
    throw new Error("Node 国密自测校验失败");
  }
  console.log("[L8 国密 SM2+SM3+SM4 | Node.js sm-crypto] 政企信封加密自测 PASS");
  console.log(`  X-Sm3-Sign (64Hex) : ${req.sm3Sign}`);
  console.log(`  encKey (04+C1C3C2) : ${req.body.encKey.slice(0, 34)}... (len=${req.body.encKey.length})`);
  console.log(`  encData (SM4-CBC)  : ${req.body.encData.slice(0, 34)}... (len=${req.body.encData.length})`);
  console.log(`  往返解密校验       : province=${decBody.province}, page=${decBody.page} -> OK`);
}
