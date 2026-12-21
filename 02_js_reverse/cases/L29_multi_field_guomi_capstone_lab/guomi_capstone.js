/**
 * ============================================================================
 * L29 毕业压轴靶场 B（Node.js sm-crypto 版）：4 字段联动政企双国密全链路
 * ============================================================================
 *
 * 对照《年假作业合集》艾曼指数 + 四川农机补贴的终极多字段联动国密架构：
 *   1. 请求头 Header  : `X-Uuid`（单次请求唯一） + `X-Ts`（秒级时间戳）
 *   2. 载荷 Body      : `encKey`（SM2 04+C1C3C2 加密一次性 SM4 {key, iv}） + `parameter`（SM4-CBC 加密筛选 JSON）
 *   3. 查询串 Query   : `sign = SM3(uuid|ts|page|SM3(parameter)|salt)`（联动 Header + Query + Body！）
 *   4. 密文响应 Resp  : `{"code": 0, "data": "<同会话 SM4-CBC 加密的补贴公示列表>"}`
 *
 * 支持直接运行自测，也可由 Python `PersistentNodeWorker` 常驻加载（Pages 3–4 高速签发与解密）：
 *   node 02_js_reverse/cases/L29_multi_field_guomi_capstone_lab/guomi_capstone.js
 */

"use strict";

const crypto = require("crypto");
const { sm2, sm3, sm4 } = require("sm-crypto");

// 本地教学演示 SM2 密钥对（仅限本地靶场学习，严禁用于生产）
const CAPSTONE_SM2_PUBLIC_KEY =
  "04422c0bf6e154dc420ddb5eef418f097069578e7cdadb66929fdf34ceca5e80eb" +
  "62ec1c8fd6b59e971990f938c147791316a414a8e7402c5e9cd464065bf155f8";
const CAPSTONE_SM2_PRIVATE_KEY =
  "a3488e08e55a29a3c9d7b28b897afbb45a5064e457f1281e035d4a070be76508";
const CAPSTONE_SM3_SALT = "L29_GUOMI_CAPSTONE_SALT_2026";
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

function sm3Hex(text) {
  return sm3(String(text));
}

function sm4CbcEncryptHex(plainUtf8, keyHex32, ivHex32) {
  return sm4.encrypt(String(plainUtf8), keyHex32, { mode: "cbc", iv: ivHex32 });
}

function sm4CbcDecryptHex(cipherHex, keyHex32, ivHex32) {
  return sm4.decrypt(String(cipherHex), keyHex32, { mode: "cbc", iv: ivHex32 });
}

function sm2EncryptC1C3C2(plainUtf8, pubKeyHex = CAPSTONE_SM2_PUBLIC_KEY) {
  const raw = sm2.doEncrypt(String(plainUtf8), ensure04(pubKeyHex), CIPHER_MODE_C1C3C2);
  return ensure04(raw);
}

function sm2DecryptC1C3C2(cipherHex, privKeyHex = CAPSTONE_SM2_PRIVATE_KEY) {
  const plain = sm2.doDecrypt(strip04(cipherHex), privKeyHex, CIPHER_MODE_C1C3C2);
  if (!plain) {
    throw new Error("SM2 C1C3C2 decrypt failed");
  }
  return plain;
}

function computeQuerySign(uuidStr, ts, page, parameterHex) {
  const paramHash = sm3Hex(parameterHex);
  return sm3Hex(`${uuidStr}|${Number(ts)}|${Number(page)}|${paramHash}|${CAPSTONE_SM3_SALT}`);
}

/**
 * 一次性构造 4 字段联动的完整国密请求（供 PersistentNodeWorker 高速调用）。
 */
function buildCapstoneRequest(
  filterParams,
  page,
  ts,
  uuidStr = null,
  sessionKeyHex = null,
  sessionIvHex = null
) {
  const reqUuid = uuidStr || crypto.randomBytes(16).toString("hex");
  const keyHex = sessionKeyHex || crypto.randomBytes(16).toString("hex");
  const ivHex = sessionIvHex || crypto.randomBytes(16).toString("hex");

  const encKey = sm2EncryptC1C3C2(canonicalJson({ iv: ivHex, key: keyHex }), CAPSTONE_SM2_PUBLIC_KEY);
  const parameter = sm4CbcEncryptHex(canonicalJson(filterParams), keyHex, ivHex);
  const querySign = computeQuerySign(reqUuid, ts, page, parameter);

  return {
    headers: {
      "X-Uuid": reqUuid,
      "X-Ts": String(Number(ts)),
    },
    query: {
      page: Number(page),
      sign: querySign,
    },
    body: {
      encKey,
      parameter,
    },
    sessionKeyHex: keyHex,
    sessionIvHex: ivHex,
  };
}

function decryptCapstoneResponse(encDataHex, sessionKeyHex, sessionIvHex) {
  return JSON.parse(sm4CbcDecryptHex(encDataHex, sessionKeyHex, sessionIvHex));
}

module.exports = {
  CAPSTONE_SM2_PUBLIC_KEY,
  CAPSTONE_SM2_PRIVATE_KEY,
  CAPSTONE_SM3_SALT,
  canonicalJson,
  sm3Hex,
  sm4CbcEncryptHex,
  sm4CbcDecryptHex,
  sm2EncryptC1C3C2,
  sm2DecryptC1C3C2,
  computeQuerySign,
  buildCapstoneRequest,
  decryptCapstoneResponse,
};

if (require.main === module) {
  const sampleFilter = { page: 1, pageSize: 5, province: "四川", year: 2026 };
  const built = buildCapstoneRequest(sampleFilter, 1, 1700000000);
  const unwrapped = JSON.parse(sm2DecryptC1C3C2(built.body.encKey));
  const decodedFilter = JSON.parse(
    sm4CbcDecryptHex(built.body.parameter, unwrapped.key, unwrapped.iv)
  );
  if (decodedFilter.province !== "四川" || !built.body.encKey.startsWith("04")) {
    throw new Error("L29 Node Guomi capstone self-test failed!");
  }
  console.log("[L29 guomi_capstone.js] 4字段联动国密 SM2+SM3+SM4 (Node sm-crypto) 自测 PASS");
  console.log(`  X-Uuid / sign : uuid=${built.headers["X-Uuid"].slice(0, 16)}... | sign=${built.query.sign.slice(0, 24)}...`);
  console.log(`  encKey/param  : encKey=${built.body.encKey.slice(0, 22)}... | paramLen=${built.body.parameter.length}`);
}
