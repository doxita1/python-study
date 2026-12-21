/**
 * L7 实战案例：动态公钥 + MD5 签名 + RSA encryptLong 分段加密（Node.js node-forge 版）
 *
 * 商业原型参考：五矿集团招标 / 观鸟记录 / 吉林产权等常见 Java 招投标接口架构：
 *   第 1 步：POST /api/public-key 动态拉取后端下发的 RSA 公钥（不可写死！）
 *   第 2 步：对业务参数排序并计算 MD5 sign，拼入 timeStamp -> 序列化为 >200 字节长 JSON
 *   第 3 步：由于 1024 位 RSA 单次加密上限 = 128 - 11 = 117 字节，必须按 UTF-8 字节流
 *            逐段切分加密（encryptLong），拼接全部 128 字节密文块后一次性 Base64 编码！
 *
 * 独立运行：
 *   node 02_js_reverse/cases/L7_rsa_long_and_hybrid_lab/rsa_long.js
 */

"use strict";

const crypto = require("crypto");
const forge = require("node-forge");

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

function signWithMd5(paramsObj) {
  const clean = {};
  for (const k of Object.keys(paramsObj).sort()) {
    if (k === "sign" || paramsObj[k] === undefined || paramsObj[k] === null) continue;
    clean[k] = paramsObj[k];
  }
  return crypto.createHash("md5").update(canonicalJson(clean), "utf8").digest("hex");
}

/**
 * RSA-PKCS1-v1.5 分段长文本加密（按 UTF-8 字节切块，彻底避开中文字符长度陷阱！）
 * @param {string} plaintextUtf8 待加密的明文（支持中文、长 JSON）
 * @param {string} publicKeyPem 标准 PEM 公钥
 * @returns {{ cipher_b64: string, plain_byte_len: number, max_chunk_bytes: number, chunk_count: number }}
 */
function rsaEncryptLong(plaintextUtf8, publicKeyPem) {
  const pubKey = forge.pki.publicKeyFromPem(publicKeyPem);
  const keyBytes = Math.ceil(pubKey.n.bitLength() / 8); // 1024-bit -> 128 bytes
  const maxChunkBytes = keyBytes - 11;                  // PKCS#1 v1.5 填充占 11 字节 -> 117 bytes

  // 关键细节：先转 UTF-8 Buffer，再按字节切块！绝不能直接按 JS string.slice(0, 117) 切！
  const rawBuf = Buffer.from(String(plaintextUtf8), "utf8");
  const encryptedChunks = [];

  for (let offset = 0; offset < rawBuf.length; offset += maxChunkBytes) {
    const sliceBuf = rawBuf.subarray(offset, offset + maxChunkBytes);
    // node-forge 的 pubKey.encrypt 接收 Latin1/binary 字节串
    const encBin = pubKey.encrypt(sliceBuf.toString("binary"), "RSAES-PKCS1-V1_5");
    encryptedChunks.push(Buffer.from(encBin, "binary"));
  }

  const combined = Buffer.concat(encryptedChunks);
  return {
    cipher_b64: combined.toString("base64"),
    plain_byte_len: rawBuf.length,
    max_chunk_bytes: maxChunkBytes,
    chunk_count: encryptedChunks.length,
  };
}

/**
 * RSA-PKCS1-v1.5 分段解密（用于本地自测验证）
 */
function rsaDecryptLong(cipherB64, privateKeyPem) {
  const privKey = forge.pki.privateKeyFromPem(privateKeyPem);
  const keyBytes = Math.ceil(privKey.n.bitLength() / 8);
  const cipherBuf = Buffer.from(String(cipherB64), "base64");
  const plainChunks = [];

  for (let offset = 0; offset < cipherBuf.length; offset += keyBytes) {
    const block = cipherBuf.subarray(offset, offset + keyBytes);
    const decBin = privKey.decrypt(block.toString("binary"), "RSAES-PKCS1-V1_5");
    plainChunks.push(Buffer.from(decBin, "binary"));
  }
  return Buffer.concat(plainChunks).toString("utf8");
}

/**
 * 构造招标接口完整加密请求参数：注入 timeStamp + MD5 sign -> 分段 RSA 加密
 */
function buildEncryptedTenderParam(queryParams, publicKeyPem, timestamp = undefined) {
  const ts =
    timestamp !== undefined && timestamp !== null
      ? Number(timestamp)
      : Date.now();

  const bodyWithTs = { ...queryParams, timeStamp: ts };
  const md5Sign = signWithMd5(bodyWithTs);
  const fullPayload = { ...bodyWithTs, sign: md5Sign };
  const plainJson = canonicalJson(fullPayload);
  const enc = rsaEncryptLong(plainJson, publicKeyPem);

  return {
    param: enc.cipher_b64,
    sign: md5Sign,
    timeStamp: ts,
    plain_byte_len: enc.plain_byte_len,
    max_chunk_bytes: enc.max_chunk_bytes,
    chunk_count: enc.chunk_count,
  };
}

module.exports = {
  canonicalJson,
  signWithMd5,
  rsaEncryptLong,
  rsaDecryptLong,
  buildEncryptedTenderParam,
};

if (require.main === module) {
  // 使用 Node 原生 C++ 实现快速生成临时 1024-bit 密钥对（<30ms），再交由 node-forge 验证分段加解密
  const { publicKey, privateKey } = crypto.generateKeyPairSync("rsa", {
    modulusLength: 1024,
    publicKeyEncoding: { type: "spki", format: "pem" },
    privateKeyEncoding: { type: "pkcs1", format: "pem" },
  });
  const longQuery = {
    page: 1,
    pageSize: 5,
    keyword: "智能电网配电设备采购项目",
    region: "北京市海淀区",
    department: "公开招标采购中心",
    noticeType: "INVITATION_FOR_BIDS",
    categoryPath: "engineering/power/equipment/2026",
  };
  const built = buildEncryptedTenderParam(longQuery, publicKey, 1700000000000);
  const recovered = JSON.parse(rsaDecryptLong(built.param, privateKey));
  if (recovered.sign !== built.sign || recovered.keyword !== longQuery.keyword) {
    throw new Error("Node RSA encryptLong 自测还原校验失败");
  }
  console.log("[L7 RSA encryptLong | Node.js node-forge] 长明文分段加解密自测 PASS");
  console.log(`  明文字节长度 : ${built.plain_byte_len} bytes (> 单块上限 ${built.max_chunk_bytes} bytes)`);
  console.log(`  切分加密块数 : ${built.chunk_count} 块 (每块 128B 拼接后一次 Base64)`);
  console.log(`  内部MD5签名  : ${built.sign}`);
  console.log(`  加密param预览: ${built.param.slice(0, 36)}... (len=${built.param.length})`);
}
