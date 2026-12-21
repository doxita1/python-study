/**
 * L26 实战案例：电商 / H5 经典 JSONP 回调加签 (`mtopjsonp`) + AES-128-CTR 流模式无填充加解密
 * Node.js 零依赖版
 *
 * 核心特点：
 *   1. JSONP 接口 URL 中的 `callback=mtopjsonp1` 同样参与 MD5 签名，随便改回调名会直接 403！
 *   2. 响应内容不是纯 JSON，而是 `mtopjsonp1({"ret":"SUCCESS","nonce":"...","cipher":"..."});`，
 *      解析时严禁使用不安全的 `eval()`，必须用安全的前后缀剥离提取内部 JSON！
 *   3. AES-128-CTR 是【流密码模式】，不需要任何 PKCS7 填充 —— 明文字节长度 == 密文字节长度！
 *
 * 独立运行：
 *   node 02_js_reverse/cases/L26_jsonp_and_aes_ctr_stream_lab/jsonp_ctr.js
 */

"use strict";

const crypto = require("crypto");

const JSONP_SIGN_SALT = "H5_MTOP_SALT_2026";
const AES_CTR_KEY = Buffer.from("H5StreamKey16B!!", "utf8"); // 16 字节 -> AES-128-CTR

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

/**
 * 计算 JSONP 请求签名：MD5(callback + "&" + ts + "&" + keyword + "&" + salt)
 */
function signJsonpQuery(callbackName, ts, keyword) {
  const raw = `${callbackName}&${ts}&${keyword}&${JSONP_SIGN_SALT}`;
  return crypto.createHash("md5").update(raw, "utf8").digest("hex");
}

/**
 * AES-128-CTR 加密（16 字节大端初始计数器 nonceHex32，无 PKCS7 填充！）
 */
function aes128CtrEncrypt(plainObj, nonceHex32 = undefined) {
  const ivBuf = nonceHex32 ? Buffer.from(nonceHex32, "hex") : crypto.randomBytes(16);
  if (ivBuf.length !== 16) {
    throw new Error("AES-128-CTR 初始计数器 nonce 必须为 16 字节（32 位 Hex）");
  }
  const plainBuf = Buffer.from(canonicalJson(plainObj), "utf8");
  const cipher = crypto.createCipheriv("aes-128-ctr", AES_CTR_KEY, ivBuf);
  const encBuf = Buffer.concat([cipher.update(plainBuf), cipher.final()]);

  return {
    nonce: ivBuf.toString("hex"),
    cipher_b64: encBuf.toString("base64"),
    plain_byte_len: plainBuf.length,
    cipher_byte_len: encBuf.length,
  };
}

/**
 * AES-128-CTR 解密（流模式加解密对称，无去填充步骤）
 */
function aes128CtrDecrypt(cipherB64, nonceHex32) {
  const ivBuf = Buffer.from(nonceHex32, "hex");
  const encBuf = Buffer.from(cipherB64, "base64");
  const decipher = crypto.createDecipheriv("aes-128-ctr", AES_CTR_KEY, ivBuf);
  const plainBuf = Buffer.concat([decipher.update(encBuf), decipher.final()]);
  return JSON.parse(plainBuf.toString("utf8"));
}

/**
 * 安全剥离 JSONP 包装（严禁使用 eval()！）
 */
function extractJsonpPayload(jsonpText, expectedCallback = null) {
  const trimmed = String(jsonpText || "").trim();
  const match = trimmed.match(/^([A-Za-z_$][\w$]*)\s*\(([\s\S]*)\)\s*;?$/);
  if (!match) {
    throw new Error("非标准 JSONP 响应格式");
  }
  const [, cbName, innerJson] = match;
  if (expectedCallback && cbName !== expectedCallback) {
    throw new Error(`JSONP 回调名不匹配: got=${cbName}, expected=${expectedCallback}`);
  }
  return { callback: cbName, data: JSON.parse(innerJson) };
}

module.exports = {
  JSONP_SIGN_SALT,
  canonicalJson,
  signJsonpQuery,
  aes128CtrEncrypt,
  aes128CtrDecrypt,
  extractJsonpPayload,
};

if (require.main === module) {
  const sign = signJsonpQuery("mtopjsonp1", "1700000000", "蓝牙耳机");
  // 故意构造非 16 字节整数倍长度的明文，证明 CTR 模式零填充！
  const sample = { ok: true, tip: "非16倍长明文测试", total: 9 };
  const enc = aes128CtrEncrypt(sample, "000102030405060708090a0b0c0d0e0f");
  const wrapped = `mtopjsonp1(${JSON.stringify({ ret: "SUCCESS", nonce: enc.nonce, cipher: enc.cipher_b64 })});`;
  const unwrapped = extractJsonpPayload(wrapped, "mtopjsonp1");
  const dec = aes128CtrDecrypt(unwrapped.data.cipher, unwrapped.data.nonce);

  if (enc.plain_byte_len !== enc.cipher_byte_len || dec.tip !== sample.tip) {
    throw new Error("Node JSONP + AES-128-CTR 自测失败");
  }
  console.log("[L26 JSONP + AES-128-CTR | Node.js] 流模式无填充加解密自测 PASS");
  console.log(`  JSONP 签名 : mtopjsonp1 -> MD5=${sign}`);
  console.log(`  流模式长度 : 明文=${enc.plain_byte_len}B == 密文=${enc.cipher_byte_len}B (非16倍数且0填充!)`);
  console.log(`  安全解包   : ${unwrapped.callback}(...) -> ${dec.tip}`);
}
