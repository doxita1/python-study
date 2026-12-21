/**
 * ============================================================================
 * L21 实战编解码器（Node.js 版）：二进制响应 + AES-128-CBC + Gzip(1f 8b) / Zlib(78 9c)
 * ============================================================================
 *
 * 完整覆盖真实爬虫中 2 种高频“F12 Preview 看上去全是乱码”的二进制嵌套模式：
 *   - 模式 A (enc-gzip) : 先 Gzip 压缩 JSON -> 再 AES-128-CBC 加密 -> 头部拼 16B IV 输出原始二进制流
 *   - 模式 B (b64-zlib) : 先 AES-128-CBC 加密 JSON -> 再 Zlib 压缩 -> Base64 包装进 JSON
 *
 * 零外部依赖（仅用 Node 内置 crypto + zlib），直接运行自测：
 *   node 02_js_reverse/cases/L21_gzip_binary_response_lab/binary_codec.js
 */

"use strict";

const crypto = require("crypto");
const zlib = require("zlib");

const AES_KEY = Buffer.from("L21_BIN_KEY_2026", "utf8"); // 16 bytes
const FIXED_IV = Buffer.from("L21_BIN_IV__2026", "utf8"); // 16 bytes

/** 根据前 2~4 字节魔数识别常见二进制格式 */
function detectMagicHex(hexPrefix) {
  const h = String(hexPrefix || "").toLowerCase();
  if (h.startsWith("1f8b")) return "GZIP (1f 8b)";
  if (h.startsWith("789c") || h.startsWith("7801") || h.startsWith("78da")) {
    return `ZLIB (${h.slice(0, 4)})`;
  }
  if (h.startsWith("504b0304")) return "ZIP (50 4b 03 04)";
  if (h.startsWith("7b") || h.startsWith("5b")) return "Plain JSON UTF-8";
  return `Binary/Encrypted (${h.slice(0, 8)})`;
}

/** 模式 A 编码：JSON -> Gzip(1f 8b) -> AES-128-CBC -> IV(16B) + Ciphertext -> Base64(供 JSON 桥接传输) */
function encodeEncGzip(obj, ivHex = "00112233445566778899aabbccddeeff") {
  const iv = Buffer.from(ivHex, "hex");
  if (iv.length !== 16) throw new Error("IV must be 16 bytes (32 hex chars)");
  const jsonBuf = Buffer.from(JSON.stringify(obj), "utf8");
  const gzBuf = zlib.gzipSync(jsonBuf);
  const cipher = crypto.createCipheriv("aes-128-cbc", AES_KEY, iv);
  const ct = Buffer.concat([cipher.update(gzBuf), cipher.final()]);
  const rawStream = Buffer.concat([iv, ct]);
  return {
    raw_b64: rawStream.toString("base64"),
    raw_bytes: rawStream.length,
    gzip_magic: gzBuf.subarray(0, 2).toString("hex"),
  };
}

/** 模式 A 解码：拆分前 16B IV -> AES-128-CBC 解密 -> 校验 1f 8b 魔数 -> gunzip -> JSON */
function decodeEncGzip(rawB64) {
  const raw = Buffer.from(String(rawB64), "base64");
  const iv = raw.subarray(0, 16);
  const ct = raw.subarray(16);
  const decipher = crypto.createDecipheriv("aes-128-cbc", AES_KEY, iv);
  const gzBuf = Buffer.concat([decipher.update(ct), decipher.final()]);
  const magicHex = gzBuf.subarray(0, 2).toString("hex");
  const plainJson = zlib.gunzipSync(gzBuf).toString("utf8");
  return {
    magic_hex: magicHex,
    magic_label: detectMagicHex(magicHex),
    data: JSON.parse(plainJson),
  };
}

/** 模式 B 编码：JSON -> AES-128-CBC -> Zlib(78 9c) -> Base64 */
function encodeB64Zlib(obj) {
  const jsonBuf = Buffer.from(JSON.stringify(obj), "utf8");
  const cipher = crypto.createCipheriv("aes-128-cbc", AES_KEY, FIXED_IV);
  const ct = Buffer.concat([cipher.update(jsonBuf), cipher.final()]);
  const zBuf = zlib.deflateSync(ct);
  return {
    payload: zBuf.toString("base64"),
    zlib_magic: zBuf.subarray(0, 2).toString("hex"),
    compressed_bytes: zBuf.length,
  };
}

/** 模式 B 解码：Base64 -> 校验 78 9c 魔数 -> inflate -> AES-128-CBC 解密 -> JSON */
function decodeB64Zlib(payloadB64) {
  const zBuf = Buffer.from(String(payloadB64), "base64");
  const magicHex = zBuf.subarray(0, 2).toString("hex");
  const ct = zlib.inflateSync(zBuf);
  const decipher = crypto.createDecipheriv("aes-128-cbc", AES_KEY, FIXED_IV);
  const plainJson = Buffer.concat([decipher.update(ct), decipher.final()]).toString("utf8");
  return {
    magic_hex: magicHex,
    magic_label: detectMagicHex(magicHex),
    data: JSON.parse(plainJson),
  };
}

module.exports = {
  detectMagicHex,
  encodeEncGzip,
  decodeEncGzip,
  encodeB64Zlib,
  decodeB64Zlib,
};

if (require.main === module) {
  const sample = { page: 1, tag: "二进制嵌套测试", items: [{ id: "BIN-01", price: 199 }] };
  const aEnc = encodeEncGzip(sample);
  const aDec = decodeEncGzip(aEnc.raw_b64);
  const bEnc = encodeB64Zlib(sample);
  const bDec = decodeB64Zlib(bEnc.payload);
  if (aDec.data.tag !== sample.tag || bDec.data.tag !== sample.tag) {
    throw new Error("Round-trip failed in binary_codec.js");
  }
  console.log("[L21 binary_codec.js] AES + Gzip/Zlib 双模式编解码自测 PASS");
  console.log(`  模式 A (AES(Gzip))  : 解密后魔数=${aDec.magic_hex} (${aDec.magic_label}) | raw=${aEnc.raw_bytes}B`);
  console.log(`  模式 B (Zlib(AES))  : 外层魔数=${bDec.magic_hex} (${bDec.magic_label}) | zbuf=${bEnc.compressed_bytes}B`);
}
