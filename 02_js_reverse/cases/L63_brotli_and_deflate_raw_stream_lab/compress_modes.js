/**
 * L63: 现代二进制压缩三连坑 —— Deflate Raw (无头裸流) / Zlib (78 9c) / Gzip (1f 8b) + AES-128-CBC
 *
 * 零第三方依赖：仅使用 Node.js 内置 zlib 与 crypto 模块。
 *
 * 对应关系：
 * - raw-deflate <-> zlib.deflateRawSync / zlib.inflateRawSync <-> 前端 pako.deflateRaw / Python wbits=-15
 * - zlib        <-> zlib.deflateSync    / zlib.inflateSync    <-> 前端 pako.deflate    / Python wbits=15 (魔数 78 9c)
 * - gzip        <-> zlib.gzipSync       / zlib.gunzipSync     <-> 前端 pako.gzip       / Python wbits=31 (魔数 1f 8b)
 */

"use strict";

const crypto = require("crypto");
const zlib = require("zlib");

const DEMO_AES_KEY = "L63CompressKey16"; // 16 字节教学密钥
const DEMO_AES_IV = "L63CompressIv016"; // 16 字节教学 IV

function compressBuffer(mode, plainBuf) {
  if (mode === "raw-deflate") {
    return zlib.deflateRawSync(plainBuf);
  }
  if (mode === "zlib") {
    return zlib.deflateSync(plainBuf);
  }
  if (mode === "gzip") {
    return zlib.gzipSync(plainBuf);
  }
  throw new Error(`Unsupported compression mode: ${mode}`);
}

function decompressBuffer(mode, compBuf) {
  if (mode === "raw-deflate") {
    return zlib.inflateRawSync(compBuf);
  }
  if (mode === "zlib") {
    return zlib.inflateSync(compBuf);
  }
  if (mode === "gzip") {
    return zlib.gunzipSync(compBuf);
  }
  throw new Error(`Unsupported compression mode: ${mode}`);
}

/** 先压缩再 AES-128-CBC-PKCS7 加密 -> Base64 */
function compressAndEncryptB64(mode, plaintextUtf8, keyUtf8 = DEMO_AES_KEY, ivUtf8 = DEMO_AES_IV) {
  const compressed = compressBuffer(mode, Buffer.from(plaintextUtf8, "utf8"));
  const cipher = crypto.createCipheriv(
    "aes-128-cbc",
    Buffer.from(keyUtf8, "utf8"),
    Buffer.from(ivUtf8, "utf8")
  );
  const encrypted = Buffer.concat([cipher.update(compressed), cipher.final()]);
  return {
    mode,
    compressed_len: compressed.length,
    magic_hex: compressed.subarray(0, 2).toString("hex"),
    cipher_b64: encrypted.toString("base64"),
  };
}

/** 先 AES-128-CBC-PKCS7 解密再按指定模式解压 -> UTF-8 字符串 */
function decryptAndDecompressB64(mode, cipherB64, keyUtf8 = DEMO_AES_KEY, ivUtf8 = DEMO_AES_IV) {
  const decipher = crypto.createDecipheriv(
    "aes-128-cbc",
    Buffer.from(keyUtf8, "utf8"),
    Buffer.from(ivUtf8, "utf8")
  );
  const compressed = Buffer.concat([
    decipher.update(Buffer.from(cipherB64, "base64")),
    decipher.final(),
  ]);
  return decompressBuffer(mode, compressed).toString("utf8");
}

module.exports = {
  DEMO_AES_KEY,
  DEMO_AES_IV,
  compressAndEncryptB64,
  decryptAndDecompressB64,
};

if (require.main === module) {
  const sample = JSON.stringify({
    topic: "压缩三连坑-中文UTF8测试",
    items: ["pako.deflateRaw 无头裸流", "zlib 78 9c 头", "gzip 1f 8b 头"],
    repeat: "AAAAABBBBBCCCCCDDDDDEEEEE",
  });

  const summary = [];
  for (const mode of ["raw-deflate", "zlib", "gzip"]) {
    const enc = compressAndEncryptB64(mode, sample);
    const dec = decryptAndDecompressB64(mode, enc.cipher_b64);
    if (dec !== sample) {
      throw new Error(`Round-trip failed for mode=${mode}`);
    }
    summary.push(`${mode}(magic=${enc.magic_hex},len=${enc.compressed_len})`);
  }

  console.log("[L63 JS Self-Test] PASS");
  console.log(`  Modes round-trip (3/3 OK): ${summary.join(" | ")}`);
}
