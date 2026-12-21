/**
 * ============================================================================
 * L17 实战靶标：魔改算法双绝（自定义 Base64 码表 + 魔改初始向量 MD5）
 * ============================================================================
 *
 * 【为什么小白常在这类网站上卡 5 个小时？】
 *   1. 抓包看到一串像 Base64 的字符串，用 Python `base64.b64decode` 却解出一堆乱码 ——
 *      因为前端把 64 位字母表替换成了自定义顺序！
 *   2. 抓包看到一个 32 位小写十六进制签名，长得和标准 MD5 一模一样，
 *      但 Python `hashlib.md5()` 对同样入参算出来却完全不同 ——
 *      因为前端把 MD5 初始魔数 A 从标准 `0x67452301` 悄悄改成了 `0x13579bdf`！
 *
 * 直接运行自测：
 *   node 02_js_reverse/cases/L17_custom_base64_and_mod_hash_lab/custom_algo_target.js
 */

"use strict";

const STD_B64_TABLE =
  "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
// 魔改 1：64 位唯一字符重排码表（小写逆序 + 数字逆序 + 大写逆序 + "-_"）
const CUSTOM_B64_TABLE =
  "zyxwvutsrqponmlkjihgfedcba9876543210ZYXWVUTSRQPONMLKJIHGFEDCBA-_";

function customBase64Encode(utf8Text) {
  const stdB64 = Buffer.from(String(utf8Text), "utf8").toString("base64");
  let out = "";
  for (let i = 0; i < stdB64.length; i += 1) {
    const ch = stdB64[i];
    if (ch === "=") {
      out += "=";
    } else {
      out += CUSTOM_B64_TABLE[STD_B64_TABLE.indexOf(ch)];
    }
  }
  return out;
}

function customBase64Decode(customB64) {
  const text = String(customB64 || "");
  let stdB64 = "";
  for (let i = 0; i < text.length; i += 1) {
    const ch = text[i];
    if (ch === "=") {
      stdB64 += "=";
    } else {
      const idx = CUSTOM_B64_TABLE.indexOf(ch);
      if (idx === -1) {
        throw new Error(`Invalid custom Base64 character: ${ch}`);
      }
      stdB64 += STD_B64_TABLE[idx];
    }
  }
  return Buffer.from(stdB64, "base64").toString("utf8");
}

// RFC 1321 标准 MD5 每轮左移位数与正弦常量表
const MD5_SHIFTS = [
  7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
  5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20,
  4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
  6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
];
const MD5_K = Array.from({ length: 64 }, (_, i) =>
  Math.floor(Math.abs(Math.sin(i + 1)) * 0x100000000) >>> 0
);

function leftRotate(x, c) {
  return ((x << c) | (x >>> (32 - c))) >>> 0;
}

function toLittleEndianHex(word) {
  let s = "";
  for (let i = 0; i < 4; i += 1) {
    s += ((word >>> (i * 8)) & 0xff).toString(16).padStart(2, "0");
  }
  return s;
}

/**
 * 完整 MD5 压缩内核（可传入自定义初始向量 A，默认使用魔改值 0x13579bdf）。
 */
function md5Core(message, initA = 0x13579bdf) {
  const src = Buffer.from(String(message), "utf8");
  const origLen = src.length;
  const padZeroLen = (56 - ((origLen + 1) % 64) + 64) % 64;
  const totalLen = origLen + 1 + padZeroLen + 8;
  const buf = Buffer.alloc(totalLen, 0);
  src.copy(buf, 0);
  buf[origLen] = 0x80;

  const bitLenLow = (origLen * 8) >>> 0;
  const bitLenHigh = Math.floor(origLen / 0x20000000) >>> 0;
  buf.writeUInt32LE(bitLenLow, totalLen - 8);
  buf.writeUInt32LE(bitLenHigh, totalLen - 4);

  let a0 = initA >>> 0;      // 【魔改 2】标准 MD5 是 0x67452301，此处改为 0x13579bdf！
  let b0 = 0xefcdab89 >>> 0;
  let c0 = 0x98badcfe >>> 0;
  let d0 = 0x10325476 >>> 0;

  const M = new Uint32Array(16);
  for (let offset = 0; offset < totalLen; offset += 64) {
    for (let j = 0; j < 16; j += 1) {
      M[j] = buf.readUInt32LE(offset + j * 4);
    }

    let A = a0;
    let B = b0;
    let C = c0;
    let D = d0;

    for (let i = 0; i < 64; i += 1) {
      let F;
      let g;
      if (i < 16) {
        F = (B & C) | (~B & D);
        g = i;
      } else if (i < 32) {
        F = (D & B) | (~D & C);
        g = (5 * i + 1) % 16;
      } else if (i < 48) {
        F = B ^ C ^ D;
        g = (3 * i + 5) % 16;
      } else {
        F = C ^ (B | ~D);
        g = (7 * i) % 16;
      }
      F = (F + A + MD5_K[i] + M[g]) >>> 0;
      A = D;
      D = C;
      C = B;
      B = (B + leftRotate(F, MD5_SHIFTS[i])) >>> 0;
    }

    a0 = (a0 + A) >>> 0;
    b0 = (b0 + B) >>> 0;
    c0 = (c0 + C) >>> 0;
    d0 = (d0 + D) >>> 0;
  }

  return (
    toLittleEndianHex(a0) +
    toLittleEndianHex(b0) +
    toLittleEndianHex(c0) +
    toLittleEndianHex(d0)
  );
}

/** 魔改 MD5 导出函数（初始向量 A = 0x13579bdf） */
function modifiedMd5Hex(message) {
  return md5Core(message, 0x13579bdf);
}

/** 模拟目标前端构造请求体：自定义 Base64 编码载荷 + 魔改 MD5 防篡改签名 */
function buildProtectedPayload(paramsObj) {
  const compactJson = JSON.stringify(paramsObj);
  const payload = customBase64Encode(compactJson);
  const sign = modifiedMd5Hex(`${payload}|L17_MOD_SALT`);
  return { payload, sign };
}

module.exports = {
  STD_B64_TABLE,
  CUSTOM_B64_TABLE,
  customBase64Encode,
  customBase64Decode,
  modifiedMd5Hex,
  buildProtectedPayload,
};

if (require.main === module) {
  // 内部自检：先确认同一 MD5 内核在标准 IV 0x67452301 下与 RFC 1321 完全一致
  const stdCheck = md5Core("123456", 0x67452301);
  if (stdCheck !== "e10adc3949ba59abbe56e057f20f883e") {
    throw new Error(`MD5 内核基准检验失败: ${stdCheck}`);
  }
  const modCheck = modifiedMd5Hex("123456");
  const sampleB64 = customBase64Encode('{"page":1,"keyword":"魔改算法"}');
  const roundTrip = customBase64Decode(sampleB64);

  console.log("[L17 custom_algo_target.js] 自定义 Base64 + 魔改 IV MD5 靶标自测 PASS");
  console.log(`  MD5("123456") 对比 : 标准=${stdCheck} vs 魔改(A=0x13579bdf)=${modCheck}`);
  console.log(`  自定义 Base64 还原 : ${sampleB64} -> ${roundTrip}`);
}
