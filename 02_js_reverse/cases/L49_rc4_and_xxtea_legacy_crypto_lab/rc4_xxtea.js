/**
 * ============================================================================
 * L49 非标轻量密码实战（Node.js 版）：RC4 流加密 & XXTEA (0x9E3779B9) 分组加密
 * ============================================================================
 *
 * 商业爬虫中老旧站点、移动端 H5 与私有 SDK 最高频的两类“非标准库”轻量密码：
 *   1. RC4   : KSA 256 字节 S 盒打乱 + PRGA 密钥流异或（加密与解密是同一个函数！）
 *   2. XXTEA : 经典黄金分割魔数 DELTA = 0x9E3779B9 (2654435769)，32 位无符号运算 (>>> 0)
 *
 * 与 `rc4_xxtea.py` 达到 **100% 逐字节完全一致**（支持含中文的 UTF-8 JSON）！
 * 直接运行自测：
 *   node 02_js_reverse/cases/L49_rc4_and_xxtea_legacy_crypto_lab/rc4_xxtea.js
 */

"use strict";

const crypto = require("crypto");

const RC4_KEY = "L49_RC4_LEGACY_KEY";
const XXTEA_KEY = "L49_XXTEA_KEY_26";
const LEGACY_HMAC_SECRET = "L49_LEGACY_HMAC_2026";
const XXTEA_DELTA = 0x9e3779b9;

// ========================= 1. RC4 (KSA + PRGA) =========================
function rc4Transform(dataBuf, keyBuf) {
  const S = new Uint8Array(256);
  for (let i = 0; i < 256; i += 1) {
    S[i] = i;
  }
  let j = 0;
  for (let i = 0; i < 256; i += 1) {
    j = (j + S[i] + keyBuf[i % keyBuf.length]) & 0xff;
    const tmp = S[i];
    S[i] = S[j];
    S[j] = tmp;
  }

  const out = Buffer.allocUnsafe(dataBuf.length);
  let i = 0;
  j = 0;
  for (let idx = 0; idx < dataBuf.length; idx += 1) {
    i = (i + 1) & 0xff;
    j = (j + S[i]) & 0xff;
    const tmp = S[i];
    S[i] = S[j];
    S[j] = tmp;
    const k = S[(S[i] + S[j]) & 0xff];
    out[idx] = dataBuf[idx] ^ k;
  }
  return out;
}

function rc4EncryptHex(utf8Text, keyStr = RC4_KEY) {
  return rc4Transform(Buffer.from(String(utf8Text), "utf8"), Buffer.from(String(keyStr), "utf8")).toString("hex");
}

function rc4DecryptHex(cipherHex, keyStr = RC4_KEY) {
  return rc4Transform(Buffer.from(String(cipherHex), "hex"), Buffer.from(String(keyStr), "utf8")).toString("utf8");
}

// ==================== 2. XXTEA (DELTA = 0x9E3779B9) ====================
function toUint32Array(buf, includeLength) {
  const len = buf.length;
  const n = (len + 3) >>> 2;
  const result = includeLength ? new Uint32Array(n + 1) : new Uint32Array(Math.max(n, 2));
  if (includeLength) {
    result[n] = len >>> 0;
  }
  for (let i = 0; i < len; i += 1) {
    result[i >>> 2] = (result[i >>> 2] | (buf[i] << ((i & 3) << 3))) >>> 0;
  }
  return result;
}

function toBytes(uint32Arr, includeLength) {
  const n = uint32Arr.length << 2;
  let m = n;
  if (includeLength) {
    m = uint32Arr[uint32Arr.length - 1];
    const maxLen = n - 4;
    if (m < maxLen - 3 || m > maxLen) {
      throw new Error(`Invalid XXTEA length tail: ${m} (max=${maxLen})`);
    }
  }
  const out = Buffer.allocUnsafe(m);
  for (let i = 0; i < m; i += 1) {
    out[i] = (uint32Arr[i >>> 2] >>> ((i & 3) << 3)) & 0xff;
  }
  return out;
}

function fixKey16(keyStr) {
  const raw = Buffer.from(String(keyStr), "utf8");
  const key16 = Buffer.alloc(16, 0);
  raw.copy(key16, 0, 0, Math.min(raw.length, 16));
  return toUint32Array(key16, false);
}

function xxteaMx(sum, y, z, p, e, k) {
  const part1 = (((z >>> 5) ^ (y << 2)) + ((y >>> 3) ^ (z << 4))) >>> 0;
  const part2 = (((sum ^ y) >>> 0) + ((k[(p & 3) ^ e] ^ z) >>> 0)) >>> 0;
  return (part1 ^ part2) >>> 0;
}

function xxteaEncryptHex(utf8Text, keyStr = XXTEA_KEY) {
  const data = Buffer.from(String(utf8Text), "utf8");
  if (data.length === 0) return "";
  const v = toUint32Array(data, true);
  const k = fixKey16(keyStr);
  const n = v.length - 1;
  const q = Math.floor(6 + 52 / (n + 1));

  let z = v[n];
  let sum = 0;
  for (let round = 0; round < q; round += 1) {
    sum = (sum + XXTEA_DELTA) >>> 0;
    const e = (sum >>> 2) & 3;
    for (let p = 0; p < n; p += 1) {
      const y = v[p + 1];
      v[p] = (v[p] + xxteaMx(sum, y, z, p, e, k)) >>> 0;
      z = v[p];
    }
    const y = v[0];
    v[n] = (v[n] + xxteaMx(sum, y, z, n, e, k)) >>> 0;
    z = v[n];
  }
  return toBytes(v, false).toString("hex");
}

function xxteaDecryptHex(cipherHex, keyStr = XXTEA_KEY) {
  const data = Buffer.from(String(cipherHex), "hex");
  if (data.length === 0) return "";
  const v = toUint32Array(data, false);
  const k = fixKey16(keyStr);
  const n = v.length - 1;
  const q = Math.floor(6 + 52 / (n + 1));

  let y = v[0];
  let sum = Math.imul(q, XXTEA_DELTA) >>> 0;
  while (sum !== 0) {
    const e = (sum >>> 2) & 3;
    for (let p = n; p > 0; p -= 1) {
      const z = v[p - 1];
      v[p] = (v[p] - xxteaMx(sum, y, z, p, e, k)) >>> 0;
      y = v[p];
    }
    const z = v[n];
    v[0] = (v[0] - xxteaMx(sum, y, z, 0, e, k)) >>> 0;
    y = v[0];
    sum = (sum - XXTEA_DELTA) >>> 0;
  }
  return toBytes(v, true).toString("utf8");
}

function signLegacyPayload(algo, cipherHex, ts) {
  return crypto
    .createHmac("sha256", LEGACY_HMAC_SECRET)
    .update(`${algo}|${cipherHex}|${Number(ts)}`, "utf8")
    .digest("hex");
}

module.exports = {
  RC4_KEY,
  XXTEA_KEY,
  rc4EncryptHex,
  rc4DecryptHex,
  xxteaEncryptHex,
  xxteaDecryptHex,
  signLegacyPayload,
};

if (require.main === module) {
  const sample = JSON.stringify({ page: 1, keyword: "非标算法RC4与XXTEA测试" });
  const rc4Hex = rc4EncryptHex(sample);
  const xxHex = xxteaEncryptHex(sample);
  if (rc4DecryptHex(rc4Hex) !== sample || xxteaDecryptHex(xxHex) !== sample) {
    throw new Error("Node RC4/XXTEA round-trip failed!");
  }
  console.log("[L49 rc4_xxtea.js] Node RC4 + XXTEA(0x9E3779B9) 自测 PASS");
  console.log(`  RC4   Hex : ${rc4Hex.slice(0, 36)}... (len=${rc4Hex.length})`);
  console.log(`  XXTEA Hex : ${xxHex.slice(0, 36)}... (len=${xxHex.length})`);
}
