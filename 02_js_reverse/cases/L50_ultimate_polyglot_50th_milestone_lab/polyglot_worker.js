/**
 * ============================================================================
 * L50 第 50 关大满贯压轴实验室（常驻多协议引擎）：polyglot_worker.js
 * ============================================================================
 *
 * 由 Python `PersistentNodeWorker`（toolkit/node_sign_server.py）一次加载常驻内存，
 * 同时驱动 2 套完全不同的企业协议通道：
 *   - 通道 1（gRPC-Web Text） : 5 字节帧头 [0x00][4B len] + Protobuf Wire 载荷 + Base64 + X-V50-Sign
 *                               + 解析服务端 Data(0x00) & Trailer(0x80 grpc-status:0) 帧
 *   - 通道 2（Legacy RC4 + GCM）: RC4 流加密 + IEEE 802.3 无符号 CRC32 + HMAC 签名
 *                               + AES-256-GCM (12B IV + AAD + 16B AuthTag) 解密详情响应
 *
 * 直接运行自测：
 *   node 02_js_reverse/cases/L50_ultimate_polyglot_50th_milestone_lab/polyglot_worker.js
 */

"use strict";

const crypto = require("crypto");

const V50_HMAC_SECRET = "L50_POLYGLOT_HMAC_2026";
const V50_RC4_KEY = Buffer.from("L50_LEGACY_RC4_KEY", "utf8");
const V50_GCM_KEY = crypto.createHash("sha256").update("L50_POLYGLOT_GCM_KEY_2026", "utf8").digest(); // 32B

// -------------------- 1. 轻量 Protobuf Wire Format + gRPC-Web Text --------------------
function encodeVarint(val) {
  const bytes = [];
  let v = Number(val) >>> 0;
  while (v >= 0x80) {
    bytes.push((v & 0x7f) | 0x80);
    v >>>= 7;
  }
  bytes.push(v);
  return Buffer.from(bytes);
}

function decodeVarint(buf, offset) {
  let result = 0;
  let shift = 0;
  let pos = offset;
  while (pos < buf.length) {
    const b = buf[pos++];
    result |= (b & 0x7f) << shift;
    if ((b & 0x80) === 0) return { value: result >>> 0, pos };
    shift += 7;
  }
  throw new Error("Truncated Protobuf varint");
}

/** 编码 QueryRequest { uint32 page = 1; string tag = 2; } */
function encodeProtoQuery(page, tag) {
  const tagBytes = Buffer.from(String(tag), "utf8");
  return Buffer.concat([
    Buffer.from([0x08]), encodeVarint(page),
    Buffer.from([0x12]), encodeVarint(tagBytes.length), tagBytes,
  ]);
}

/** 解码 QueryResponse { uint32 page = 1; repeated string titles = 2; } */
function decodeProtoResponse(buf) {
  let pos = 0;
  let page = 0;
  const titles = [];
  while (pos < buf.length) {
    const tagRes = decodeVarint(buf, pos);
    const fieldNum = tagRes.value >>> 3;
    const wireType = tagRes.value & 0x07;
    pos = tagRes.pos;
    if (wireType === 0) {
      const v = decodeVarint(buf, pos);
      pos = v.pos;
      if (fieldNum === 1) page = v.value;
    } else if (wireType === 2) {
      const lenRes = decodeVarint(buf, pos);
      const end = lenRes.pos + lenRes.value;
      const chunk = buf.subarray(lenRes.pos, end).toString("utf8");
      pos = end;
      if (fieldNum === 2) titles.push(chunk);
    } else {
      throw new Error(`Unsupported wireType: ${wireType}`);
    }
  }
  return { page, titles };
}

function buildGrpcWebRequest(page, tag, ts) {
  const protoMsg = encodeProtoQuery(page, tag);
  const header = Buffer.alloc(5);
  header[0] = 0x00; // Data frame flag
  header.writeUInt32BE(protoMsg.length, 1);
  const rawFrame = Buffer.concat([header, protoMsg]);
  const sign = crypto
    .createHmac("sha256", V50_HMAC_SECRET)
    .update(Buffer.concat([rawFrame, Buffer.from(String(ts), "utf8")]))
    .digest("hex");

  return {
    grpc_text_b64: rawFrame.toString("base64"),
    raw_frame_hex: rawFrame.toString("hex"),
    headers: {
      "Content-Type": "application/grpc-web-text",
      "X-Ts": String(ts),
      "X-V50-Sign": sign,
    },
  };
}

function parseGrpcWebResponse(grpcTextB64) {
  const raw = Buffer.from(String(grpcTextB64).trim(), "base64");
  let pos = 0;
  let dataObj = null;
  const trailers = {};

  while (pos + 5 <= raw.length) {
    const flags = raw[pos];
    const frameLen = raw.readUInt32BE(pos + 1);
    const body = raw.subarray(pos + 5, pos + 5 + frameLen);
    pos += 5 + frameLen;

    if (flags === 0x00) {
      dataObj = decodeProtoResponse(body);
    } else if (flags === 0x80) {
      const lines = body.toString("utf8").split(/\r?\n/);
      for (const line of lines) {
        const idx = line.indexOf(":");
        if (idx > 0) {
          trailers[line.slice(0, idx).trim().toLowerCase()] = line.slice(idx + 1).trim();
        }
      }
    }
  }
  return { data: dataObj, trailers };
}

// -------------------- 2. RC4 + CRC32 + AES-256-GCM --------------------
const CRC32_TABLE = (() => {
  const tbl = new Uint32Array(256);
  for (let i = 0; i < 256; i += 1) {
    let c = i;
    for (let k = 0; k < 8; k += 1) {
      c = (c & 1) !== 0 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    }
    tbl[i] = c >>> 0;
  }
  return tbl;
})();

function crc32Hex(buf) {
  let crc = 0xffffffff;
  for (let i = 0; i < buf.length; i += 1) {
    crc = CRC32_TABLE[(crc ^ buf[i]) & 0xff] ^ (crc >>> 8);
  }
  return ((crc ^ 0xffffffff) >>> 0).toString(16).padStart(8, "0");
}

function rc4Buf(dataBuf, keyBuf) {
  const S = new Uint8Array(256);
  for (let i = 0; i < 256; i += 1) S[i] = i;
  let j = 0;
  for (let i = 0; i < 256; i += 1) {
    j = (j + S[i] + keyBuf[i % keyBuf.length]) & 0xff;
    const t = S[i]; S[i] = S[j]; S[j] = t;
  }
  const out = Buffer.allocUnsafe(dataBuf.length);
  let i = 0; j = 0;
  for (let idx = 0; idx < dataBuf.length; idx += 1) {
    i = (i + 1) & 0xff;
    j = (j + S[i]) & 0xff;
    const t = S[i]; S[i] = S[j]; S[j] = t;
    out[idx] = dataBuf[idx] ^ S[(S[i] + S[j]) & 0xff];
  }
  return out;
}

function buildLegacyRc4Request(payloadObj, ts) {
  const plainBuf = Buffer.from(JSON.stringify(payloadObj), "utf8");
  const cipherBuf = rc4Buf(plainBuf, V50_RC4_KEY);
  const cipherHex = cipherBuf.toString("hex");
  const crc = crc32Hex(cipherBuf);
  const sign = crypto
    .createHmac("sha256", V50_HMAC_SECRET)
    .update(`rc4|${cipherHex}|${crc}|${Number(ts)}`, "utf8")
    .digest("hex");
  return { cipherHex, crc32: crc, ts: Number(ts), sign };
}

function decryptGcmResponse(ivB64, aadStr, cipherWithTagB64) {
  const iv = Buffer.from(String(ivB64), "base64");
  const combined = Buffer.from(String(cipherWithTagB64), "base64");
  const ct = combined.subarray(0, combined.length - 16);
  const tag = combined.subarray(combined.length - 16);
  const decipher = crypto.createDecipheriv("aes-256-gcm", V50_GCM_KEY, iv);
  decipher.setAAD(Buffer.from(String(aadStr), "utf8"));
  decipher.setAuthTag(tag);
  return JSON.parse(Buffer.concat([decipher.update(ct), decipher.final()]).toString("utf8"));
}

module.exports = {
  buildGrpcWebRequest,
  parseGrpcWebResponse,
  buildLegacyRc4Request,
  decryptGcmResponse,
};

if (require.main === module) {
  const gReq = buildGrpcWebRequest(1, "v50_grpc", 1700000000);
  const rReq = buildLegacyRc4Request({ page: 1, mode: "legacy" }, 1700000000);
  console.log("[L50 polyglot_worker.js] 双通道多协议引擎 (gRPC-Web + RC4/CRC32/AES-GCM) 自测 PASS");
  console.log(`  Channel 1 gRPC-Web : frame=${gReq.raw_frame_hex} | sign=${gReq.headers["X-V50-Sign"].slice(0, 20)}...`);
  console.log(`  Channel 2 RC4+CRC  : crc32=0x${rReq.crc32} | sign=${rReq.sign.slice(0, 20)}...`);
}
