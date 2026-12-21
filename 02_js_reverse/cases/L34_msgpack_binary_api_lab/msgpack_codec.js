/**
 * ============================================================================
 * L34 实战编解码器（零依赖纯 Node.js 版）：标准 MessagePack 编解码 + 原始二进制签名
 * ============================================================================
 *
 * 与 `msgpack_codec.py` 及官方 MessagePack 规范 100% 逐字节对齐！
 * 直接运行自测：
 *   node 02_js_reverse/cases/L34_msgpack_binary_api_lab/msgpack_codec.js
 */

"use strict";

const crypto = require("crypto");

const MSGPACK_SIGN_SECRET = Buffer.from("L34_MSGPACK_SIGN_KEY_2026", "utf8");

function encodeMsgpack(obj) {
  const chunks = [];
  packInto(obj, chunks);
  return Buffer.concat(chunks);
}

function packInto(obj, chunks) {
  if (obj === null || obj === undefined) {
    chunks.push(Buffer.from([0xc0]));
  } else if (typeof obj === "boolean") {
    chunks.push(Buffer.from([obj ? 0xc3 : 0xc2]));
  } else if (typeof obj === "number" && Number.isInteger(obj)) {
    if (obj >= 0 && obj <= 0x7f) {
      chunks.push(Buffer.from([obj]));
    } else if (obj >= -32 && obj < 0) {
      chunks.push(Buffer.from([obj & 0xff]));
    } else if (obj >= 0x80 && obj <= 0xff) {
      chunks.push(Buffer.from([0xcc, obj]));
    } else if (obj >= 0x100 && obj <= 0xffff) {
      const b = Buffer.allocUnsafe(3);
      b[0] = 0xcd;
      b.writeUInt16BE(obj, 1);
      chunks.push(b);
    } else if (obj >= 0x10000 && obj <= 0xffffffff) {
      const b = Buffer.allocUnsafe(5);
      b[0] = 0xce;
      b.writeUInt32BE(obj, 1);
      chunks.push(b);
    } else if (obj > 0xffffffff) {
      const b = Buffer.allocUnsafe(9);
      b[0] = 0xcf;
      b.writeBigUInt64BE(BigInt(obj), 1);
      chunks.push(b);
    } else if (obj >= -128 && obj < -32) {
      const b = Buffer.allocUnsafe(2);
      b[0] = 0xd0;
      b.writeInt8(obj, 1);
      chunks.push(b);
    } else if (obj >= -32768 && obj < -128) {
      const b = Buffer.allocUnsafe(3);
      b[0] = 0xd1;
      b.writeInt16BE(obj, 1);
      chunks.push(b);
    } else {
      const b = Buffer.allocUnsafe(5);
      b[0] = 0xd2;
      b.writeInt32BE(obj, 1);
      chunks.push(b);
    }
  } else if (typeof obj === "string") {
    const raw = Buffer.from(obj, "utf8");
    const n = raw.length;
    if (n <= 31) {
      chunks.push(Buffer.from([0xa0 | n]), raw);
    } else if (n <= 0xff) {
      chunks.push(Buffer.from([0xd9, n]), raw);
    } else if (n <= 0xffff) {
      const hdr = Buffer.allocUnsafe(3);
      hdr[0] = 0xda;
      hdr.writeUInt16BE(n, 1);
      chunks.push(hdr, raw);
    } else {
      throw new Error(`String too long: ${n}`);
    }
  } else if (Array.isArray(obj)) {
    const n = obj.length;
    if (n <= 15) {
      chunks.push(Buffer.from([0x90 | n]));
    } else {
      const hdr = Buffer.allocUnsafe(3);
      hdr[0] = 0xdc;
      hdr.writeUInt16BE(n, 1);
      chunks.push(hdr);
    }
    for (const item of obj) {
      packInto(item, chunks);
    }
  } else if (typeof obj === "object") {
    const keys = Object.keys(obj);
    const n = keys.length;
    if (n <= 15) {
      chunks.push(Buffer.from([0x80 | n]));
    } else {
      const hdr = Buffer.allocUnsafe(3);
      hdr[0] = 0xde;
      hdr.writeUInt16BE(n, 1);
      chunks.push(hdr);
    }
    for (const k of keys) {
      packInto(String(k), chunks);
      packInto(obj[k], chunks);
    }
  } else {
    throw new Error(`Unsupported MessagePack value: ${typeof obj}`);
  }
}

function decodeMsgpack(buf) {
  const { value, pos } = unpackAt(buf, 0);
  if (pos !== buf.length) {
    throw new Error(`Trailing bytes after root object: ${buf.length - pos}B`);
  }
  return value;
}

function unpackAt(buf, pos) {
  const b = buf[pos++];
  if (b <= 0x7f) return { value: b, pos };
  if (b >= 0x80 && b <= 0x8f) return unpackMap(buf, pos, b & 0x0f);
  if (b >= 0x90 && b <= 0x9f) return unpackArray(buf, pos, b & 0x0f);
  if (b >= 0xa0 && b <= 0xbf) {
    const n = b & 0x1f;
    return { value: buf.subarray(pos, pos + n).toString("utf8"), pos: pos + n };
  }
  if (b >= 0xe0) return { value: b - 256, pos };

  if (b === 0xc0) return { value: null, pos };
  if (b === 0xc2) return { value: false, pos };
  if (b === 0xc3) return { value: true, pos };
  if (b === 0xcc) return { value: buf[pos], pos: pos + 1 };
  if (b === 0xcd) return { value: buf.readUInt16BE(pos), pos: pos + 2 };
  if (b === 0xce) return { value: buf.readUInt32BE(pos), pos: pos + 4 };
  if (b === 0xcf) return { value: Number(buf.readBigUInt64BE(pos)), pos: pos + 8 };
  if (b === 0xd0) return { value: buf.readInt8(pos), pos: pos + 1 };
  if (b === 0xd1) return { value: buf.readInt16BE(pos), pos: pos + 2 };
  if (b === 0xd2) return { value: buf.readInt32BE(pos), pos: pos + 4 };
  if (b === 0xd9) {
    const n = buf[pos++];
    return { value: buf.subarray(pos, pos + n).toString("utf8"), pos: pos + n };
  }
  if (b === 0xda) {
    const n = buf.readUInt16BE(pos);
    pos += 2;
    return { value: buf.subarray(pos, pos + n).toString("utf8"), pos: pos + n };
  }
  if (b === 0xdc) {
    const n = buf.readUInt16BE(pos);
    return unpackArray(buf, pos + 2, n);
  }
  if (b === 0xde) {
    const n = buf.readUInt16BE(pos);
    return unpackMap(buf, pos + 2, n);
  }
  throw new Error(`Unsupported MessagePack marker: 0x${b.toString(16)}`);
}

function unpackArray(buf, pos, count) {
  const arr = [];
  let cur = pos;
  for (let i = 0; i < count; i += 1) {
    const r = unpackAt(buf, cur);
    arr.push(r.value);
    cur = r.pos;
  }
  return { value: arr, pos: cur };
}

function unpackMap(buf, pos, count) {
  const obj = {};
  let cur = pos;
  for (let i = 0; i < count; i += 1) {
    const kr = unpackAt(buf, cur);
    const vr = unpackAt(buf, kr.pos);
    obj[String(kr.value)] = vr.value;
    cur = vr.pos;
  }
  return { value: obj, pos: cur };
}

function signBinaryBody(rawBuf, ts) {
  return crypto
    .createHmac("sha256", MSGPACK_SIGN_SECRET)
    .update(Buffer.concat([rawBuf, Buffer.from(String(ts), "utf8")]))
    .digest("hex");
}

/** 供 NodeRunner 调用的桥接导出：编码 MessagePack 并生成 X-Bin-Sign */
function buildSignedMsgpack(payloadObj, ts) {
  const raw = encodeMsgpack(payloadObj);
  const sign = signBinaryBody(raw, ts);
  return {
    raw_hex: raw.toString("hex"),
    raw_b64: raw.toString("base64"),
    headers: {
      "X-Ts": String(ts),
      "X-Bin-Sign": sign,
    },
  };
}

function decodeMsgpackBase64(b64Str) {
  return decodeMsgpack(Buffer.from(String(b64Str), "base64"));
}

module.exports = {
  encodeMsgpack,
  decodeMsgpack,
  signBinaryBody,
  buildSignedMsgpack,
  decodeMsgpackBase64,
};

if (require.main === module) {
  const sample = { action: "list", page: 1, ts: 1700000000, tags: ["bin", "中文"], ok: true, meta: null };
  const raw = encodeMsgpack(sample);
  const dec = decodeMsgpack(raw);
  if (dec.action !== "list" || dec.tags[1] !== "中文" || dec.meta !== null) {
    throw new Error("Node MessagePack round-trip failed!");
  }
  console.log("[L34 msgpack_codec.js] 零依赖纯 Node MessagePack 编解码自测 PASS");
  console.log(`  帧首字节 Hex : ${raw.subarray(0, 12).toString("hex")} (总长 ${raw.length}B)`);
}
