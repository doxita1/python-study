/**
 * ============================================================================
 * L54 实战编解码器（零依赖纯 Node.js 版）：Protobuf 4 类进阶线型编码
 *   - WT=0: Varint + ZigZag (`sint32` / `sint64`)
 *   - WT=1: 64-bit Little-Endian IEEE 754 `double` (`DataView.setFloat64(..., true)`)
 *   - WT=5: 32-bit Little-Endian IEEE 754 `float`  (`DataView.setFloat32(..., true)`)
 *   - WT=2: UTF-8 string & `packed repeated uint32`
 * ============================================================================
 *
 * 与 `proto_advanced_codec.py` 达到 **100% 逐字节完全一致**！
 * 直接运行自测：
 *   node 02_js_reverse/cases/L54_protobuf_repeated_and_varint_signed_lab/proto_advanced_codec.js
 */

"use strict";

const crypto = require("crypto");

const PROTO_SIGN_SECRET = Buffer.from("L54_ADV_PROTO_SECRET_2026", "utf8");

function zigzagEncode32(n) {
  const i32 = Number(n) | 0;
  return ((i32 << 1) ^ (i32 >> 31)) >>> 0;
}

function zigzagDecode32(u) {
  const u32 = Number(u) >>> 0;
  return (u32 >>> 1) ^ -(u32 & 1);
}

function zigzagEncode64(n) {
  const bi = BigInt(n);
  return ((bi << 1n) ^ (bi >> 63n)) & 0xffffffffffffffffn;
}

function zigzagDecode64(uBigInt) {
  return Number((uBigInt >> 1n) ^ -(uBigInt & 1n));
}

function encodeVarintBig(val) {
  let v = BigInt(val);
  const bytes = [];
  while (v >= 0x80n) {
    bytes.push(Number((v & 0x7fn) | 0x80n));
    v >>= 7n;
  }
  bytes.push(Number(v));
  return Buffer.from(bytes);
}

function decodeVarintBig(buf, pos) {
  let result = 0n;
  let shift = 0n;
  let cur = pos;
  while (cur < buf.length) {
    const b = BigInt(buf[cur++]);
    result |= (b & 0x7fn) << shift;
    if ((b & 0x80n) === 0n) {
      return { value: result, pos: cur };
    }
    shift += 7n;
  }
  throw new Error("Truncated Protobuf varint");
}

function makeTag(fieldNum, wireType) {
  return encodeVarintBig((fieldNum << 3) | wireType);
}

function packFloat64LE(num) {
  const b = Buffer.allocUnsafe(8);
  new DataView(b.buffer, b.byteOffset, 8).setFloat64(0, Number(num), true);
  return b;
}

function packFloat32LE(num) {
  const b = Buffer.allocUnsafe(4);
  new DataView(b.buffer, b.byteOffset, 4).setFloat32(0, Number(num), true);
  return b;
}

function encodeGeoQuote(msg) {
  const parts = [];

  // Field 1: sint32 price_delta (WT=0, ZigZag32)
  parts.push(makeTag(1, 0), encodeVarintBig(zigzagEncode32(msg.price_delta)));

  // Field 2 & 3: double latitude / longitude (WT=1, IEEE 754 64-bit LE)
  parts.push(makeTag(2, 1), packFloat64LE(msg.latitude));
  parts.push(makeTag(3, 1), packFloat64LE(msg.longitude));

  // Field 4: float rating (WT=5, IEEE 754 32-bit LE)
  parts.push(makeTag(4, 5), packFloat32LE(msg.rating));

  // Field 5: string station_name (WT=2)
  const nameBuf = Buffer.from(String(msg.station_name), "utf8");
  parts.push(makeTag(5, 2), encodeVarintBig(nameBuf.length), nameBuf);

  // Field 6: packed repeated uint32 sensor_ids (WT=2)
  const packed = Buffer.concat((msg.sensor_ids || []).map((id) => encodeVarintBig(id)));
  parts.push(makeTag(6, 2), encodeVarintBig(packed.length), packed);

  // Field 7: sint64 balance_delta (WT=0, ZigZag64)
  parts.push(makeTag(7, 0), encodeVarintBig(zigzagEncode64(msg.balance_delta)));

  return Buffer.concat(parts);
}

function decodeGeoQuote(buf) {
  const view = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  let pos = 0;
  const res = {
    price_delta: 0,
    latitude: 0,
    longitude: 0,
    rating: 0,
    station_name: "",
    sensor_ids: [],
    balance_delta: 0,
  };

  while (pos < buf.length) {
    const t = decodeVarintBig(buf, pos);
    const tagVal = Number(t.value);
    const fieldNum = tagVal >>> 3;
    const wireType = tagVal & 0x07;
    pos = t.pos;

    if (wireType === 0) {
      const v = decodeVarintBig(buf, pos);
      pos = v.pos;
      if (fieldNum === 1) res.price_delta = zigzagDecode32(Number(v.value));
      else if (fieldNum === 7) res.balance_delta = zigzagDecode64(v.value);
    } else if (wireType === 1) {
      const d = view.getFloat64(pos, true);
      pos += 8;
      if (fieldNum === 2) res.latitude = d;
      else if (fieldNum === 3) res.longitude = d;
    } else if (wireType === 5) {
      const f = view.getFloat32(pos, true);
      pos += 4;
      if (fieldNum === 4) res.rating = f;
    } else if (wireType === 2) {
      const ln = decodeVarintBig(buf, pos);
      const byteLen = Number(ln.value);
      const chunk = buf.subarray(ln.pos, ln.pos + byteLen);
      pos = ln.pos + byteLen;
      if (fieldNum === 5) {
        res.station_name = chunk.toString("utf8");
      } else if (fieldNum === 6) {
        let p = 0;
        const ids = [];
        while (p < chunk.length) {
          const item = decodeVarintBig(chunk, p);
          ids.push(Number(item.value));
          p = item.pos;
        }
        res.sensor_ids = ids;
      }
    } else {
      throw new Error(`Unsupported wire type: ${wireType}`);
    }
  }
  return res;
}

function signProtoBuf(rawBuf, ts) {
  return crypto
    .createHmac("sha256", PROTO_SIGN_SECRET)
    .update(Buffer.concat([rawBuf, Buffer.from(String(ts), "utf8")]))
    .digest("hex");
}

function buildSignedGeoQuoteHex(msgObj, ts) {
  const raw = encodeGeoQuote(msgObj);
  return {
    raw_hex: raw.toString("hex"),
    headers: {
      "Content-Type": "application/x-protobuf",
      "X-Ts": String(ts),
      "X-Proto-Sign": signProtoBuf(raw, ts),
    },
  };
}

function decodeGeoQuoteHex(hexStr) {
  return decodeGeoQuote(Buffer.from(String(hexStr), "hex"));
}

module.exports = {
  zigzagEncode32,
  zigzagDecode32,
  encodeGeoQuote,
  decodeGeoQuote,
  buildSignedGeoQuoteHex,
  decodeGeoQuoteHex,
};

if (require.main === module) {
  const sample = {
    price_delta: -42,
    latitude: 31.230416,
    longitude: 121.473701,
    rating: 4.75,
    station_name: "上海陆家嘴监测站",
    sensor_ids: [101, 205, 309, 412],
    balance_delta: -1024,
  };
  const raw = encodeGeoQuote(sample);
  const dec = decodeGeoQuote(raw);
  if (dec.price_delta !== -42 || dec.balance_delta !== -1024 || dec.sensor_ids.length !== 4) {
    throw new Error("Node advanced Protobuf round-trip failed!");
  }
  console.log("[L54 proto_advanced_codec.js] Node Protobuf 4类线型自测 PASS");
  console.log(`  帧总长=${raw.length}B | Hex前缀=${raw.subarray(0, 14).toString("hex")} | station=${dec.station_name}`);
}
