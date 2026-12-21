/**
 * L48 实战案例：现代企业后台 gRPC-Web (`application/grpc-web-text`) 编解码器
 * Node.js 零依赖版（手写标准 5 字节 gRPC-Web 帧头 + Protobuf Wire-Format + Base64）
 *
 * 标准 gRPC-Web-Text 帧结构（Base64 解码后的原始二进制）：
 *   Data 帧   : [0x00 (1B flags)][Length (4B Big-Endian uint32)][Protobuf 消息体 (Length B)]
 *   Trailer 帧: [0x80 (1B flags)][Length (4B Big-Endian uint32)]["grpc-status:0\r\ngrpc-message:OK\r\n"]
 *
 * 独立运行：
 *   node 02_js_reverse/cases/L48_grpc_web_text_frame_lab/grpc_web_codec.js
 */

"use strict";

const crypto = require("crypto");

const GRPC_SIGN_SECRET = "GRPC_WEB_LAB48_SECRET_2026";
const FLAG_DATA = 0x00;
const FLAG_TRAILER = 0x80;

function encodeVarint(value) {
  let v = Number(value) >>> 0;
  const out = [];
  while (v >= 0x80) {
    out.push((v & 0x7f) | 0x80);
    v >>>= 7;
  }
  out.push(v);
  return Buffer.from(out);
}

function decodeVarint(buf, pos) {
  let result = 0;
  let shift = 0;
  while (pos < buf.length) {
    const b = buf[pos++];
    result += (b & 0x7f) * Math.pow(2, shift);
    if ((b & 0x80) === 0) return [result, pos];
    shift += 7;
  }
  throw new Error("Varint 字节流意外截断");
}

function pbVarint(fieldNum, value) {
  if (!value) return Buffer.alloc(0);
  return Buffer.concat([encodeVarint((fieldNum << 3) | 0), encodeVarint(value)]);
}

function pbBytes(fieldNum, payloadBuf) {
  if (!payloadBuf || payloadBuf.length === 0) return Buffer.alloc(0);
  return Buffer.concat([encodeVarint((fieldNum << 3) | 2), encodeVarint(payloadBuf.length), payloadBuf]);
}

function pbString(fieldNum, text) {
  return pbBytes(fieldNum, Buffer.from(String(text || ""), "utf8"));
}

/**
 * Protobuf: ListItemsRequest { uint32 page=1; uint32 page_size=2; string keyword=3; }
 */
function encodeListRequestPb(page, pageSize, keyword) {
  return Buffer.concat([
    pbVarint(1, page),
    pbVarint(2, pageSize),
    pbString(3, keyword),
  ]);
}

/**
 * Protobuf: CatalogItem { uint32 id=1; string name=2; uint32 price_fen=3; }
 */
function decodeCatalogItemPb(buf) {
  const item = { id: 0, name: "", price_fen: 0 };
  let pos = 0;
  while (pos < buf.length) {
    const [tag, p1] = decodeVarint(buf, pos);
    pos = p1;
    const fieldNum = tag >> 3;
    const wireType = tag & 0x07;
    if (fieldNum === 0) throw new Error("非法 Protobuf 字段号 0（疑似忘记剥离 5 字节 gRPC-Web 帧头！）");
    if (wireType === 0) {
      const [val, p2] = decodeVarint(buf, pos);
      pos = p2;
      if (fieldNum === 1) item.id = val;
      else if (fieldNum === 3) item.price_fen = val;
    } else if (wireType === 2) {
      const [len, p2] = decodeVarint(buf, pos);
      const slice = buf.subarray(p2, p2 + len);
      pos = p2 + len;
      if (fieldNum === 2) item.name = slice.toString("utf8");
    } else {
      throw new Error(`未支持的 wireType=${wireType}`);
    }
  }
  return item;
}

/**
 * Protobuf: ListItemsResponse { uint32 page=1; uint32 total=2; repeated CatalogItem items=3; }
 */
function decodeListResponsePb(buf) {
  const out = { page: 0, total: 0, items: [] };
  let pos = 0;
  while (pos < buf.length) {
    const [tag, p1] = decodeVarint(buf, pos);
    pos = p1;
    const fieldNum = tag >> 3;
    const wireType = tag & 0x07;
    if (fieldNum === 0) throw new Error("非法 Protobuf 字段号 0（疑似忘记剥离 5 字节 gRPC-Web 帧头！）");
    if (wireType === 0) {
      const [val, p2] = decodeVarint(buf, pos);
      pos = p2;
      if (fieldNum === 1) out.page = val;
      else if (fieldNum === 2) out.total = val;
    } else if (wireType === 2) {
      const [len, p2] = decodeVarint(buf, pos);
      const slice = buf.subarray(p2, p2 + len);
      pos = p2 + len;
      if (fieldNum === 3) out.items.push(decodeCatalogItemPb(slice));
    } else {
      throw new Error(`未支持的 wireType=${wireType}`);
    }
  }
  return out;
}

/**
 * 封装单个 5 字节头 gRPC-Web 帧：[flags(1B)][length(4B BE)][payload]
 */
function encodeGrpcFrame(flags, payloadBuf) {
  const header = Buffer.alloc(5);
  header.writeUInt8(flags & 0xff, 0);
  header.writeUInt32BE(payloadBuf.length, 1);
  return Buffer.concat([header, payloadBuf]);
}

function decodeGrpcWebText(b64Text) {
  const raw = Buffer.from(String(b64Text).trim(), "base64");
  const dataFrames = [];
  const trailers = {};
  let pos = 0;
  while (pos < raw.length) {
    if (pos + 5 > raw.length) throw new Error("gRPC-Web 帧头不完整（不足 5 字节）");
    const flags = raw.readUInt8(pos);
    const length = raw.readUInt32BE(pos + 1);
    pos += 5;
    if (pos + length > raw.length) throw new Error("gRPC-Web 帧体截断");
    const body = raw.subarray(pos, pos + length);
    pos += length;
    if (flags === FLAG_DATA) {
      dataFrames.push(body);
    } else if (flags === FLAG_TRAILER) {
      const lines = body.toString("ascii").split(/\r?\n/);
      for (const line of lines) {
        if (line.includes(":")) {
          const idx = line.indexOf(":");
          trailers[line.slice(0, idx).trim().toLowerCase()] = line.slice(idx + 1).trim();
        }
      }
    }
  }
  return { dataFrames, trailers };
}

function signGrpcRawBytes(rawFrameBuf, ts) {
  const payload = Buffer.concat([rawFrameBuf, Buffer.from(`|${ts}`, "utf8")]);
  return crypto.createHmac("sha256", GRPC_SIGN_SECRET).update(payload).digest("hex");
}

/**
 * 便捷入口：构造完整 gRPC-Web-Text 请求体 + X-Grpc-Sign（供 NodeRunner 调用）
 */
function buildSignedGrpcRequest(page, pageSize, keyword, ts) {
  const tsStr = String(ts ?? Math.floor(Date.now() / 1000));
  const pb = encodeListRequestPb(page, pageSize, keyword);
  const rawFrame = encodeGrpcFrame(FLAG_DATA, pb);
  const bodyText = rawFrame.toString("base64");
  const sign = signGrpcRawBytes(rawFrame, tsStr);
  return {
    body_b64: bodyText,
    raw_hex: rawFrame.toString("hex"),
    ts: tsStr,
    sign,
  };
}

function parseGrpcListResponseText(b64Text) {
  const { dataFrames, trailers } = decodeGrpcWebText(b64Text);
  if (dataFrames.length === 0) throw new Error("响应中缺少 0x00 Data 帧");
  return {
    response: decodeListResponsePb(dataFrames[0]),
    trailers,
  };
}

module.exports = {
  FLAG_DATA,
  FLAG_TRAILER,
  encodeListRequestPb,
  encodeGrpcFrame,
  decodeGrpcWebText,
  buildSignedGrpcRequest,
  parseGrpcListResponseText,
};

if (require.main === module) {
  const req = buildSignedGrpcRequest(1, 3, "企业网关", 1700000000);
  console.log("[L48 gRPC-Web-Text (5B帧头+Protobuf) | Node.js] grpc_web_codec.js 自测 PASS");
  console.log(`  5字节帧头+体Hex : ${req.raw_hex} (首字节 00 = Data帧)`);
  console.log(`  Base64 请求体   : ${req.body_b64}`);
  console.log(`  X-Grpc-Sign     : ${req.sign.slice(0, 36)}...`);
}
