/**
 * ============================================================================
 * L45 实战核心（Node.js DataView 版）：自定义二进制流协议封包 + AES-128-CBC + CRC32
 * ============================================================================
 *
 * 模拟行情/游戏/物联网 WebSocket 私有二进制帧（大端序 Network Byte Order）：
 *   [2B Magic 0xAB 0xCD][1B Version 0x01][1B MsgType][4B Seq uint32][4B BodyLen uint32]
 *   [NB AES-128-CBC Payload]
 *   [4B CRC32 uint32 over header+payload]
 *
 * 刻意使用浏览器原生 `DataView`（`littleEndian = false` 大端序）与标准表驱动无符号 CRC32 (`>>> 0`)，
 * 与 Python `struct.pack(">HBBII")` + `zlib.crc32(...) & 0xFFFFFFFF` 达到 100% 逐字节一致！
 *
 * 直接运行自测：
 *   node 02_js_reverse/cases/L45_crc32_xor_custom_binary_frame_lab/binary_frame.js
 */

"use strict";

const crypto = require("crypto");

const FRAME_MAGIC = 0xabcd;
const FRAME_VERSION = 0x01;
const HEADER_LEN = 12;
const TRAILER_LEN = 4;

const FRAME_AES_KEY = Buffer.from("L45_FRAME_KEY_26", "utf8"); // 16B
const FRAME_AES_IV = Buffer.from("L45_FRAME_IV__26", "utf8"); // 16B

// 预计算 IEEE 802.3 标准 CRC32 查找表（多项式 0xEDB88320，与 Python zlib.crc32 完全一致）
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

function crc32Unsigned(u8) {
  let crc = 0xffffffff;
  for (let i = 0; i < u8.length; i += 1) {
    crc = CRC32_TABLE[(crc ^ u8[i]) & 0xff] ^ (crc >>> 8);
  }
  return (crc ^ 0xffffffff) >>> 0;
}

function aesEncryptPayload(obj) {
  const cipher = crypto.createCipheriv("aes-128-cbc", FRAME_AES_KEY, FRAME_AES_IV);
  return Buffer.concat([cipher.update(JSON.stringify(obj), "utf8"), cipher.final()]);
}

function aesDecryptPayload(buf) {
  const decipher = crypto.createDecipheriv("aes-128-cbc", FRAME_AES_KEY, FRAME_AES_IV);
  const plain = Buffer.concat([decipher.update(buf), decipher.final()]).toString("utf8");
  return JSON.parse(plain);
}

/** 使用浏览器标准 DataView (大端序 false) 封装完整二进制帧 */
function packBinaryFrame(msgType, seq, payloadObj) {
  const bodyBuf = aesEncryptPayload(payloadObj);
  const totalLen = HEADER_LEN + bodyBuf.length + TRAILER_LEN;
  const frame = new Uint8Array(totalLen);
  const view = new DataView(frame.buffer);

  // 12 字节定长帧头（大端序：第 3 参数为 false）
  view.setUint16(0, FRAME_MAGIC, false);
  view.setUint8(2, FRAME_VERSION);
  view.setUint8(3, Number(msgType) & 0xff);
  view.setUint32(4, Number(seq) >>> 0, false);
  view.setUint32(8, bodyBuf.length >>> 0, false);

  // 拷贝加密载荷
  frame.set(bodyBuf, HEADER_LEN);

  // 对 Header + Payload 计算无符号 CRC32 并写入尾部 4 字节（大端序）
  const crc = crc32Unsigned(frame.subarray(0, HEADER_LEN + bodyBuf.length));
  view.setUint32(HEADER_LEN + bodyBuf.length, crc, false);

  return Buffer.from(frame);
}

/** 使用 DataView 解包并严格校验 Magic / Version / BodyLen / CRC32 */
function unpackBinaryFrame(rawBuf) {
  const frame = new Uint8Array(rawBuf.buffer, rawBuf.byteOffset, rawBuf.byteLength);
  if (frame.length < HEADER_LEN + TRAILER_LEN) {
    throw new Error("Frame shorter than minimum 16 bytes");
  }
  const view = new DataView(frame.buffer, frame.byteOffset, frame.byteLength);
  const magic = view.getUint16(0, false);
  const version = view.getUint8(2);
  const msgType = view.getUint8(3);
  const seq = view.getUint32(4, false);
  const bodyLen = view.getUint32(8, false);

  if (magic !== FRAME_MAGIC) {
    throw new Error(`Invalid frame magic: 0x${magic.toString(16)}`);
  }
  if (version !== FRAME_VERSION) {
    throw new Error(`Unsupported version: ${version}`);
  }
  if (frame.length !== HEADER_LEN + bodyLen + TRAILER_LEN) {
    throw new Error(`Length mismatch: expected ${HEADER_LEN + bodyLen + TRAILER_LEN}, got ${frame.length}`);
  }

  const expectedCrc = crc32Unsigned(frame.subarray(0, HEADER_LEN + bodyLen));
  const gotCrc = view.getUint32(HEADER_LEN + bodyLen, false);
  if (expectedCrc !== gotCrc) {
    throw new Error(
      `CRC32 mismatch: expected 0x${expectedCrc.toString(16)}, got 0x${gotCrc.toString(16)}`
    );
  }

  const bodySlice = Buffer.from(frame.subarray(HEADER_LEN, HEADER_LEN + bodyLen));
  return {
    magic,
    version,
    msgType,
    seq,
    bodyLen,
    crc32: gotCrc,
    payload: aesDecryptPayload(bodySlice),
  };
}

/** 供 Python NodeRunner 桥接调用的 Hex 封装/解包接口 */
function packFrameHex(msgType, seq, payloadObj) {
  const buf = packBinaryFrame(msgType, seq, payloadObj);
  return {
    frame_hex: buf.toString("hex"),
    frame_len: buf.length,
    header_hex: buf.subarray(0, HEADER_LEN).toString("hex"),
    crc32_hex: buf.subarray(buf.length - TRAILER_LEN).toString("hex"),
  };
}

function unpackFrameHex(frameHex) {
  return unpackBinaryFrame(Buffer.from(String(frameHex), "hex"));
}

module.exports = {
  FRAME_MAGIC,
  FRAME_VERSION,
  crc32Unsigned,
  packBinaryFrame,
  unpackBinaryFrame,
  packFrameHex,
  unpackFrameHex,
};

if (require.main === module) {
  const packed = packFrameHex(1, 1001, { symbol: "BTC-USDT", channel: "ticks" });
  const unpacked = unpackFrameHex(packed.frame_hex);
  if (unpacked.seq !== 1001 || unpacked.payload.symbol !== "BTC-USDT") {
    throw new Error("Node binary frame round-trip failed!");
  }
  console.log("[L45 binary_frame.js] DataView 大端封包 + AES-CBC + CRC32 自测 PASS");
  console.log(
    `  header=${packed.header_hex} | total=${packed.frame_len}B | crc32=0x${packed.crc32_hex} | symbol=${unpacked.payload.symbol}`
  );
}
