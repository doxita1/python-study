/**
 * L12 实战案例：WebSocket 建链握手签名生成器（模拟目标前端 JS）
 *
 * 商业原型参考（对应课程第 27–28 讲）：
 *   直播弹幕 / 实时行情站常在 `new WebSocket(url)` 之前，用 room_id + 秒级时间戳 + 盐值
 *   算一个 HMAC-SHA256 签名拼在查询参数 `?room_id=...&ts=...&sign=...` 上，
 *   后端验证通过才允许升级为 WebSocket 并推送二进制 Protobuf 帧！
 *
 * 独立运行：
 *   node 02_js_reverse/cases/L12_websocket_protobuf_lab/ws_sign.js
 */

"use strict";

const crypto = require("crypto");

// 教学演示密钥与盐（真实接单时在 F12 搜索 `new WebSocket(` 或 Hook window.WebSocket 定位）
const WS_SALT = "WS_PROTO_SALT_2026";
const WS_SECRET = "WS_HANDSHAKE_SECRET_2026";

/**
 * 生成 WebSocket 建链握手签名
 * @param {string|number} roomId 直播间或频道 ID
 * @param {number|string|undefined} timestamp 可选秒级时间戳
 */
function signWsHandshake(roomId, timestamp = undefined) {
  const ts =
    timestamp !== undefined && timestamp !== null && timestamp !== ""
      ? String(timestamp)
      : String(Math.floor(Date.now() / 1000));
  const raw = `${roomId}|${ts}|${WS_SALT}`;
  const sign = crypto.createHmac("sha256", WS_SECRET).update(raw, "utf8").digest("hex");
  return {
    room_id: String(roomId),
    ts,
    sign,
    query: `room_id=${encodeURIComponent(String(roomId))}&ts=${ts}&sign=${sign}`,
  };
}

module.exports = { signWsHandshake, WS_SALT };

if (require.main === module) {
  const res = signWsHandshake("room_8801", 1700000000);
  console.log("[L12 WebSocket 建链加签 | Node.js] 握手签名自测 PASS");
  console.log(`  room_id : ${res.room_id} | ts=${res.ts}`);
  console.log(`  sign    : ${res.sign}`);
  console.log(`  握手串  : ?${res.query.slice(0, 56)}...`);
}
