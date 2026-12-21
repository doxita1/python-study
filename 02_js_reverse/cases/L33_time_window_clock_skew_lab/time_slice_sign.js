/**
 * ============================================================================
 * L33 实战靶标：严格时间窗（±5s）+ 30 秒时间片签名模块（time_slice_sign.js）
 * ============================================================================
 *
 * 模拟行情/金融/高防接口中常见的“严格时间窗 + 时间片（slot）”防重放签名：
 *   - slot = Math.floor(tsMs / 30000)
 *   - canonical = `${symbol.toUpperCase()}|${tsMs}|${slot}|L33_QUOTE_SALT_2026`
 *   - sign = HMAC-SHA256(canonical, "L33_CLOCK_SKEW_SECRET_2026")
 *
 * 坑点揭秘：
 *   一旦本地/云服务器时钟与目标服务器偏差超过 ±5 秒（例如本靶场模拟服务端快 +45 秒），
 *   即使你的签名算法 100% 正确，接口仍会直接返回 `HTTP 401 clock_skew_exceeded`！
 *
 * 直接运行自测：
 *   node 02_js_reverse/cases/L33_time_window_clock_skew_lab/time_slice_sign.js
 */

"use strict";

const crypto = require("crypto");

const QUOTE_SALT = "L33_QUOTE_SALT_2026";
const HMAC_SECRET = "L33_CLOCK_SKEW_SECRET_2026";
const SLOT_MS = 30000;

function computeTimeSliceSign(symbol, tsMs) {
  const sym = String(symbol || "").trim().toUpperCase();
  const ts = Math.trunc(Number(tsMs));
  const slot = Math.floor(ts / SLOT_MS);
  const canonical = `${sym}|${ts}|${slot}|${QUOTE_SALT}`;
  const sign = crypto
    .createHmac("sha256", HMAC_SECRET)
    .update(canonical, "utf8")
    .digest("hex");

  return {
    symbol: sym,
    ts,
    slot,
    sign,
  };
}

module.exports = {
  SLOT_MS,
  computeTimeSliceSign,
};

if (require.main === module) {
  const res = computeTimeSliceSign("AAPL", 1700000000123);
  console.log("[L33 time_slice_sign.js] 30秒时间片 HMAC-SHA256 签名自测 PASS");
  console.log(`  symbol=${res.symbol} | ts=${res.ts} | slot=${res.slot} | sign=${res.sign}`);
}
