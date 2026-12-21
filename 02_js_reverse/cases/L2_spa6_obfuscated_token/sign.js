/**
 * L2 实战案例（spa6.scrape.center）：混淆 JS Token 逆向还原（Node.js 零依赖版）
 *
 * 目标站点：https://spa6.scrape.center/
 * 原始混淆位置：
 *   - 调用点：/js/chunk-19c920f8.*.js -> onFetchData
 *     _0x263439 = Object(_0x2fa7bd['a'])(this['$store']['state']['url']['index'])
 *     【关键差异！】对比 spa2，spa6 调用时只传了 "/api/movie"，没有传 offset！
 *   - 加密实现：/js/chunk-4dec7ef0.*.js -> 模块 '7d92'
 *     _0x5da681 = Math['round'](new Date()['getTime']() / 0x3e8)['toString']()  // 0x3e8 === 1000
 *     _0xf7c3c7 = _0x189cbb['SHA1'](_0x31a891['join'](','))['toString'](_0x189cbb['enc']['Hex'])
 *     _0x104b5b = _0x358b1f['encode']([_0xf7c3c7, _0x5da681]['join'](','))
 *
 * 独立运行：
 *   node 02_js_reverse/cases/L2_spa6_obfuscated_token/sign.js
 *   node 02_js_reverse/cases/L2_spa6_obfuscated_token/sign.js /api/movie 1700000000 --json
 */

"use strict";

const crypto = require("crypto");

/**
 * 还原 spa6 模块 '7d92'（去混淆后的清晰版本）
 * 注意：spa6 列表页只传入 apiPath（例如 "/api/movie"），不传 offset！
 * @param {string} apiPath 接口路径，例如 "/api/movie"
 * @param {number|string|undefined} timestamp 可选秒级时间戳
 * @returns {{ token: string, timestamp: string, sha1: string, raw: string }}
 */
function generateSpa6Token(apiPath = "/api/movie", timestamp = undefined) {
  // 混淆原文: Math['round'](new Date()['getTime']() / 0x3e8)['toString']()
  // 还原理解: 0x3e8 是十六进制的 1000，等价于取秒级时间戳字符串
  const ts =
    timestamp !== undefined && timestamp !== null && timestamp !== ""
      ? String(timestamp)
      : String(Math.round(Date.now() / 1000));

  // 混淆原文: _0x31a891['push'](_0x5da681); _0x31a891['join'](',')
  const raw = [String(apiPath), ts].join(",");

  // 混淆原文: _0x189cbb['SHA1'](raw)['toString'](_0x189cbb['enc']['Hex'])
  const sha1 = crypto.createHash("sha1").update(raw, "utf8").digest("hex");

  // 混淆原文: _0x358b1f['encode']([_0xf7c3c7, _0x5da681]['join'](','))
  const token = Buffer.from(`${sha1},${ts}`, "utf8").toString("base64");

  return { token, timestamp: ts, sha1, raw };
}

module.exports = { generateSpa6Token };

if (require.main === module) {
  const args = process.argv.slice(2);
  const jsonMode = args.includes("--json");
  const positional = args.filter((a) => a !== "--json");

  const apiPath = positional[0] || "/api/movie";
  const ts = positional[1];

  const result = generateSpa6Token(apiPath, ts);

  if (jsonMode) {
    process.stdout.write(JSON.stringify(result) + "\n");
  } else {
    console.log("[L2 spa6 | Node.js] 混淆 JS 去壳还原 Token 验证");
    console.log(`  关键提示 : 0x3e8 = ${0x3e8}，且调用点不传 offset 参数`);
    console.log(`  签名原文 : ${result.raw}`);
    console.log(`  最终Token: ${result.token}`);
  }
}
