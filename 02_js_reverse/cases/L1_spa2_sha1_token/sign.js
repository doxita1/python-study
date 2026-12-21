/**
 * L1 实战案例（spa2.scrape.center）：动态 token 签名还原（Node.js 零依赖版）
 *
 * 目标站点：https://spa2.scrape.center/
 * 原始位置：/js/chunk-4136500c.*.js -> 模块 "7d92"（列表/详情 token）与 "3e22"（详情加密 key）
 *
 * 算法公式（列表页）：
 *   1. 取秒级 Unix 时间戳 ts = Math.round(Date.now() / 1000).toString()
 *   2. 将 ["/api/movie", offset, ts] 用英文逗号拼接 -> raw = "/api/movie,0,1700000000"
 *   3. 计算 SHA1 十六进制小写摘要 -> sha1Hex
 *   4. 将 "sha1Hex,ts" 做 UTF-8 -> Base64 编码 -> token
 *
 * 独立运行：
 *   node 02_js_reverse/cases/L1_spa2_sha1_token/sign.js
 *   node 02_js_reverse/cases/L1_spa2_sha1_token/sign.js /api/movie 0 1700000000 --json
 */

"use strict";

const crypto = require("crypto");

const DETAIL_KEY_SALT = "ef34#teuq0btua#(-57w1q5o5--j@98xygimlyfxs*-!i-0-mb";

/**
 * 还原 spa2 模块 "7d92" 的核心签名函数
 * @param {string} apiPath 接口路径，例如 "/api/movie"
 * @param {number|string|undefined} offset 翻页偏移量（列表页必传，详情页不传）
 * @param {number|string|undefined} timestamp 可选秒级时间戳（用于固定样本验算）
 * @returns {{ token: string, timestamp: string, sha1: string, raw: string }}
 */
function generateToken(apiPath = "/api/movie", offset = 0, timestamp = undefined) {
  const ts =
    timestamp !== undefined && timestamp !== null && timestamp !== ""
      ? String(timestamp)
      : String(Math.round(Date.now() / 1000));

  const parts = [String(apiPath)];
  if (offset !== undefined && offset !== null && offset !== "") {
    parts.push(String(offset));
  }
  parts.push(ts);

  const raw = parts.join(",");
  const sha1 = crypto.createHash("sha1").update(raw, "utf8").digest("hex");
  const token = Buffer.from(`${sha1},${ts}`, "utf8").toString("base64");

  return { token, timestamp: ts, sha1, raw };
}

/**
 * 还原 spa2 模块 "3e22" 的详情页加密 ID（路由参数 key）
 * @param {number|string} movieId 电影数字 ID，例如 1
 * @returns {string} Base64 编码后的详情页 key
 */
function encodeDetailKey(movieId) {
  return Buffer.from(`${DETAIL_KEY_SALT}${movieId}`, "utf8").toString("base64");
}

module.exports = { generateToken, encodeDetailKey };

if (require.main === module) {
  const args = process.argv.slice(2);
  const jsonMode = args.includes("--json");
  const positional = args.filter((a) => a !== "--json");

  const apiPath = positional[0] || "/api/movie";
  const offset = positional[1] !== undefined ? positional[1] : 0;
  const ts = positional[2];

  const result = generateToken(apiPath, offset, ts);
  const sampleDetailKey = encodeDetailKey(1);

  if (jsonMode) {
    process.stdout.write(
      JSON.stringify({
        ...result,
        sample_detail_key: sampleDetailKey,
      }) + "\n"
    );
  } else {
    console.log("[L1 spa2 | Node.js] SHA1 + Base64 动态 Token 还原验证");
    console.log(`  签名原文 : ${result.raw}`);
    console.log(`  SHA1摘要 : ${result.sha1}`);
    console.log(`  最终Token: ${result.token}`);
    console.log(`  详情ID=1 : ${sampleDetailKey.slice(0, 28)}... (len=${sampleDetailKey.length})`);
  }
}
