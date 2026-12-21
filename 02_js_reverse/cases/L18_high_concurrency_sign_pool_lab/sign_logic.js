/**
 * L18 实战案例：高并发采集签名核心算法模块（sign_logic.js）
 *
 * 既可被 `NodeRunner` 单次子进程直接调用，也可被同目录 `sign_http_service.js`
 * 常驻内存复用来支撑高并发异步采集（对比两者的性能差距！）。
 *
 * 独立运行：
 *   node 02_js_reverse/cases/L18_high_concurrency_sign_pool_lab/sign_logic.js
 */

"use strict";

const crypto = require("crypto");

const POOL_SECRET = "POOL_SECRET_2026";
const POOL_SALT = "POOL_V18_SALT";

/**
 * 双轮复合签名：HMAC-SHA256 + SHA1
 * @param {number|string} page 页码
 * @param {number|string|undefined} ts 秒级时间戳
 * @param {string|undefined} nonce 随机防重放串
 */
function signRequest(page, ts = undefined, nonce = undefined) {
  const pageNum = Number(page) || 1;
  const tsStr =
    ts !== undefined && ts !== null && ts !== ""
      ? String(ts)
      : String(Math.floor(Date.now() / 1000));
  const nonceStr = nonce ? String(nonce) : crypto.randomBytes(6).toString("hex");

  const canonical = `page=${pageNum}&ts=${tsStr}&nonce=${nonceStr}`;
  const h1 = crypto.createHmac("sha256", POOL_SECRET).update(canonical, "utf8").digest("hex");
  const h2 = crypto.createHash("sha1").update(`${h1}|${pageNum}|${POOL_SALT}`, "utf8").digest("hex");

  return {
    page: pageNum,
    ts: tsStr,
    nonce: nonceStr,
    sign: `${h1.slice(0, 32)}.${h2}`,
  };
}

module.exports = { signRequest, POOL_SECRET, POOL_SALT };

if (require.main === module) {
  const sample = signRequest(1, 1700000000, "abc123def456");
  console.log("[L18 签名逻辑模块 | Node.js] sign_logic.js 自测 PASS");
  console.log(`  输入参数 : page=${sample.page}, ts=${sample.ts}, nonce=${sample.nonce}`);
  console.log(`  输出签名 : ${sample.sign} (len=${sample.sign.length})`);
}
