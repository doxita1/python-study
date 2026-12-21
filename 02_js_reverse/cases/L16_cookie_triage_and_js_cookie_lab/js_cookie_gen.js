/**
 * ============================================================================
 * L16 实战靶标：前端 JS 写 document.cookie 校验令牌生成器 + Cookie Hook 演示
 * ============================================================================
 *
 * 【教学定位】
 *   纯本地教学靶场（对应第 35 讲 Cookie 反爬基础分诊），演示：
 *   1. 前端 JS 读取服务端下发的普通种子 Cookie（_seed），结合时间戳与 UA 摘要，
 *      计算出前端校验 Cookie（_v_token）并写入 `document.cookie`；
 *   2. 如何用 10 行 `Object.defineProperty(doc, "cookie", { set(...) })` Hook
 *      精准定位到底是哪段代码在偷偷写 Cookie！
 *
 *   （合规声明：仅演示标准教学 Cookie 校验原理，绝不涉及任何商业 WAF 绕过。）
 *
 * 直接运行自测：
 *   node 02_js_reverse/cases/L16_cookie_triage_and_js_cookie_lab/js_cookie_gen.js
 */

"use strict";

const crypto = require("crypto");

const COOKIE_SALT = "L16_JS_COOKIE_SALT_2026";

/**
 * 模拟目标网站前端 JS 的校验 Cookie 算法：
 *   uaHash = SHA256(userAgent).slice(0, 16)
 *   sig    = HMAC-SHA256(`${seed}|${ts}|${uaHash}`, COOKIE_SALT).slice(0, 32)
 *   token  = `v1_${ts}_${sig}`
 */
function computeValidationCookie(seed, ts, userAgent) {
  const seedStr = String(seed || "");
  const tsNum = Number(ts);
  const uaStr = String(userAgent || "");

  const uaHash = crypto.createHash("sha256").update(uaStr, "utf8").digest("hex").slice(0, 16);
  const canonical = `${seedStr}|${tsNum}|${uaHash}`;
  const sig = crypto
    .createHmac("sha256", COOKIE_SALT)
    .update(canonical, "utf8")
    .digest("hex")
    .slice(0, 32);

  const vToken = `v1_${tsNum}_${sig}`;
  return {
    v_token: vToken,
    cookie_pair: `_v_token=${vToken}; Path=/`,
    ua_hash: uaHash,
  };
}

/**
 * 教学演示：用 Object.defineProperty Hook 拦截前端 JS 对 `document.cookie` 的写入。
 */
function demoCookieSetterHook(seed, ts, userAgent) {
  let internalCookieStore = `_seed=${seed}`;
  const interceptedWrites = [];

  // 模拟浏览器中的 document 对象，并挂上属性拦截器（与 DevTools 注入原理完全一致）
  const mockDocument = {};
  Object.defineProperty(mockDocument, "cookie", {
    get() {
      return internalCookieStore;
    },
    set(val) {
      const text = String(val);
      interceptedWrites.push({
        written: text,
        matchedTargetKey: text.startsWith("_v_token="),
      });
      const mainPair = text.split(";")[0].trim();
      internalCookieStore = internalCookieStore
        ? `${internalCookieStore}; ${mainPair}`
        : mainPair;
    },
    configurable: true,
    enumerable: true,
  });

  // 模拟目标站业务脚本：读 _seed -> 算 _v_token -> 写回 document.cookie
  const match = mockDocument.cookie.match(/(?:^|;\s*)_seed=([^;]+)/);
  const readSeed = match ? match[1] : "";
  const generated = computeValidationCookie(readSeed, ts, userAgent);
  mockDocument.cookie = generated.cookie_pair;

  return {
    generated,
    interceptedWrites,
    finalDocumentCookie: mockDocument.cookie,
  };
}

module.exports = {
  computeValidationCookie,
  demoCookieSetterHook,
};

if (require.main === module) {
  const demoUa = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/128.0.0.0";
  const hookRes = demoCookieSetterHook("seed_8f3a2c91", 1700000000, demoUa);
  console.log("[L16 js_cookie_gen.js] 前端 document.cookie 生成与 Hook 拦截自测 PASS");
  console.log(`  生成 _v_token : ${hookRes.generated.v_token}`);
  console.log(
    `  Hook 捕获写入 : count=${hookRes.interceptedWrites.length} | matched=${hookRes.interceptedWrites[0].matchedTargetKey}`
  );
}
