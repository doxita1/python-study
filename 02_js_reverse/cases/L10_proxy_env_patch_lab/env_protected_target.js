/**
 * ============================================================================
 * L10 实战靶标：带 7 项浏览器环境与原型链静默检测的签名模块（env_protected_target.js）
 * ============================================================================
 *
 * 【教学目的】
 *   模拟真实网站前端签名脚本在 Node.js 环境下最经典的“暗坑”：
 *   遇到缺失属性或粗糙的 `{}` 假对象时，它【不会报错崩溃】，而是悄悄往内部状态位里记错，
 *   最终返回一个看起来格式完全一样的“投毒假签名”（fake_...），只有发到后端才吃 403！
 *
 * 【内置 7 项环境与原型链检查】
 *   1. 全局一致性      : window === globalThis 且 window.self === window
 *   2. Cookie 读写     : document.cookie 含合法 sid 且支持写入后立即读回
 *   3. Navigator 指纹  : navigator.userAgent 含 Mozilla/5.0 & Chrome/，且 navigator.webdriver === false
 *   4. Location 校验   : location.hostname === "shop.lab.local" 且 location.href 以 https://shop.lab.local/ 开头
 *   5. toStringTag     : Object.prototype.toString.call(navigator) === "[object Navigator]"
 *   6. Document 原型链 : typeof Document === "function" 且 document instanceof Document 且原型一致
 *   7. Native 函数伪装 : Function.prototype.toString.call(document.getElementById) 包含 "[native code]"
 *
 * 直接在裸 Node 下运行会触发所有失败项并静默吐出 fake_... 签名：
 *   node 02_js_reverse/cases/L10_proxy_env_patch_lab/env_protected_target.js
 */

"use strict";

const crypto = require("crypto");

const EXPECTED_HOST = "shop.lab.local";
const EXPECTED_SID = "demo_session_2026";
const LAB_SECRET = "L10_ENV_SECRET_2026";

function sha256Hex(text) {
  return crypto.createHash("sha256").update(String(text), "utf8").digest("hex");
}

/**
 * 静默执行 7 项浏览器环境与原型链检测。
 * 注意：故意不使用短路跳过后续读取，确保 Proxy 探针能够完整记录所有依赖项。
 */
function inspectRuntimeEnvironment() {
  let failMask = 0;
  let extractedSid = "";
  let hostSeen = "";
  let navTag = "";

  // 检查 1：window === globalThis 且 window.self === window
  try {
    const hasWindow = typeof window !== "undefined" && window !== null;
    const selfRef = hasWindow ? window.self : undefined;
    if (!hasWindow || window !== globalThis || selfRef !== window) {
      failMask |= 1 << 0;
    }
  } catch (_) {
    failMask |= 1 << 0;
  }

  // 检查 2：document.cookie 含合法会话标识且可写可读回
  try {
    const hasDoc = typeof document !== "undefined" && document !== null;
    const cookieBefore = hasDoc ? document.cookie : undefined;
    if (typeof cookieBefore === "string") {
      const m = cookieBefore.match(/(?:^|;\s*)sid=([^;]+)/);
      if (m) extractedSid = m[1];
    }
    if (hasDoc) {
      document.cookie = "_env_probe=ok";
    }
    const cookieAfter = hasDoc ? document.cookie : undefined;
    const writableOk =
      typeof cookieAfter === "string" && cookieAfter.includes("_env_probe=ok");
    if (extractedSid !== EXPECTED_SID || !writableOk) {
      failMask |= 1 << 1;
    }
  } catch (_) {
    failMask |= 1 << 1;
  }

  // 检查 3：navigator.userAgent 与 navigator.webdriver === false
  try {
    const hasNav = typeof navigator !== "undefined" && navigator !== null;
    const ua = hasNav ? navigator.userAgent : undefined;
    const wd = hasNav ? navigator.webdriver : undefined;
    const uaOk =
      typeof ua === "string" && ua.includes("Mozilla/5.0") && ua.includes("Chrome/");
    const wdOk = wd === false;
    if (!uaOk || !wdOk) {
      failMask |= 1 << 2;
    }
  } catch (_) {
    failMask |= 1 << 2;
  }

  // 检查 4：location.href 与 location.hostname 一致性
  try {
    const hasLoc = typeof location !== "undefined" && location !== null;
    const href = hasLoc ? location.href : undefined;
    const hostname = hasLoc ? location.hostname : undefined;
    hostSeen = typeof hostname === "string" ? hostname : "";
    const locOk =
      hostname === EXPECTED_HOST &&
      typeof href === "string" &&
      href.startsWith(`https://${EXPECTED_HOST}/`);
    if (!locOk) {
      failMask |= 1 << 3;
    }
  } catch (_) {
    failMask |= 1 << 3;
  }

  // 检查 5：Object.prototype.toString.call(navigator) === "[object Navigator]"
  try {
    const hasNav = typeof navigator !== "undefined" && navigator !== null;
    navTag = hasNav ? Object.prototype.toString.call(navigator) : "";
    if (navTag !== "[object Navigator]") {
      failMask |= 1 << 4;
    }
  } catch (_) {
    failMask |= 1 << 4;
  }

  // 检查 6：Document 构造函数与 document 原型链 instanceof 校验
  try {
    const hasDoc = typeof document !== "undefined" && document !== null;
    const proto = hasDoc ? Object.getPrototypeOf(document) : null;
    const hasCtor = typeof Document === "function";
    const protoOk =
      hasDoc &&
      hasCtor &&
      document instanceof Document &&
      proto === Document.prototype;
    if (!protoOk) {
      failMask |= 1 << 5;
    }
  } catch (_) {
    failMask |= 1 << 5;
  }

  // 检查 7：document.getElementById 必须是函数且 toString 包含 "[native code]"
  try {
    const hasDoc = typeof document !== "undefined" && document !== null;
    const fn = hasDoc ? document.getElementById : undefined;
    const fnStr =
      typeof fn === "function" ? Function.prototype.toString.call(fn) : "";
    const nativeOk =
      typeof fn === "function" && fnStr.includes("[native code]");
    if (!nativeOk) {
      failMask |= 1 << 6;
    }
  } catch (_) {
    failMask |= 1 << 6;
  }

  return {
    failMask,
    hostSeen,
    extractedSid,
    navTag,
  };
}

/**
 * 业务签名入口：
 *   - 环境全部通过 -> 返回真实签名 `real_<32位Hex>`
 *   - 任意一项失败 -> 不抛异常，静默返回投毒假签名 `fake_<32位Hex>`
 */
function signRequest(page, ts) {
  const pageNum = Number(page);
  const tsNum = Number(ts);
  const env = inspectRuntimeEnvironment();

  if (env.failMask !== 0) {
    const poisoned = sha256Hex(`poison|${pageNum}|${tsNum}|${env.failMask}`).slice(0, 32);
    return {
      token: `fake_${poisoned}`,
      page: pageNum,
      ts: tsNum,
      envOk: false,
      failedChecksCount: env.failMask.toString(2).split("1").length - 1,
    };
  }

  const canonical = `${env.hostSeen}|page=${pageNum}|ts=${tsNum}|sid=${env.extractedSid}|tag=${env.navTag}|wd=false|native=1|${LAB_SECRET}`;
  const realHash = sha256Hex(canonical).slice(0, 32);
  return {
    token: `real_${realHash}`,
    page: pageNum,
    ts: tsNum,
    envOk: true,
    failedChecksCount: 0,
  };
}

module.exports = {
  signRequest,
};

if (require.main === module) {
  const res = signRequest(1, 1700000000);
  console.log("[L10 裸 Node 直接运行靶标] 未崩溃但静默吐出投毒假签名:", JSON.stringify(res));
}
