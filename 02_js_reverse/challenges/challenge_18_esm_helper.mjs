/**
 * 闯关 18 配套 Vite / Rollup ES Module (.mjs) 片段（含顶层 await 与命名导出）
 *
 * 现代 Vite 打包产物常包含顶层 await（例如初始化 WASM 或 Web Crypto 密钥）与命名导出 `export function ...`，
 * 不能被 CommonJS 的 `require()` 直接加载（会触发 ERR_REQUIRE_ASYNC_MODULE / ERR_REQUIRE_ESM），
 * 必须通过异步 `await import(...)` 桥接调用！
 */

import crypto from "crypto";

// 顶层 await：模拟 Vite 模块初始化异步依赖，导致普通 CJS require() 直接报错
const RUNTIME_TAG = await Promise.resolve("vite_esm_v2");

export function signVitePayload(params) {
  const keys = Object.keys(params || {}).sort();
  const body = keys.map((k) => `${k}=${params[k]}`).join("&");
  const digest = crypto
    .createHash("sha256")
    .update(`${RUNTIME_TAG}|${body}`, "utf8")
    .digest("hex");
  return {
    tag: RUNTIME_TAG,
    sign: digest,
  };
}
