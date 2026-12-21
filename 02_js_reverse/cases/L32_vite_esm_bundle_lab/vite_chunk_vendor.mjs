/**
 * L32 实战案例：模拟 Vite / Rollup Tree-Shaking 打包生成的 Vendor ES Module Chunk (.mjs)
 *
 * 请观察与传统 Webpack 的本质区别：
 *   - 没有 `!function(e){...}`、没有 `webpackJsonp`、没有 `module.exports`！
 *   - 而是原生 ES Module 语法：`import` / `export` + 被 Rollup 压缩过的短别名 (`_k`, `_c`, `_h`)！
 */

import crypto from "node:crypto";

export const _k = "VITE_ESM_SECRET_2026";
export const _s = "VITE_TREE_SHAKEN_SALT";

/**
 * 规范化对象 JSON（递归按 key 升序，无多余空格）
 */
export function _c(value) {
  if (Array.isArray(value)) {
    return `[${value.map(_c).join(",")}]`;
  }
  if (value !== null && typeof value === "object") {
    const keys = Object.keys(value).sort();
    return `{${keys.map((k) => `${JSON.stringify(k)}:${_c(value[k])}`).join(",")}}`;
  }
  return JSON.stringify(value);
}

/**
 * HMAC-SHA256 + SHA-256 组合计算工具
 */
export function _h(text, secret) {
  return crypto.createHmac("sha256", secret).update(String(text), "utf8").digest("hex");
}

export function _d(text) {
  return crypto.createHash("sha256").update(String(text), "utf8").digest("hex");
}
