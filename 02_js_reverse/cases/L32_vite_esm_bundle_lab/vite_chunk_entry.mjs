/**
 * L32 实战案例：模拟 Vite / Rollup 入口 ES Module Chunk (.mjs)
 *
 * 真实 Vite 线上站点在 HTML 中加载 `<script type="module" src="/assets/index-8a9f21.js">`，
 * 入口文件内部直接用原生 `import { ... } from "./vendor-3c1b.js"` 引用被 Tree-Shaking 拆出的子块！
 *
 * 独立运行：
 *   node 02_js_reverse/cases/L32_vite_esm_bundle_lab/vite_chunk_entry.mjs
 */

import { fileURLToPath } from "node:url";
import { _c, _d, _h, _k, _s } from "./vite_chunk_vendor.mjs";

/**
 * 模拟 Vite 打包产物导出的业务请求加签函数（原生 ESM export，无 module.exports！）
 */
export function signViteRequest(apiPath, payloadObj = {}, ts = Math.floor(Date.now() / 1000)) {
  const normalizedPath = String(apiPath || "/").toLowerCase();
  const tsStr = String(ts);
  const canonicalPayload = _c(payloadObj);
  const raw = `${normalizedPath}|${canonicalPayload}|${tsStr}|${_s}`;

  const macHex = _h(raw, _k);
  const tagHex = _d(`${macHex.slice(0, 32)}:${tsStr}`).slice(0, 16);

  return {
    sign: `esm1.${macHex.slice(0, 32)}.${tagHex}`,
    ts: tsStr,
    canonical_payload: canonicalPayload,
  };
}

// 允许直接通过 `node vite_chunk_entry.mjs` 独立验证 ESM 块运行
if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  const sample = signViteRequest("/api/v5/products", { keyword: "Vite逆向", page: 1 }, 1700000000);
  console.log("[L32 Vite/Rollup ESM 原生模块 | Node.js .mjs] 独立运行 PASS");
  console.log(`  规范载荷 : ${sample.canonical_payload}`);
  console.log(`  ESM 签名 : ${sample.sign}`);
}
