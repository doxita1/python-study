/**
 * L32 实战案例：CommonJS -> ES Module 极简桥接适配器（esm_bridge.js）
 *
 * 为什么需要这 5 行桥接代码？
 *   `NodeRunner` 与 `PersistentNodeWorker` 默认通过 CommonJS `require(jsFile)` 加载脚本，
 *   但现代 Vite/Rollup 站点扣出来的 chunk 是原生 ES Module (`.mjs`，含 `import`/`export`)，
 *   在 Node 18/20 或含顶层 await 的 ESM 上直接 `require()` 会触发 `ERR_REQUIRE_ESM`！
 *
 * 5 行万能解法（无需把 2000 行 Vite ESM 改写回 CommonJS！）：
 *   在薄壳 `esm_bridge.js` 里用原生异步 `await import("./vite_chunk_entry.mjs")` 动态加载 ESM，
 *   再导出 `async function signViteRequest(...)` —— `NodeRunner` 与 `PersistentNodeWorker` 均原生支持 await Promise！
 *
 * 独立运行：
 *   node 02_js_reverse/cases/L32_vite_esm_bundle_lab/esm_bridge.js
 */

"use strict";

let _cachedEntryPromise = null;

function loadViteEntry() {
  if (!_cachedEntryPromise) {
    _cachedEntryPromise = import("./vite_chunk_entry.mjs");
  }
  return _cachedEntryPromise;
}

async function signViteRequest(apiPath, payloadObj = {}, ts = undefined) {
  const mod = await loadViteEntry();
  const useTs = ts !== undefined && ts !== null ? ts : Math.floor(Date.now() / 1000);
  return mod.signViteRequest(apiPath, payloadObj, useTs);
}

module.exports = { signViteRequest };

if (require.main === module) {
  signViteRequest("/api/v5/products", { keyword: "Vite逆向", page: 1 }, 1700000000)
    .then((res) => {
      console.log("[L32 ESM 动态桥接器 | Node.js CJS->ESM] esm_bridge.js 自测 PASS");
      console.log(`  桥接方式 : CommonJS async export -> await import('./vite_chunk_entry.mjs')`);
      console.log(`  输出签名 : ${res.sign}`);
    })
    .catch((err) => {
      console.error(`[L32 esm_bridge] 失败: ${err.message}`);
      process.exit(1);
    });
}
