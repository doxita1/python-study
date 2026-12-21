/**
 * ============================================================================
 * L40 CommonJS -> Vite ESM 异步桥接适配器（grand_bridge.js）
 * ============================================================================
 *
 * 供 `PersistentNodeWorker`（toolkit/node_sign_server.py）常驻加载一次：
 * 内部通过动态 `await import("./vite_grand_signer.mjs")` 缓存 ESM 模块实例，
 * 让 Python 零重写、零冷启动开销地直接调用现代 Vite `.mjs` 加密引擎！
 *
 * 直接运行自测：
 *   node 02_js_reverse/cases/L40_grand_capstone_full_pipeline_lab/grand_bridge.js
 */

"use strict";

const path = require("path");
const { pathToFileURL } = require("url");

const ESM_URL = pathToFileURL(path.join(__dirname, "vite_grand_signer.mjs")).href;
let cachedEsmPromise = null;

function loadViteModule() {
  if (!cachedEsmPromise) {
    cachedEsmPromise = import(ESM_URL);
  }
  return cachedEsmPromise;
}

async function deriveSessionKeyHex(sessionId, keySeed) {
  const mod = await loadViteModule();
  return mod.deriveSessionKeyHex(sessionId, keySeed);
}

async function signGrandRequest(sessionId, cursorStr, tsMs, keyHex) {
  const mod = await loadViteModule();
  return mod.signGrandRequest(sessionId, cursorStr, tsMs, keyHex);
}

async function decryptGrandResponse(ivB64, aadStr, cipherWithTagB64, keyHex) {
  const mod = await loadViteModule();
  return mod.decryptGrandResponse(ivB64, aadStr, cipherWithTagB64, keyHex);
}

module.exports = {
  deriveSessionKeyHex,
  signGrandRequest,
  decryptGrandResponse,
};

if (require.main === module) {
  (async () => {
    const keyHex = await deriveSessionKeyHex("grand_sess_01", "seed_demo_2026");
    const hdrs = await signGrandRequest("grand_sess_01", "", 1700000000123, keyHex);
    if (keyHex.length !== 64 || hdrs["X-Grand-Sign"].length !== 64) {
      throw new Error("ESM bridge self-test failed!");
    }
    console.log("[L40 grand_bridge.js] CJS -> Vite ESM (await import) 桥接自测 PASS");
    console.log(`  X-Grand-Sign : ${hdrs["X-Grand-Sign"]}`);
  })().catch((err) => {
    console.error(err);
    process.exit(1);
  });
}
