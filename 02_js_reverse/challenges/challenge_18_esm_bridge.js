/**
 * 闯关 18 配套 6 行 CommonJS -> ESM 动态 import() 桥接器（challenge_18_esm_bridge.js）
 *
 * 通过 `await import(pathToFileURL(...).href)` 优雅加载带顶层 await 的 Vite `.mjs` 模块，
 * 让 `NodeRunner` 与 `PersistentNodeWorker` 无缝调用！
 */

"use strict";

const path = require("path");
const { pathToFileURL } = require("url");

const esmUrl = pathToFileURL(path.join(__dirname, "challenge_18_esm_helper.mjs")).href;

async function signViaEsm(params) {
  const mod = await import(esmUrl);
  return mod.signVitePayload(params);
}

module.exports = {
  signViaEsm,
};
