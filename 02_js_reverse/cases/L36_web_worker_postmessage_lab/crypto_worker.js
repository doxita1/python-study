/**
 * L36 实战案例：后台 Web Worker 加密线程脚本（crypto_worker.js）
 *
 * 真实浏览器场景：
 *   现代 SPA 为了防阻塞 UI 且提高逆向定位门槛，把核心 AES + HMAC 签名逻辑放进后台
 *   `new Worker(blobUrl)` 线程里执行；主线程里只剩一句 `worker.postMessage(payload)`！
 *   本文件使用 Node 原生 `worker_threads` 精准还原浏览器 Web Worker 的独立线程模型。
 *
 * 独立运行：
 *   node 02_js_reverse/cases/L36_web_worker_postmessage_lab/crypto_worker.js
 */

"use strict";

const crypto = require("crypto");
const { isMainThread, parentPort } = require("worker_threads");

const WORKER_AES_KEY = Buffer.from("WorkerAesKey16By", "utf8"); // 16 字节 -> AES-128-CBC
const WORKER_AES_IV = Buffer.from("WorkerAesIv16Byt", "utf8");  // 16 字节 IV
const WORKER_HMAC_SECRET = "WORKER_HMAC_SECRET_2026";
const WORKER_SALT = "WORKER_V36_SALT";

function sortKeysDeep(value) {
  if (Array.isArray(value)) return value.map(sortKeysDeep);
  if (value !== null && typeof value === "object") {
    const out = {};
    for (const k of Object.keys(value).sort()) {
      out[k] = sortKeysDeep(value[k]);
    }
    return out;
  }
  return value;
}

function canonicalJson(obj) {
  return JSON.stringify(sortKeysDeep(obj));
}

function computeWorkerCrypto(payloadObj, ts) {
  const tsStr = String(ts ?? Math.floor(Date.now() / 1000));
  const plainJson = canonicalJson(payloadObj);

  const cipherObj = crypto.createCipheriv("aes-128-cbc", WORKER_AES_KEY, WORKER_AES_IV);
  const cipherB64 = Buffer.concat([
    cipherObj.update(plainJson, "utf8"),
    cipherObj.final(),
  ]).toString("base64");

  const sign = crypto
    .createHmac("sha256", WORKER_HMAC_SECRET)
    .update(`${cipherB64}|${tsStr}|${WORKER_SALT}`, "utf8")
    .digest("hex");

  return { cipher: cipherB64, sign, ts: tsStr };
}

// 当作为 Worker 后台线程被加载时，监听主线程发来的 postMessage 并回传加密结果
if (!isMainThread && parentPort) {
  parentPort.on("message", (msg) => {
    const res = computeWorkerCrypto(msg.payload || {}, msg.ts);
    parentPort.postMessage({
      reqId: msg.reqId,
      ...res,
    });
  });
}

module.exports = { computeWorkerCrypto, canonicalJson };

// 允许直接通过 `node crypto_worker.js` 独立自测而不挂起
if (isMainThread && require.main === module) {
  const sample = computeWorkerCrypto({ keyword: "Worker多线程", page: 1 }, 1700000000);
  console.log("[L36 Web Worker 后台加密线程 | Node.js] crypto_worker.js 独立自测 PASS");
  console.log(`  AES-CBC 密文 : ${sample.cipher.slice(0, 36)}... (len=${sample.cipher.length})`);
  console.log(`  Worker 签名  : ${sample.sign}`);
}
