/**
 * L36 实战案例：主线程 Web Worker 调度器 + 只读 `postMessage` 跨线程 Hook 拦截器
 *
 * 核心逆向套路：
 *   当你在主线程 F12 找不到任何加密算法、只看到 `worker.postMessage(...)` 时，
 *   直接 Hook `Worker.prototype.postMessage` 和 `onmessage`，即可在不打断业务的前提下，
 *   一眼抓出【进线程前的明文参数】与【出线程后的密文和签名】！
 *
 * 独立运行：
 *   node 02_js_reverse/cases/L36_web_worker_postmessage_lab/main_thread_sim.js
 */

"use strict";

const path = require("path");
const { Worker } = require("worker_threads");

const WORKER_SCRIPT = path.join(__dirname, "crypto_worker.js");

/**
 * 异步调用后台 Worker 线程完成加密，并可选开启只读 postMessage 观测 Hook
 * （finally 中严格调用 worker.terminate()，确保 0 线程/进程残留！）
 */
async function signViaWorker(payloadObj, ts = undefined, enableHook = true) {
  const useTs = ts !== undefined && ts !== null ? String(ts) : String(Math.floor(Date.now() / 1000));
  const worker = new Worker(WORKER_SCRIPT);
  const hookEvents = [];

  // 演示只读观察 Hook：包裹 worker.postMessage 记录发往后台线程的明文载荷
  if (enableHook) {
    const rawPostMessage = worker.postMessage.bind(worker);
    worker.postMessage = function hookedPostMessage(message) {
      hookEvents.push({
        direction: "main -> worker",
        reqId: message.reqId,
        plaintext_payload: message.payload,
        ts: message.ts,
      });
      return rawPostMessage(message);
    };
  }

  try {
    const result = await new Promise((resolve, reject) => {
      const reqId = `job_${Date.now()}`;
      worker.once("message", (reply) => {
        if (enableHook) {
          hookEvents.push({
            direction: "worker -> main",
            reqId: reply.reqId,
            cipher_preview: String(reply.cipher).slice(0, 24) + "...",
            sign_preview: String(reply.sign).slice(0, 24) + "...",
          });
        }
        resolve(reply);
      });
      worker.once("error", reject);
      worker.postMessage({ reqId, payload: payloadObj, ts: useTs });
    });

    return {
      cipher: result.cipher,
      sign: result.sign,
      ts: result.ts,
      hook_captured_count: hookEvents.length,
      hook_events: hookEvents,
    };
  } finally {
    await worker.terminate();
  }
}

module.exports = { signViaWorker };

if (require.main === module) {
  signViaWorker({ keyword: "多线程加密", page: 1, page_size: 3 }, 1700000000, true)
    .then((res) => {
      console.log("[L36 Web Worker 主线程 + postMessage Hook | Node.js] 验证 PASS");
      console.log(`  Hook 拦截数  : ${res.hook_captured_count} 条跨线程消息 (进线程明文 + 出线程密文)`);
      console.log(`  入栈明文捕获 : ${JSON.stringify(res.hook_events[0].plaintext_payload)}`);
      console.log(`  出栈签名结果 : ${res.sign.slice(0, 36)}... | Worker 已安全 terminate`);
    })
    .catch((err) => {
      console.error(`[L36 main_thread_sim] 失败: ${err.message}`);
      process.exit(1);
    });
}
