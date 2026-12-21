/**
 * ============================================================================
 * L11 实战组件 2：模拟浏览器标签页 WebSocket RPC 客户端（simulated_browser_client.js）
 * ============================================================================
 *
 * 【教学定位】
 *   模拟一个已经打开的真实浏览器页面（使用 Node v24 内置全局 WebSocket，零额外 npm 依赖）：
 *   1. 页面内部有一个藏在 IIFE 闭包里的复杂有状态加签函数（含页面级会话密钥、指纹盐值与递增计数器），
 *      我们“不还原、不抄写”它的算法，直接让它留在原网页上下文里干活；
 *   2. 注入极简 WebSocket 客户端连上本地 `rpc_bridge_server.py` 的 `/ws`；
 *   3. 收到 Python 发来的 RPC 任务（action="sign"）后，调用页面内部函数并把结果通过 WS 传回！
 *
 * 用法：
 *   1. 离线自测内部闭包签名（无需启动服务端）：
 *        node 02_js_reverse/cases/L11_local_rpc_ws_lab/simulated_browser_client.js --self-test
 *   2. 连接本地 RPC 桥接服务：
 *        node 02_js_reverse/cases/L11_local_rpc_ws_lab/simulated_browser_client.js --url ws://127.0.0.1:8765/ws
 */

"use strict";

const crypto = require("crypto");

/**
 * 模拟目标网站复杂的前端闭包运行时（含内部密钥、指纹盐与自增请求序号）
 * 现实中这一块往往是几万行混淆 Webpack 代码，用 RPC 根本不用去读它！
 */
const simulatedBrowserTab = (function createBrowserClosureRuntime() {
  const PAGE_CLOSURE_SECRET = "BROW_SESSION_CLOSURE_2026";
  const CANVAS_FP_SALT = "fp_canvas_9c4e";
  let requestCounter = 0;

  function computeClosureSignature(canonicalStr) {
    const round1 = crypto
      .createHmac("sha256", PAGE_CLOSURE_SECRET)
      .update(`${CANVAS_FP_SALT}|${canonicalStr}`, "utf8")
      .digest("hex");
    const folded = `${round1.slice(16, 48)}:${round1.slice(0, 16)}`;
    const round2 = crypto.createHash("sha256").update(folded, "utf8").digest("hex");
    return `rpc_${round2.slice(0, 32)}`;
  }

  // 相当于真实浏览器里通过 DevTools 挂到 window.__rpcSign 的内部函数
  function signInPage(params) {
    requestCounter += 1;
    const page = Number(params.page || 1);
    const keyword = String(params.keyword || "all");
    const ts = Number(params.ts || Math.floor(Date.now() / 1000));
    const nonce = `n${requestCounter}_${(ts % 997).toString(16)}`;
    const canonical = `page=${page}&keyword=${keyword}&ts=${ts}&nonce=${nonce}`;
    const sign = computeClosureSignature(canonical);
    return {
      page,
      keyword,
      ts,
      nonce,
      sign,
      tabSeq: requestCounter,
    };
  }

  return { signInPage };
})();

function parseCliArgs(argv) {
  const cfg = {
    url: "ws://127.0.0.1:8765/ws",
    group: "sign_lab",
    clientId: "simulated-chrome-tab-1",
    selfTest: false,
  };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--url") cfg.url = argv[++i];
    else if (arg === "--group") cfg.group = argv[++i];
    else if (arg === "--client-id") cfg.clientId = argv[++i];
    else if (arg === "--self-test") cfg.selfTest = true;
  }
  return cfg;
}

function connectRpcBridge(cfg) {
  if (typeof WebSocket !== "function") {
    throw new Error("当前 Node 版本未提供内置全局 WebSocket（需 Node v22+）。");
  }

  const ws = new WebSocket(cfg.url);

  const shutdown = (code) => {
    try {
      if (ws.readyState === WebSocket.OPEN || ws.readyState === WebSocket.CONNECTING) {
        ws.close();
      }
    } catch (_) {
      // ignore close errors during shutdown
    }
    process.exit(code);
  };

  process.on("SIGINT", () => shutdown(0));
  process.on("SIGTERM", () => shutdown(0));

  ws.addEventListener("open", () => {
    ws.send(
      JSON.stringify({
        type: "register",
        group: cfg.group,
        client_id: cfg.clientId,
        actions: ["sign"],
      })
    );
  });

  ws.addEventListener("message", (event) => {
    let msg;
    try {
      msg = JSON.parse(String(event.data));
    } catch (_) {
      return;
    }

    if (msg.type === "registered") {
      console.log(
        `[L11 browser_client] 已注册到 RPC 桥接服务 (client_id=${msg.client_id}, group=${msg.group})`
      );
      return;
    }

    if (msg.type === "request") {
      const reqId = msg.req_id;
      try {
        if (msg.action !== "sign") {
          throw new Error(`Unknown RPC action: ${msg.action}`);
        }
        const result = simulatedBrowserTab.signInPage(msg.params || {});
        ws.send(JSON.stringify({ type: "response", req_id: reqId, ok: true, result }));
      } catch (err) {
        ws.send(
          JSON.stringify({
            type: "response",
            req_id: reqId,
            ok: false,
            error: err && err.message ? err.message : String(err),
          })
        );
      }
    }
  });

  ws.addEventListener("close", () => {
    process.exit(0);
  });

  ws.addEventListener("error", () => {
    console.error(`[L11 browser_client] 无法连接到 RPC 桥接地址: ${cfg.url}`);
    process.exit(1);
  });
}

module.exports = {
  signInPage: simulatedBrowserTab.signInPage,
};

if (require.main === module) {
  const cfg = parseCliArgs(process.argv.slice(2));
  if (cfg.selfTest) {
    const sample = simulatedBrowserTab.signInPage({
      page: 1,
      keyword: "rpc_lab",
      ts: 1700000000,
    });
    console.log("[L11 browser_client] --self-test PASS:", JSON.stringify(sample));
    process.exit(0);
  }
  connectRpcBridge(cfg);
}
