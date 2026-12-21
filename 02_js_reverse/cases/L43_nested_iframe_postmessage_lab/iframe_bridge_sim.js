/**
 * L43 实战案例：跨域嵌套 iframe + window.postMessage 通信 + origin 严格校验模拟
 *
 * 使用两个完全隔离的 Node `vm` 沙箱，精准还原浏览器中：
 *   - 父页面 Parent Window (`https://portal.example.test`)
 *   - 嵌套子窗口 Child Iframe (`https://widget.example.test`)
 * 两者通过 `postMessage(msg, targetOrigin)` 与 `addEventListener("message", fn)` 交换
 * 临时握手 nonce 与子域签名，并演示：
 *   1. 伪造来源 (`https://evil.example.test`) 发送的跨窗口消息会被子 iframe 直接忽略！
 *   2. 在子 iframe 中注入只读 `addEventListener("message")` 观测 Hook，完整捕获全部跨帧载荷！
 *
 * 独立运行：
 *   node 02_js_reverse/cases/L43_nested_iframe_postmessage_lab/iframe_bridge_sim.js
 */

"use strict";

const crypto = require("crypto");
const vm = require("vm");

const PARENT_ORIGIN = "https://portal.example.test";
const WIDGET_ORIGIN = "https://widget.example.test";
const WIDGET_SECRET = "IFRAME_WIDGET_SECRET_2026";
const WIDGET_SALT = "WIDGET_V43_SALT";

function createWindowStub(origin, hookEvents) {
  const listeners = [];
  const win = {
    location: { origin },
    addEventListener(type, fn) {
      if (type !== "message") return;
      // 只读观测 Hook：在不干扰业务监听器的前提下记录每条收到的 postMessage！
      const wrapped = function hookedMessageListener(event) {
        hookEvents.push({
          receiver_origin: origin,
          sender_origin: event.origin,
          msg_type: event.data && event.data.type,
          accepted: event.origin === PARENT_ORIGIN || event.origin === WIDGET_ORIGIN,
          payload_keys: event.data ? Object.keys(event.data) : [],
        });
        return fn(event);
      };
      listeners.push(wrapped);
    },
    _deliverMessage(data, senderOrigin, sourceWindow) {
      const ev = { data, origin: senderOrigin, source: sourceWindow };
      for (const fn of listeners) {
        fn(ev);
      }
    },
    postMessage(data, targetOrigin, senderOrigin = origin, sourceWindow = null) {
      if (targetOrigin !== "*" && targetOrigin !== origin) {
        return; // 模拟浏览器 targetOrigin 不匹配时静默丢弃
      }
      win._deliverMessage(data, senderOrigin, sourceWindow);
    },
  };
  return win;
}

/**
 * 运行完整双 vm 隔离窗口跨帧握手流程（含恶意来源拦截测试 + Hook 监听捕获）
 */
function runIframeBridgeFlow(page = 1, nonce = undefined, ts = undefined) {
  const useNonce = nonce ? String(nonce) : crypto.randomBytes(6).toString("hex");
  const useTs = ts !== undefined && ts !== null ? String(ts) : String(Math.floor(Date.now() / 1000));
  const hookEvents = [];

  const parentWin = createWindowStub(PARENT_ORIGIN, hookEvents);
  const childWin = createWindowStub(WIDGET_ORIGIN, hookEvents);

  // ---------- 沙箱 1：子 iframe (https://widget.example.test) 业务逻辑 ----------
  const childCtx = vm.createContext({
    window: childWin,
    cryptoHmac: (msg) =>
      crypto.createHmac("sha256", WIDGET_SECRET).update(msg, "utf8").digest("hex"),
    TRUSTED_PARENT: PARENT_ORIGIN,
    SALT: WIDGET_SALT,
    stats: { rejectedUntrusted: 0, signedCount: 0 },
  });

  vm.runInContext(
    `
    window.addEventListener("message", function (event) {
      // 核心安全校验：严格检查 event.origin，拒绝一切非信任父域消息！
      if (event.origin !== TRUSTED_PARENT) {
        stats.rejectedUntrusted += 1;
        return;
      }
      if (!event.data || event.data.type !== "WIDGET_AUTH_INIT") return;
      var msg = event.data;
      var canonical = event.origin + "|" + msg.nonce + "|" + msg.page + "|" + msg.ts + "|" + SALT;
      var sign = cryptoHmac(canonical);
      stats.signedCount += 1;
      event.source.postMessage(
        {
          type: "WIDGET_AUTH_ACK",
          widget_origin: window.location.origin,
          parent_origin: event.origin,
          nonce: msg.nonce,
          page: msg.page,
          ts: msg.ts,
          sign: sign,
        },
        event.origin,
        window.location.origin,
        window
      );
    });
    `,
    childCtx
  );

  // ---------- 沙箱 2：父窗口 (https://portal.example.test) 业务逻辑 ----------
  const parentCtx = vm.createContext({
    window: parentWin,
    childFrame: childWin,
    WIDGET_ORIGIN,
    resultBox: { ack: null },
  });

  vm.runInContext(
    `
    window.addEventListener("message", function (event) {
      if (event.origin !== WIDGET_ORIGIN) return;
      if (event.data && event.data.type === "WIDGET_AUTH_ACK") {
        resultBox.ack = event.data;
      }
    });
    `,
    parentCtx
  );

  // 1) 模拟恶意第三方域试图向子 iframe 注入消息 -> 应被严格 origin 校验拒之门外！
  childWin.postMessage(
    { type: "WIDGET_AUTH_INIT", nonce: "evil_nonce", page: 99, ts: useTs },
    WIDGET_ORIGIN,
    "https://evil.example.test",
    parentWin
  );

  // 2) 合法父域发起 postMessage 握手 -> 子 iframe 签名并回传 WIDGET_AUTH_ACK
  childWin.postMessage(
    { type: "WIDGET_AUTH_INIT", nonce: useNonce, page: Number(page), ts: useTs },
    WIDGET_ORIGIN,
    PARENT_ORIGIN,
    parentWin
  );

  const ack = parentCtx.resultBox.ack;
  if (!ack || !ack.sign) {
    throw new Error("父窗口未收到子 iframe 返回的 WIDGET_AUTH_ACK");
  }

  return {
    widget_origin: ack.widget_origin,
    parent_origin: ack.parent_origin,
    nonce: ack.nonce,
    page: ack.page,
    ts: ack.ts,
    sign: ack.sign,
    rejected_untrusted_origin: childCtx.stats.rejectedUntrusted === 1,
    hook_captured_count: hookEvents.length,
    hook_events: hookEvents,
  };
}

module.exports = {
  PARENT_ORIGIN,
  WIDGET_ORIGIN,
  runIframeBridgeFlow,
};

if (require.main === module) {
  const res = runIframeBridgeFlow(1, "iframe_nonce_01", 1700000000);
  console.log("[L43 跨域 iframe postMessage + origin 校验 | Node.js vm] 模拟自测 PASS");
  console.log(`  双域隔离   : ${res.parent_origin} <-> ${res.widget_origin}`);
  console.log(`  安全校验   : 恶意域消息拦截=${res.rejected_untrusted_origin} | Hook 捕获跨帧消息=${res.hook_captured_count} 条`);
  console.log(`  子域签名   : ${res.sign}`);
}
