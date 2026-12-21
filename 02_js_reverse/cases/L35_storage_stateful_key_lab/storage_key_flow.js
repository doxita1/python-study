/**
 * ============================================================================
 * L35 实战靶标：localStorage 动态初始化密钥链 + Storage.prototype 观测 Hook
 * ============================================================================
 *
 * 【为什么全局搜索 JS 源码死活搜不到 AES 密钥？】
 *   越来越多现代 SPA 不再把 AES 密钥硬编码在前端 JS 里，而是：
 *     1. 页面加载时先调一次 `POST /api/session/init` 拿到动态 `sessionId` + `bootstrapSeed`；
 *     2. 前端 JS 根据种子派生 16 字节会话密钥与 IV，写入 `localStorage.setItem("_sec_ctx", ...)`；
 *     3. 后续所有分页业务请求都从 `localStorage.getItem("_sec_ctx")` 取出动态密钥加签加密！
 *
 * 本模块演示：
 *   - 完整的 `/api/session/init` -> KDF 派生 -> `localStorage` 落盘 -> `AES-128-CBC + HMAC` 业务发包链路；
 *   - 如何用 10 行 `Storage.prototype.setItem` / `getItem` 只读 Hook 秒抓动态密钥写入源头！
 *
 * 直接运行自测：
 *   node 02_js_reverse/cases/L35_storage_stateful_key_lab/storage_key_flow.js
 */

"use strict";

const crypto = require("crypto");

const KDF_PEPPER = "L35_STORAGE_KDF_PEPPER_2026";
const STORAGE_KEY_NAME = "_sec_ctx";

/** 模拟浏览器内置 Storage 类（具备标准 Storage.prototype.setItem / getItem 原型方法） */
class SimulatedStorage {
  constructor() {
    this._map = new Map();
  }
  setItem(key, value) {
    this._map.set(String(key), String(value));
  }
  getItem(key) {
    const k = String(key);
    return this._map.has(k) ? this._map.get(k) : null;
  }
  removeItem(key) {
    this._map.delete(String(key));
  }
  clear() {
    this._map.clear();
  }
}

/** 根据服务端下发的 sessionId + bootstrapSeed 派生 16B AES-128 Key 与 16B IV */
function deriveSessionMaterial(sessionId, bootstrapSeed) {
  const keyBuf = crypto
    .createHash("sha256")
    .update(`${sessionId}|${bootstrapSeed}|${KDF_PEPPER}`, "utf8")
    .digest()
    .subarray(0, 16);
  const ivBuf = crypto
    .createHash("sha256")
    .update(`${bootstrapSeed}|IV|${sessionId}`, "utf8")
    .digest()
    .subarray(0, 16);

  return {
    sid: String(sessionId),
    keyHex: keyBuf.toString("hex"),
    ivHex: ivBuf.toString("hex"),
  };
}

/** 模拟目标 SPA：读取 localStorage["_sec_ctx"] 里的动态密钥构造加密请求 */
function buildRequestUsingStorage(storageInstance, queryObj, ts) {
  const rawCtx = storageInstance.getItem(STORAGE_KEY_NAME);
  if (!rawCtx) {
    throw new Error("localStorage 中缺少 _sec_ctx，请先调用 /api/session/init！");
  }
  const ctx = JSON.parse(rawCtx);
  const keyBuf = Buffer.from(ctx.keyHex, "hex");
  const ivBuf = Buffer.from(ctx.ivHex, "hex");

  const cipher = crypto.createCipheriv("aes-128-cbc", keyBuf, ivBuf);
  const cipherB64 = Buffer.concat([
    cipher.update(JSON.stringify(queryObj), "utf8"),
    cipher.final(),
  ]).toString("base64");

  const tsNum = Number(ts);
  const reqSign = crypto
    .createHmac("sha256", ctx.keyHex)
    .update(`${ctx.sid}|${cipherB64}|${tsNum}`, "utf8")
    .digest("hex");

  return {
    headers: {
      "X-Session-Id": ctx.sid,
      "X-Ts": String(tsNum),
      "X-Req-Sign": reqSign,
    },
    body: {
      cipher: cipherB64,
    },
  };
}

/**
 * 教学演示：在隔离 Storage 实例上挂 `Storage.prototype.setItem` / `getItem` 只读观测 Hook，
 * 一秒捕获隐藏在初始化回调里的 `_sec_ctx` 动态密钥写入与读取！
 */
function demoStorageHookCapture(sessionId, bootstrapSeed, queryObj = { page: 1, pageSize: 3 }, ts = 1700000000) {
  const sets = [];
  const gets = [];

  // 创建独立子类原型避免污染全局，模拟 DevTools 里 Hook Storage.prototype
  class HookedStorage extends SimulatedStorage {}
  const origSet = HookedStorage.prototype.setItem;
  const origGet = HookedStorage.prototype.getItem;

  HookedStorage.prototype.setItem = function setItem(k, v) {
    sets.push({ key: String(k), valueLen: String(v).length, hitTarget: String(k) === STORAGE_KEY_NAME });
    return origSet.call(this, k, v);
  };
  HookedStorage.prototype.getItem = function getItem(k) {
    const res = origGet.call(this, k);
    gets.push({ key: String(k), found: res !== null, hitTarget: String(k) === STORAGE_KEY_NAME });
    return res;
  };

  const localStorage = new HookedStorage();

  // 1) 模拟前端收到 /api/session/init 响应后派生密钥并落盘 localStorage
  const material = deriveSessionMaterial(sessionId, bootstrapSeed);
  localStorage.setItem(STORAGE_KEY_NAME, JSON.stringify(material));

  // 2) 模拟翻页请求从 localStorage 读出动态密钥并加签加密
  const req = buildRequestUsingStorage(localStorage, queryObj, ts);

  return {
    material,
    hookLogs: { sets, gets },
    request: req,
  };
}

/** 供 Python NodeRunner 直接调用的便捷接口 */
function buildStatefulRequest(sessionId, bootstrapSeed, queryObj, ts) {
  const localStorage = new SimulatedStorage();
  const material = deriveSessionMaterial(sessionId, bootstrapSeed);
  localStorage.setItem(STORAGE_KEY_NAME, JSON.stringify(material));
  return buildRequestUsingStorage(localStorage, queryObj, ts);
}

module.exports = {
  STORAGE_KEY_NAME,
  deriveSessionMaterial,
  demoStorageHookCapture,
  buildStatefulRequest,
};

if (require.main === module) {
  const demo = demoStorageHookCapture("sess_demo_01", "boot_seed_9f8e7d6c", { page: 1, pageSize: 3 }, 1700000000);
  console.log("[L35 storage_key_flow.js] localStorage 动态密钥链 + Storage.prototype Hook 自测 PASS");
  console.log(`  派生动态 Key : ${demo.material.keyHex} | IV=${demo.material.ivHex}`);
  console.log(
    `  Hook 捕获    : setItem命中=${demo.hookLogs.sets[0].hitTarget} (${demo.hookLogs.sets[0].key}) | ` +
      `getItem命中=${demo.hookLogs.gets[0].hitTarget} | X-Req-Sign=${demo.request.headers["X-Req-Sign"].slice(0, 20)}...`
  );
}
