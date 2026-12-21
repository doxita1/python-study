/**
 * ============================================================================
 * ES6 Proxy 浏览器环境访问观察模板（env_proxy_template.js）
 * ============================================================================
 *
 * 【为什么学习 Proxy？】
 *   在浏览器中正常运行的加密 JS 片段，直接拿到 Node.js 里跑时，常会报：
 *     `ReferenceError: window is not defined`
 *     `TypeError: Cannot read properties of undefined (reading 'userAgent')`
 *   给 mock 的 window / document / navigator / location 套上一层 ES6 Proxy 后，
 *   每一次属性读取（get）和写入（set）都会被记录下来，哪些属性缺失（undefined）一目了然！
 *
 * 【定位声明】
 *   本文件为纯教学用的 JS 运行时属性访问日志工具，帮助理解前端代码对浏览器对象的依赖，
 *   不用于绕过反爬人机校验或对抗风控系统。
 *
 * 【直接运行本模板自测】
 *   node toolkit/env_proxy_template.js
 */

"use strict";

/**
 * 为目标对象创建 ES6 Proxy 观察代理，记录所有 get / set 操作与缺失属性。
 *
 * @param {object} target              - 原始模拟对象
 * @param {string} label               - 日志标签（如 "window"、"navigator"）
 * @param {object} [options]
 * @param {boolean} [options.verbose]  - 是否实时打印每次访问（默认 true）
 * @param {Array}   [options.records]  - 共享日志收集数组
 * @returns {Proxy}
 */
function createEnvProxy(target, label, options = {}) {
  const verbose = options.verbose !== false;
  const records = options.records || [];

  return new Proxy(target, {
    get(obj, prop, receiver) {
      const value = Reflect.get(obj, prop, receiver);
      // 忽略 Node 内部 inspect / Symbol / 内部元属性噪声
      if (typeof prop === "symbol" || prop === "inspect" || prop === "__isProxy") {
        return value;
      }

      const missing = !(prop in obj) || value === undefined;
      const entry = {
        op: "GET",
        target: label,
        prop: String(prop),
        valueType: typeof value,
        missing,
      };
      records.push(entry);

      if (verbose) {
        const flag = missing ? "[MISSING -> undefined]" : `[OK -> ${typeof value}]`;
        console.log(`  [Proxy GET] ${label}.${String(prop)} ${flag}`);
      }
      return value;
    },

    set(obj, prop, newValue, receiver) {
      if (typeof prop !== "symbol") {
        records.push({
          op: "SET",
          target: label,
          prop: String(prop),
          valueType: typeof newValue,
          missing: false,
        });
        if (verbose) {
          console.log(`  [Proxy SET] ${label}.${String(prop)} = (${typeof newValue})`);
        }
      }
      return Reflect.set(obj, prop, newValue, receiver);
    },
  });
}

/**
 * 构建带 Proxy 观察能力的最小浏览器全局对象集合（用于本地学习与调试分析）。
 *
 * @param {object} [overrides] - 按需覆盖默认字段，如 { url: "https://example.com/list" }
 */
function createBrowserEnv(overrides = {}) {
  const records = [];
  const verbose = overrides.verbose !== false;
  const opts = { verbose, records };

  const targetUrl = new URL(overrides.url || "https://example.com/demo?page=1");

  const rawLocation = {
    href: targetUrl.href,
    protocol: targetUrl.protocol,
    host: targetUrl.host,
    hostname: targetUrl.hostname,
    port: targetUrl.port,
    pathname: targetUrl.pathname,
    search: targetUrl.search,
    hash: targetUrl.hash,
    origin: targetUrl.origin,
    ...(overrides.location || {}),
  };

  const rawNavigator = {
    userAgent:
      overrides.userAgent ||
      "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/128.0.0.0 Safari/537.36",
    language: "zh-CN",
    languages: ["zh-CN", "zh", "en"],
    platform: "Win32",
    cookieEnabled: true,
    ...(overrides.navigator || {}),
  };

  const storageMap = new Map();
  const rawLocalStorage = {
    getItem: (k) => (storageMap.has(String(k)) ? storageMap.get(String(k)) : null),
    setItem: (k, v) => storageMap.set(String(k), String(v)),
    removeItem: (k) => storageMap.delete(String(k)),
    clear: () => storageMap.clear(),
  };

  const rawDocument = {
    cookie: overrides.cookie || "",
    referrer: overrides.referrer || "",
    title: overrides.title || "Demo Page",
    URL: rawLocation.href,
    domain: rawLocation.hostname,
    documentElement: {},
    createElement: (tag) => createEnvProxy({ tagName: String(tag).toUpperCase() }, `element<${tag}>`, opts),
    ...(overrides.document || {}),
  };

  const rawScreen = {
    width: 1920,
    height: 1080,
    availWidth: 1920,
    availHeight: 1040,
    colorDepth: 24,
    ...(overrides.screen || {}),
  };

  const location = createEnvProxy(rawLocation, "location", opts);
  const navigator = createEnvProxy(rawNavigator, "navigator", opts);
  const document = createEnvProxy(rawDocument, "document", opts);
  const screen = createEnvProxy(rawScreen, "screen", opts);
  const localStorage = createEnvProxy(rawLocalStorage, "localStorage", opts);

  const rawWindow = {
    location,
    navigator,
    document,
    screen,
    localStorage,
    btoa: (s) => Buffer.from(String(s), "binary").toString("base64"),
    atob: (s) => Buffer.from(String(s), "base64").toString("binary"),
    setTimeout,
    clearTimeout,
    ...(overrides.window || {}),
  };

  const windowProxy = createEnvProxy(rawWindow, "window", opts);
  rawWindow.window = windowProxy;
  rawWindow.self = windowProxy;
  rawWindow.top = windowProxy;

  function getMissingReport() {
    const missingSet = new Set();
    for (const r of records) {
      if (r.missing) {
        missingSet.add(`${r.target}.${r.prop}`);
      }
    }
    return Array.from(missingSet);
  }

  return {
    window: windowProxy,
    document,
    navigator,
    location,
    screen,
    localStorage,
    records,
    getMissingReport,
  };
}

module.exports = {
  createEnvProxy,
  createBrowserEnv,
};

// 直接用 `node toolkit/env_proxy_template.js` 运行时执行教学自检
if (require.main === module) {
  console.log("=== [env_proxy_template] ES6 Proxy 环境访问观察演示 ===");
  const env = createBrowserEnv({ url: "https://practice.example.com/list?page=2" });

  // 模拟一段读取浏览器全局变量的待分析函数
  function sampleTargetSnippet(win) {
    const host = win.location.hostname;
    const ua = win.navigator.userAgent;
    const customFlag = win.navigator.nonExistentVendorFlag; // 故意读取一个未定义属性
    const token = win.btoa(`${host}|${ua.slice(0, 12)}|${String(customFlag)}`);
    return token;
  }

  const output = sampleTargetSnippet(env.window);
  console.log("模拟函数输出:", output);
  console.log("缺失属性汇总:", env.getMissingReport());
}
