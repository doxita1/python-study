/**
 * ============================================================================
 * L10 第 1 步：ES6 Proxy 环境探针（发现“为什么补了 {} 还是吐假签名”）
 * ============================================================================
 *
 * 思路参考 `02_js_reverse/toolkit/env_proxy_template.js` 的 Proxy 拦截模式，
 * 并专门强化了针对真实反爬原型链检测的 2 个高阶探针：
 *   1. 监控 `Symbol.toStringTag` 读取（抓出 Object.prototype.toString.call(navigator) 检测）
 *   2. 监控 `getPrototypeOf` 拦截（抓出 Object.getPrototypeOf(document) / instanceof 检测）
 *
 * 用法：
 *   node 02_js_reverse/cases/L10_proxy_env_patch_lab/step1_proxy_probe.js
 */

"use strict";

const fs = require("fs");
const path = require("path");
const vm = require("vm");

const TARGET_FILE = path.join(__dirname, "env_protected_target.js");

/**
 * 增强版教学 Proxy：同时记录普通属性读写、Symbol.toStringTag 检测与原型链探查。
 */
function createDiagnosticProxy(target, label, logs) {
  return new Proxy(target, {
    get(obj, prop, receiver) {
      const value = Reflect.get(obj, prop, receiver);

      if (prop === Symbol.toStringTag) {
        const missing = value === undefined;
        logs.push({
          op: "GET_SYMBOL",
          target: label,
          prop: "[Symbol.toStringTag]",
          valueType: typeof value,
          missing,
          hint: missing ? "Object.prototype.toString.call() 将退化为 [object Object]" : String(value),
        });
        return value;
      }

      if (typeof prop === "symbol" || prop === "inspect") {
        return value;
      }

      const missing = !(prop in obj) || value === undefined;
      logs.push({
        op: "GET",
        target: label,
        prop: String(prop),
        valueType: typeof value,
        missing,
        hint: missing ? "属性缺失（undefined）" : `type=${typeof value}`,
      });
      return value;
    },

    set(obj, prop, newValue, receiver) {
      if (typeof prop !== "symbol") {
        logs.push({
          op: "SET",
          target: label,
          prop: String(prop),
          valueType: typeof newValue,
          missing: false,
          hint: `写入值长度=${String(newValue).length}`,
        });
      }
      return Reflect.set(obj, prop, newValue, receiver);
    },

    getPrototypeOf(obj) {
      const proto = Reflect.getPrototypeOf(obj);
      const isPlainObject = proto === Object.prototype;
      logs.push({
        op: "GET_PROTO",
        target: label,
        prop: "__proto__",
        valueType: proto ? proto.constructor?.name || "object" : "null",
        missing: isPlainObject,
        hint: isPlainObject
          ? "检测到读取原型链，但当前仍是普通 Object.prototype！"
          : "自定义原型链",
      });
      return proto;
    },
  });
}

/**
 * 在隔离 VM 沙箱里用“新手最常写的粗糙 {} 空对象”运行目标脚本，并用 Proxy 抓出全部暗坑。
 */
function runProxyProbe(page = 1, ts = 1700000000) {
  const logs = [];

  // 模拟小白第 1 次补环境的常见写法：随手塞几个空对象 {}
  const naiveWindow = createDiagnosticProxy({}, "window", logs);
  const naiveDocument = createDiagnosticProxy({ cookie: "" }, "document", logs);
  const naiveNavigator = createDiagnosticProxy({}, "navigator", logs);
  const naiveLocation = createDiagnosticProxy({}, "location", logs);

  const sandbox = {
    window: naiveWindow, // 注意：此时 window !== globalThis！
    document: naiveDocument,
    navigator: naiveNavigator,
    location: naiveLocation,
    // 故意未提供 Document 构造函数，也没给 navigator/document 挂正确原型链
  };

  const ctx = vm.createContext(sandbox);
  const targetCode = fs.readFileSync(TARGET_FILE, "utf8");
  const wrapped = `(function (exports, require, module) {\n${targetCode}\n})`;
  const factory = vm.runInContext(wrapped, ctx, { filename: "env_protected_target.js" });

  const localModule = { exports: {} };
  const safeRequire = (modName) => {
    if (modName === "crypto") return require("crypto");
    throw new Error(`Unsupported require in sandbox: ${modName}`);
  };
  factory(localModule.exports, safeRequire, localModule);

  const signRes = localModule.exports.signRequest(page, ts);
  const missingSummary = Array.from(
    new Set(logs.filter((r) => r.missing).map((r) => `${r.target}.${r.prop}`))
  );

  return {
    token: signRes.token,
    isFake: signRes.token.startsWith("fake_"),
    failedChecksCount: signRes.failedChecksCount,
    totalEvents: logs.length,
    missingItems: missingSummary,
    logs,
  };
}

module.exports = {
  createDiagnosticProxy,
  runProxyProbe,
};

if (require.main === module) {
  const report = runProxyProbe(1, 1700000000);
  console.log("[L10 Step 1 | Proxy 环境诊断探针] 粗糙 {} 环境运行完成");
  console.log(`  返回签名     : ${report.token} (isFake=${report.isFake}, 暗中失败项=${report.failedChecksCount}/7)`);
  console.log(`  Proxy 捕获   : 共拦截 ${report.totalEvents} 次环境访问，发现 ${report.missingItems.length} 处关键异常/缺失:`);
  for (const item of report.missingItems) {
    console.log(`    - ${item}`);
  }
  console.log("  结论         : 脚本没报错但悄悄吐了 fake_ 假签名，必须按原型链 + native toString 精准补齐！");
}
