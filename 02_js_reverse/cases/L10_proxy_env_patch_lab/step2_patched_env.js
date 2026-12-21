/**
 * ============================================================================
 * L10 第 2 步：原型链级精准补环境（step2_patched_env.js）
 * ============================================================================
 *
 * 严格对照 Step 1 Proxy 日志抓出的 7 个检测点，在独立 VM 沙箱内构建最小但高保真的浏览器环境：
 *   1. window === globalThis === self
 *   2. Document 构造函数 + Document.prototype + 可写可读回的 document.cookie Jar
 *   3. Navigator 构造函数 + Navigator.prototype[Symbol.toStringTag] = "Navigator" + webdriver = false
 *   4. Location 构造函数 + Location.prototype（与业务域名一致的 href / hostname）
 *   5. 基于 WeakMap 的 Function.prototype.toString 伪装，使 document.getElementById 返回 [native code]
 *
 * 为什么用独立 VM 沙箱而不是直接改 globalThis？
 *   Node.js v21+（包括当前 v24）内置了只读 getter 的 globalThis.navigator；
 *   使用 vm.createContext() 既能 100% 让 `window === globalThis` 为真，又能彻底隔离污染！
 *
 * 用法：
 *   node 02_js_reverse/cases/L10_proxy_env_patch_lab/step2_patched_env.js
 */

"use strict";

const fs = require("fs");
const path = require("path");
const vm = require("vm");

const TARGET_FILE = path.join(__dirname, "env_protected_target.js");

// 在目标 VM Realm 内部初始化原型链与 native toString 保护，确保与靶标脚本共享同一套内置原型
const BROWSER_ENV_BOOTSTRAP = `
(function initMinimalBrowserEnv() {
  // 1) 安全的 Function.prototype.toString [native code] 伪装（使用 WeakMap 防属性枚举暴露）
  const nativeFnNames = new WeakMap();
  const originalFnToString = Function.prototype.toString;
  const hookedToString = function toString() {
    if (nativeFnNames.has(this)) {
      return "function " + nativeFnNames.get(this) + "() { [native code] }";
    }
    return originalFnToString.call(this);
  };
  nativeFnNames.set(hookedToString, "toString");
  Function.prototype.toString = hookedToString;

  function makeNative(fn, name) {
    nativeFnNames.set(fn, name || fn.name || "");
    return fn;
  }

  // 2) Navigator 构造函数 + 原型链 + Symbol.toStringTag
  function Navigator() {
    throw new TypeError("Illegal constructor");
  }
  makeNative(Navigator, "Navigator");
  Object.defineProperty(Navigator.prototype, Symbol.toStringTag, {
    value: "Navigator",
    configurable: true,
  });
  Object.defineProperties(Navigator.prototype, {
    userAgent: {
      get: makeNative(function userAgent() {
        return "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/128.0.0.0 Safari/537.36";
      }, "get userAgent"),
      enumerable: true,
      configurable: true,
    },
    webdriver: {
      get: makeNative(function webdriver() {
        return false;
      }, "get webdriver"),
      enumerable: true,
      configurable: true,
    },
    language: { value: "zh-CN", enumerable: true, configurable: true },
    platform: { value: "Win32", enumerable: true, configurable: true },
  });
  const navigatorObj = Object.create(Navigator.prototype);

  // 3) Location 构造函数 + 原型链
  function Location() {
    throw new TypeError("Illegal constructor");
  }
  makeNative(Location, "Location");
  Object.defineProperty(Location.prototype, Symbol.toStringTag, {
    value: "Location",
    configurable: true,
  });
  const locationObj = Object.create(Location.prototype);
  Object.defineProperties(locationObj, {
    protocol: { value: "https:", enumerable: true, configurable: true },
    hostname: { value: "shop.lab.local", enumerable: true, configurable: true },
    host: { value: "shop.lab.local", enumerable: true, configurable: true },
    origin: { value: "https://shop.lab.local", enumerable: true, configurable: true },
    pathname: { value: "/products", enumerable: true, configurable: true },
    href: { value: "https://shop.lab.local/products?page=1", enumerable: true, configurable: true },
  });

  // 4) Document 构造函数 + 原型链 + 可写可读回的 Cookie Jar + native getElementById
  function Document() {
    throw new TypeError("Illegal constructor");
  }
  makeNative(Document, "Document");
  Object.defineProperty(Document.prototype, Symbol.toStringTag, {
    value: "HTMLDocument",
    configurable: true,
  });

  const cookieStore = new Map([["sid", "demo_session_2026"]]);
  Object.defineProperty(Document.prototype, "cookie", {
    get: makeNative(function cookie() {
      return Array.from(cookieStore.entries())
        .map(function (kv) { return kv[0] + "=" + kv[1]; })
        .join("; ");
    }, "get cookie"),
    set: makeNative(function cookie(rawPair) {
      const mainPart = String(rawPair || "").split(";")[0];
      const eqIdx = mainPart.indexOf("=");
      if (eqIdx > 0) {
        const k = mainPart.slice(0, eqIdx).trim();
        const v = mainPart.slice(eqIdx + 1).trim();
        cookieStore.set(k, v);
      }
    }, "set cookie"),
    enumerable: true,
    configurable: true,
  });

  Document.prototype.getElementById = makeNative(function getElementById(id) {
    return id ? { id: String(id), tagName: "DIV" } : null;
  }, "getElementById");

  const documentObj = Object.create(Document.prototype);

  // 5) 挂载全局对象并让 window === globalThis === self
  globalThis.Navigator = Navigator;
  globalThis.Location = Location;
  globalThis.Document = Document;
  globalThis.navigator = navigatorObj;
  globalThis.location = locationObj;
  globalThis.document = documentObj;
  globalThis.window = globalThis;
  globalThis.self = globalThis;
  globalThis.top = globalThis;
})();
`;

let cachedTargetModule = null;

function loadTargetInPatchedEnv() {
  if (cachedTargetModule) return cachedTargetModule;

  const ctx = vm.createContext({});
  vm.runInContext(BROWSER_ENV_BOOTSTRAP, ctx, { filename: "browser_env_bootstrap.js" });

  const targetCode = fs.readFileSync(TARGET_FILE, "utf8");
  const wrapped = `(function (exports, require, module) {\n${targetCode}\n})`;
  const factory = vm.runInContext(wrapped, ctx, { filename: "env_protected_target.js" });

  const localModule = { exports: {} };
  const safeRequire = (modName) => {
    if (modName === "crypto") return require("crypto");
    throw new Error(`Unsupported require in patched sandbox: ${modName}`);
  };
  factory(localModule.exports, safeRequire, localModule);

  cachedTargetModule = { exports: localModule.exports, ctx };
  return cachedTargetModule;
}

/**
 * 导出供 Python NodeRunner 调用的标准接口：生成通过 7 项原型链校验的真实签名。
 */
function generateValidToken(page, ts) {
  const { exports: target } = loadTargetInPatchedEnv();
  return target.signRequest(page, ts);
}

module.exports = {
  generateValidToken,
};

if (require.main === module) {
  const res = generateValidToken(1, 1700000000);
  if (!res.envOk || !res.token.startsWith("real_")) {
    throw new Error(`补环境验证未通过！返回结果: ${JSON.stringify(res)}`);
  }
  console.log("[L10 Step 2 | 原型链级精准补环境] 7/7 项环境与原型链检测全部 PASS");
  console.log(`  真实签名输出 : ${res.token} (envOk=${res.envOk}, failedChecks=${res.failedChecksCount})`);
}
