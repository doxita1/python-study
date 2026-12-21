/**
 * ============================================================================
 * Webpack 加载器扣取与 Node.js 导出教学模板（webpack_loader_template.js）
 * ============================================================================
 *
 * 【小白必看：什么是 Webpack 打包代码？】
 *   现代前端项目（Vue / React）打包后，往往把几十个模块塞进一个自执行函数（IIFE）：
 *     形式 A（对象模块表，最常见）：!function(modules) { ... }({ "a1b2": fn1, "c3d4": fn2 })
 *     形式 B（数组模块表）：        !function(modules) { ... }([fn0, fn1, fn2])
 *
 * 【3 步完成 Webpack 模块扣取】
 *   第 1 步：在浏览器源码中找到加载器函数（常见特征：`installedModules = {}`、`modules[moduleId].call(...)`）；
 *   第 2 步：在加载器最后一行把内部加载函数挂到全局：
 *              globalThis.__export_module = __webpack_require__;
 *   第 3 步：只保留目标加密模块 + 它依赖的子模块，删除所有 UI/DOM/路由无关模块，
 *            最后通过 `module.exports` 暴露清晰的函数供 Python `node_runner.py` 调用。
 *
 * 【直接运行本模板自测】
 *   node toolkit/webpack_loader_template.js
 */

"use strict";

// 在 Node.js 中补一个指向 globalThis 的 window 引用，方便兼容原代码中的 window.xxx 写法
const window = globalThis;

// ============================================================================
// 第一部分：Webpack 加载器骨架（实战中从目标站点 bundle 顶部复制并精简）
// ============================================================================
!(function (modules) {
  // 模块缓存表：已经加载过的模块不再重复执行
  const installedModules = {};

  // 核心加载器函数（在混淆后的站点中常被压缩为单字母变量，例如 n / r / t / e）
  function __webpack_require__(moduleId) {
    if (installedModules[moduleId]) {
      return installedModules[moduleId].exports;
    }

    const module = (installedModules[moduleId] = {
      i: moduleId,
      l: false,
      exports: {},
    });

    if (!modules[moduleId]) {
      throw new Error(`[WebpackTemplate] 缺少依赖模块: "${moduleId}"，请回到原包中补齐该模块！`);
    }

    // 执行模块工厂函数，将 exports 与加载器注入模块内部
    modules[moduleId].call(module.exports, module, module.exports, __webpack_require__);
    module.l = true;
    return module.exports;
  }

  // 常见辅助属性（部分打包产物会调用 __webpack_require__.d / .r 定义 ESModule 导出）
  __webpack_require__.d = function (exports, name, getter) {
    if (!Object.prototype.hasOwnProperty.call(exports, name)) {
      Object.defineProperty(exports, name, { enumerable: true, get: getter });
    }
  };
  __webpack_require__.r = function (exports) {
    Object.defineProperty(exports, "__esModule", { value: true });
  };

  // >>> 关键改造点：仅需增加这一行，把内部模块加载器暴露给外部调用！ <<<
  window.__export_module = __webpack_require__;
})({
  // ==========================================================================
  // 第二部分：按需保留的最小模块字典（以下为可运行的教学示例模块）
  // 实战时替换为你在 F12 定位到的目标模块及其依赖子模块即可。
  // ==========================================================================

  // 子模块 "util_hash"：被主签名模块依赖的轻量哈希辅助函数
  util_hash: function (module, exports) {
    const crypto = require("crypto");
    exports.sha256Hex = function (text) {
      return crypto.createHash("sha256").update(String(text), "utf8").digest("hex");
    };
  },

  // 主模块 "api_signer"：演示通过 __webpack_require__("util_hash") 依赖其他模块
  api_signer: function (module, exports, __webpack_require__) {
    const { sha256Hex } = __webpack_require__("util_hash");

    exports.buildSign = function (params, salt = "demo_salt_v1") {
      const sortedKeys = Object.keys(params || {}).sort();
      const query = sortedKeys.map((k) => `${k}=${params[k]}`).join("&");
      const digest = sha256Hex(`${query}&salt=${salt}`);
      return {
        query,
        sign: digest.slice(0, 32),
      };
    };
  },
});

// ============================================================================
// 第三部分：封装成干净的 Node.js 模块导出（可直接被 toolkit/node_runner.py 调用）
// ============================================================================
const signerModule = window.__export_module("api_signer");

function signDemo(params, salt) {
  return signerModule.buildSign(params, salt);
}

module.exports = {
  signDemo,
  getWebpackModule: (moduleId) => window.__export_module(moduleId),
};

// 直接用 `node toolkit/webpack_loader_template.js` 运行时执行自检示例
if (require.main === module) {
  const result = signDemo({ page: 1, category: "books", ts: 1700000000 });
  console.log("[webpack_loader_template] 示例运行成功:", JSON.stringify(result));
}
