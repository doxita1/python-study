/**
 * ============================================================================
 * Drill 4 配套迷你 Webpack 多模块包（static/mini_webpack.js）
 * ============================================================================
 *
 * 刻意包含 8 个业务干扰模块（decoy_*） + 2 个真正参与加密的模块：
 *   - "wp_hash_core"     : 负责拼接盐值并调用 SHA-256
 *   - "wp_search_signer" : 负责规范化查询参数并截断生成 40 位 X-Wp-Sign
 *
 * 【Chrome DevTools 条件断点收集实战】
 *   在下方 `__webpack_require__(moduleId)` 第一行右键 -> Add conditional breakpoint：
 *     (window._mods = window._mods || {}, window._mods[moduleId] = modules[moduleId], false)
 *   点击页面「发起 Drill 4 Webpack 请求」后，在 Console 执行 `Object.keys(window._mods)`
 *   即可发现 10 个模块中只有 ["wp_search_signer", "wp_hash_core"] 真正被调用！
 */

(function (globalObj) {
  "use strict";

  const modules = {};
  const installedModules = {};

  function __webpack_require__(moduleId) {
    // >>> 在这一行下条件断点收集被真实调用的模块！ <<<
    if (installedModules[moduleId]) {
      return installedModules[moduleId].exports;
    }
    const module = (installedModules[moduleId] = {
      i: moduleId,
      l: false,
      exports: {},
    });
    if (!modules[moduleId]) {
      throw new Error(`[PlaygroundWebpack] 缺少模块: ${moduleId}`);
    }
    modules[moduleId].call(module.exports, module, module.exports, __webpack_require__);
    module.l = true;
    return module.exports;
  }

  function pushChunk(chunkTuple) {
    const chunkModules = chunkTuple[1] || {};
    for (const id of Object.keys(chunkModules)) {
      modules[id] = chunkModules[id];
    }
  }

  // 模拟真实站点的 window.webpackChunkPlayground.push([[chunkId], { ... }])
  const chunkArray = (globalObj.webpackChunkPlayground = globalObj.webpackChunkPlayground || []);
  chunkArray.push = function (tuple) {
    pushChunk(tuple);
    return Array.prototype.push.call(this, tuple);
  };

  // Chunk 1：8 个干扰模块（UI / 埋点 / 路由 / 格式化等，与加密完全无关）
  chunkArray.push([
    ["chunk_decoy_ui"],
    {
      decoy_ui_01: function (m, e) { e.renderBanner = () => "banner"; },
      decoy_ui_02: function (m, e) { e.formatPrice = (n) => `¥${Number(n).toFixed(2)}`; },
      decoy_ui_03: function (m, e) { e.trackClick = (k) => ({ event: "click", k }); },
      decoy_ui_04: function (m, e) { e.debounce = (fn) => fn; },
      decoy_ui_05: function (m, e) { e.getTheme = () => "dark"; },
      decoy_ui_06: function (m, e) { e.truncate = (s, n) => String(s).slice(0, n); },
      decoy_ui_07: function (m, e) { e.noopLogger = () => null; },
      decoy_router_08: function (m, e) { e.currentRoute = () => "/search"; },
    },
  ]);

  // Chunk 2：2 个真正执行签名计算的加密模块
  chunkArray.push([
    ["chunk_crypto_core"],
    {
      wp_hash_core: function (module, exports) {
        exports.saltedDigest = function (text) {
          const core = globalObj.PlaygroundCore;
          const salt = "chunk_salt_88";
          return core.sha256Hex(`${text}|${salt}`);
        };
      },
      wp_search_signer: function (module, exports, __webpack_require__) {
        const hashCore = __webpack_require__("wp_hash_core");
        exports.signSearch = function (keyword, page, ts) {
          const raw = `wp4|${keyword}|${page}|${ts}`;
          return hashCore.saltedDigest(raw).slice(0, 40);
        };
      },
    },
  ]);

  async function runDrill4(keyword, page) {
    const outEl = document.getElementById("outDrill4");
    const ts = String(Math.floor(Date.now() / 1000));
    // 每次触发前清空缓存表（模拟首次加载或 c={} 场景），确保条件断点每次都能抓到两个核心模块
    delete installedModules.wp_search_signer;
    delete installedModules.wp_hash_core;

    const signer = __webpack_require__("wp_search_signer");
    const wpSign = signer.signSearch(keyword, page, ts);

    const url = `/api/drill4/webpack-search?keyword=${encodeURIComponent(keyword)}&page=${encodeURIComponent(page)}`;
    const resp = await fetch(url, {
      headers: {
        "X-Wp-Ts": ts,
        "X-Wp-Sign": wpSign,
      },
    });
    const data = await resp.json();
    outEl.textContent =
      `HTTP ${resp.status}\n` +
      `X-Wp-Ts   = ${ts}\n` +
      `X-Wp-Sign = ${wpSign}\n` +
      `总模块数: ${Object.keys(modules).length} (干扰 8 + 真实签名 2)\n\n` +
      JSON.stringify(data, null, 2);
  }

  globalObj.PlaygroundWebpack = {
    runDrill4,
    totalModules: () => Object.keys(modules).length,
  };

  if (typeof document !== "undefined") {
    document.addEventListener("DOMContentLoaded", () => {
      const b4 = document.getElementById("btnDrill4");
      if (b4) {
        b4.addEventListener("click", () => {
          const kw = (document.getElementById("d4Keyword").value || "python").trim();
          runDrill4(kw, 1);
        });
      }
    });
  }
})(typeof window !== "undefined" ? window : globalThis);
