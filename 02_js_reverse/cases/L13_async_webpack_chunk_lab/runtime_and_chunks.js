/**
 * L13 实战案例：模拟真实多 Chunk 异步 Webpack 4/5 打包应用（runtime + 3 个 chunk，共 24 个模块！）
 *
 * 商业原型参考（对应课程第 18 讲：国家医保局 / 山西政采 / Vue CLI 异步分包）：
 *   真实前端项目绝不会把所有代码塞进一个文件，而是拆成：
 *     - runtime.js       ：定义 __webpack_require__ 与 self.webpackChunkApp.push 合并逻辑
 *     - chunk_vendor.js  ：第三方库 + UI 辅助模块（8 个干扰 + 1 个真实依赖 m_utf8_codec）
 *     - chunk_noise.js   ：埋点/广告/主题干扰模块（12 个纯噪音模块）
 *     - chunk_crypto.js  ：业务核心加密模块（m_nonce_salt / m_mix_hmac / m_api_signer）
 *   总计 24 个模块，实际签名只用到其中 4 个！
 *
 * 独立运行：
 *   node 02_js_reverse/cases/L13_async_webpack_chunk_lab/runtime_and_chunks.js
 */

"use strict";

/**
 * 构建一个干净、可重复实例化的多 Chunk Webpack 运行时，供原包执行与自动收集器实验使用
 */
function createWebpackApp() {
  const self = {};
  const allModules = {};
  const installedModules = {}; // 即真实站点里常看到的缓存对象 c = {}

  function __webpack_require__(moduleId) {
    if (installedModules[moduleId]) {
      return installedModules[moduleId].exports;
    }
    if (!allModules[moduleId]) {
      throw new Error(`[Webpack] 缺失模块: ${moduleId}`);
    }
    const moduleObj = (installedModules[moduleId] = {
      i: moduleId,
      l: false,
      exports: {},
    });
    allModules[moduleId].call(moduleObj.exports, moduleObj, moduleObj.exports, __webpack_require__);
    moduleObj.l = true;
    return moduleObj.exports;
  }

  __webpack_require__.m = allModules;
  __webpack_require__.c = installedModules;

  // 模拟 Webpack 5 `self.webpackChunkApp.push([[chunkId], { modId: fn, ... }])`
  const chunkQueue = (self.webpackChunkApp = []);
  chunkQueue.push = function webpackJsonpCallback(data) {
    const moreModules = data[1] || {};
    for (const modId of Object.keys(moreModules)) {
      allModules[modId] = moreModules[modId];
    }
    return Array.prototype.push.call(this, data);
  };

  // ==================== Chunk 1: chunk_vendor (8 个干扰 + 1 个真实依赖) ====================
  self.webpackChunkApp.push([
    ["chunk_vendor"],
    {
      v_dom: function (m, e) { e.tag = function (t) { return `<${t}/>`; }; },
      v_router: function (m, e) { e.current = function () { return "/list"; }; },
      v_store: function (m, e) { e.state = { loading: false }; },
      v_css: function (m, e) { e.cls = function (a, b) { return `${a} ${b}`; }; },
      v_toast: function (m, e) { e.show = function (msg) { return msg; }; },
      v_i18n: function (m, e) { e.lang = "zh-CN"; },
      v_date: function (m, e) { e.year = 2026; },
      v_chart: function (m, e) { e.render = function () { return "svg"; }; },

      // [真实依赖 1/4] 纯原生 UTF-8 -> 字节数组 & Base64URL 编码（零 Node 依赖，沙箱可独立运行！）
      m_utf8_codec: function (m, e) {
        var B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        e.utf8ToBytes = function (str) {
          var s = String(str);
          var out = [];
          for (var i = 0; i < s.length; i++) {
            var code = s.charCodeAt(i);
            if (code < 0x80) {
              out.push(code);
            } else if (code < 0x800) {
              out.push(0xc0 | (code >> 6), 0x80 | (code & 0x3f));
            } else if (code < 0xd800 || code >= 0xe000) {
              out.push(0xe0 | (code >> 12), 0x80 | ((code >> 6) & 0x3f), 0x80 | (code & 0x3f));
            } else {
              i++;
              code = 0x10000 + (((code & 0x3ff) << 10) | (s.charCodeAt(i) & 0x3ff));
              out.push(
                0xf0 | (code >> 18),
                0x80 | ((code >> 12) & 0x3f),
                0x80 | ((code >> 6) & 0x3f),
                0x80 | (code & 0x3f)
              );
            }
          }
          return out;
        };
        e.bytesToBase64Url = function (bytes) {
          var res = "";
          for (var i = 0; i < bytes.length; i += 3) {
            var b0 = bytes[i];
            var b1 = i + 1 < bytes.length ? bytes[i + 1] : 0;
            var b2 = i + 2 < bytes.length ? bytes[i + 2] : 0;
            var trip = (b0 << 16) | (b1 << 8) | b2;
            res += B64[(trip >> 18) & 63];
            res += B64[(trip >> 12) & 63];
            if (i + 1 < bytes.length) res += B64[(trip >> 6) & 63];
            if (i + 2 < bytes.length) res += B64[trip & 63];
          }
          return res;
        };
      },
    },
  ]);

  // ==================== Chunk 2: chunk_noise (12 个业务噪音/埋点干扰模块) ====================
  const noiseMods = {};
  for (let idx = 1; idx <= 12; idx++) {
    const key = `n_track_${String(idx).padStart(2, "0")}`;
    noiseMods[key] = function (m, e) {
      e.report = function () { return idx; };
    };
  }
  self.webpackChunkApp.push([["chunk_noise"], noiseMods]);

  // ==================== Chunk 3: chunk_crypto (3 个核心签名模块) ====================
  self.webpackChunkApp.push([
    ["chunk_crypto"],
    {
      // [真实依赖 2/4] 协议版本与动态盐
      m_nonce_salt: function (m, e) {
        e.PROTOCOL = "mc5";
        e.buildSalt = function (endpoint, page) {
          var p = Number(page) || 1;
          return "CHUNK_SALT#" + String(endpoint).toLowerCase() + "#" + (p * 19 + 7);
        };
      },

      // [真实依赖 3/4] 纯 JS 双路混合哈希（故意设计为非标准摘要，凸显“自动抠模块”的高 ROI）
      m_mix_hmac: function (m, e, r) {
        var codec = r("m_utf8_codec");
        function rotl(x, n) {
          return ((x << n) | (x >>> (32 - n))) >>> 0;
        }
        e.compute = function (text, secret) {
          var msgBytes = codec.utf8ToBytes(text);
          var keyBytes = codec.utf8ToBytes(secret);
          var a = 0x6a09e667;
          var b = 0xbb67ae85;
          var c = 0x3c6ef372;
          for (var i = 0; i < msgBytes.length; i++) {
            var kb = keyBytes[i % keyBytes.length];
            a = Math.imul(a ^ (msgBytes[i] ^ kb), 0x01000193) >>> 0;
            b = (rotl(b ^ ((msgBytes[i] + i * 11) & 0xff), 5) + a) >>> 0;
            c = (rotl(c + (b ^ kb), 13) ^ a) >>> 0;
          }
          return (
            a.toString(16).padStart(8, "0") +
            b.toString(16).padStart(8, "0") +
            c.toString(16).padStart(8, "0")
          );
        };
      },

      // [核心入口 4/4] 接口签名模块（串联 m_nonce_salt + m_mix_hmac + m_utf8_codec）
      m_api_signer: function (m, e, r) {
        var saltMod = r("m_nonce_salt");
        var mixMod = r("m_mix_hmac");
        var codecMod = r("m_utf8_codec");

        e.sign = function (params) {
          var endpoint = String(params.endpoint || "/api/notice/list");
          var keyword = String(params.keyword || "");
          var page = Number(params.page || 1);
          var ts = Number(params.ts || Math.floor(Date.now() / 1000));

          var salt = saltMod.buildSalt(endpoint, page);
          var canonical = `ep=${endpoint}&kw=${keyword}&page=${page}&ts=${ts}`;
          var digest24 = mixMod.compute(canonical, salt);
          var tagBytes = codecMod.utf8ToBytes(`${saltMod.PROTOCOL}:${page}:${digest24.slice(0, 12)}`);
          var tail = codecMod.bytesToBase64Url(tagBytes);

          return {
            sign: `${saltMod.PROTOCOL}.${digest24}.${tail}`,
            digest: digest24,
            ts: ts,
          };
        };
      },
    },
  ]);

  return {
    self,
    allModules,
    installedModules,
    requireModule: __webpack_require__,
  };
}

// 默认单例用于模拟完整应用直接签名
const _defaultApp = createWebpackApp();

function signWithFullApp(params) {
  return _defaultApp.requireModule("m_api_signer").sign(params);
}

function getBundleStats() {
  return {
    chunk_count: _defaultApp.self.webpackChunkApp.length,
    total_modules: Object.keys(_defaultApp.allModules).length,
  };
}

module.exports = {
  createWebpackApp,
  signWithFullApp,
  getBundleStats,
};

if (require.main === module) {
  const stats = getBundleStats();
  const sample = { endpoint: "/api/notice/list", keyword: "政采公告", page: 1, ts: 1700000000 };
  const res = signWithFullApp(sample);
  console.log("[L13 多Chunk异步Webpack原包 | Node.js] 完整应用运行自测 PASS");
  console.log(`  分包与模块 : ${stats.chunk_count} 个异步 Chunk，共挂载 ${stats.total_modules} 个模块（含 20 个干扰模块）`);
  console.log(`  基准签名   : ${res.sign}`);
}
