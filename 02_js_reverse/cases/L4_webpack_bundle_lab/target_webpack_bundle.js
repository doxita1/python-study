/**
 * L4 实战案例：模拟真实网站的 Webpack 多模块打包产物（原始目标 JS）
 *
 * 请观察真实 Webpack 打包文件的 3 大典型特征：
 *   1. 外层是一个自执行函数（IIFE）：!function(modules) { ... }({ "模块ID": function(t, e, r) {...}, ... })
 *   2. 内部有一个核心加载器函数 function r(id) { ... modules[id].call(...) }（常被压缩成 n / r / i / o）
 *   3. 业务签名模块（这里是 "m_signer"）藏在闭包内部，且层层依赖其他模块：
 *        m_signer -> 依赖 m_salt（盐值）、m_codec（自定义混淆编码）、m_hash（定制混合哈希）
 *      同时打包文件里还混杂了大量无关模块（m_ui_header / m_ui_footer / m_analytics）干扰视线！
 *
 * 本文件用于教学观察（也可直接 node 运行查看闭包内模拟生成的参考签名）。
 * 真正的抠代码成品请见同目录 extracted_loader.js！
 */

"use strict";

!(function (e) {
  // ===== Webpack 模块缓存 =====
  var t = {};

  // ===== Webpack 核心加载器（逆向时只需把它挂到全局！）=====
  function r(n) {
    if (t[n]) return t[n].exports;
    var o = (t[n] = { i: n, l: false, exports: {} });
    e[n].call(o.exports, o, o.exports, r);
    o.l = true;
    return o.exports;
  }

  r.m = e;
  r.c = t;

  // 只执行入口模块，不向全局暴露 m_signer（模拟真实站点闭包隔离）
  return r("m_entry");
})({
  // [干扰模块 1] 页面导航 UI —— 逆向签名时完全不需要抠！
  m_ui_header: function (t, e) {
    e.renderHeader = function (title) {
      return `<header>${title}</header>`;
    };
  },

  // [干扰模块 2] 页面页脚 UI —— 逆向签名时完全不需要抠！
  m_ui_footer: function (t, e) {
    e.renderFooter = function () {
      return "<footer>Copyright 2026</footer>";
    };
  },

  // [干扰模块 3] 行为埋点统计 —— 逆向签名时完全不需要抠！
  m_analytics: function (t, e) {
    e.track = function () {
      return { sent: true };
    };
  },

  // [真实依赖 1] 动态盐值与协议版本
  m_salt: function (t, e) {
    var parts = ["WP", "2026", "LAB", "V4"];
    e.getVersion = function () {
      return parts[3];
    };
    e.getSalt = function (page) {
      return parts.join("_") + "#P" + ((Number(page) || 1) * 7 + 13);
    };
  },

  // [真实依赖 2] 非标准字节混淆 + Base64 编码器（模拟魔改工具模块）
  m_codec: function (t, e) {
    e.mixEncode = function (text, maskByte) {
      var buf = Buffer.from(String(text), "utf8");
      var out = Buffer.alloc(buf.length);
      for (var i = 0; i < buf.length; i++) {
        // 简单可逆位异或 + 位置扰动（演示非标准前端编码）
        out[i] = buf[i] ^ ((maskByte + i * 3) & 0xff);
      }
      return out.toString("base64").replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
    };
  },

  // [真实依赖 3] 定制双通道混合摘要（非标准 MD5/SHA，手写 Python 费时，直接抠 Webpack 省 90% 时间！）
  m_hash: function (t, e) {
    function rotl32(val, bits) {
      return ((val << bits) | (val >>> (32 - bits))) >>> 0;
    }
    e.customDigest = function (input) {
      var bytes = Buffer.from(String(input), "utf8");
      var h1 = 0x811c9dc5;
      var h2 = 0x9e3779b9;
      for (var i = 0; i < bytes.length; i++) {
        h1 = Math.imul(h1 ^ bytes[i], 0x01000193) >>> 0;
        h2 = (rotl32(h2 ^ ((bytes[i] + i) & 0xff), 7) + h1) >>> 0;
      }
      h1 = (h1 ^ (h2 >>> 11)) >>> 0;
      h2 = Math.imul(h2 ^ (h1 >>> 13), 0x85ebca6b) >>> 0;
      return h1.toString(16).padStart(8, "0") + h2.toString(16).padStart(8, "0");
    };
  },

  // [核心目标模块] 请求签名器：串联 m_salt + m_codec + m_hash
  m_signer: function (t, e, r) {
    var saltMod = r("m_salt");
    var codecMod = r("m_codec");
    var hashMod = r("m_hash");

    e.signRequest = function (params) {
      var keyword = String(params.keyword || "");
      var page = Number(params.page || 1);
      var ts = Number(params.ts || Math.floor(Date.now() / 1000));

      var salt = saltMod.getSalt(page);
      var version = saltMod.getVersion();
      var canonical = `kw=${keyword}&page=${page}&ts=${ts}&salt=${salt}`;

      var digest = hashMod.customDigest(canonical);
      var packed = codecMod.mixEncode(`${version}|${digest}|${ts}`, page + 0x2a);

      return {
        x_token: `${version.toLowerCase()}.${digest}.${packed}`,
        digest: digest,
        version: version,
        ts: ts,
      };
    };
  },

  // [入口模块] 模拟浏览器页面加载完成后的内部调用
  m_entry: function (t, e, r) {
    var ui = r("m_ui_header");
    var analytics = r("m_analytics");
    var signer = r("m_signer");

    ui.renderHeader("Webpack 逆向靶场");
    analytics.track("page_load");

    // 固定基准样本，方便与 extracted_loader.js 交叉核对 100% 一致
    var demoRes = signer.signRequest({
      keyword: "爬虫接单",
      page: 1,
      ts: 1700000000,
    });

    if (require.main === module) {
      console.log("[L4 Webpack 原始包] 模拟浏览器闭包执行完成（内部模块未暴露到全局）");
      console.log(`  基准样本 x_token : ${demoRes.x_token}`);
      console.log("  下一步操作       : 请运行 extracted_loader.js 或 demo.py 体验抠出的加载器调用");
    }
  },
});
