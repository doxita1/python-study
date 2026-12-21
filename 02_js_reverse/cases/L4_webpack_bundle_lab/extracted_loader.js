/**
 * L4 实战案例：抠取并改造后的最小 Webpack 加载器（extracted_loader.js）
 *
 * 抠取改造 3 步法（对照 target_webpack_bundle.js）：
 *   第 1 步：把加载器内部函数 r 导出到全局（var wpRequire; ... wpRequire = r;），删除 m_entry 自执行；
 *   第 2 步：剔除无关干扰模块（m_ui_header / m_ui_footer / m_analytics），只保留 m_signer 的最小依赖链：
 *            m_signer -> m_salt + m_codec + m_hash（共 4 个模块）；
 *   第 3 步：封装干净的命令行 / module.exports 出口函数，供 Python subprocess 无缝调用！
 *
 * 独立运行：
 *   node 02_js_reverse/cases/L4_webpack_bundle_lab/extracted_loader.js
 *   node 02_js_reverse/cases/L4_webpack_bundle_lab/extracted_loader.js --json '{"keyword":"爬虫接单","page":1,"ts":1700000000}'
 */

"use strict";

// ===== 第 1 步：声明全局导出变量，承接 Webpack 加载器 =====
let wpRequire = null;

!(function (e) {
  var t = {};

  function r(n) {
    if (t[n]) return t[n].exports;
    if (!e[n]) {
      // 新手友好提示：真实扣代码时若缺依赖模块，这个报错会精准告诉你缺哪个模块 ID！
      throw new Error(`[Webpack 缺模块] 找不到模块 "${n}"，请回原包补抠该模块！`);
    }
    var o = (t[n] = { i: n, l: false, exports: {} });
    e[n].call(o.exports, o, o.exports, r);
    o.l = true;
    return o.exports;
  }

  // 核心动作：把内部加载器 r 暴露出来！
  wpRequire = r;
})({
  // ===== 第 2 步：只保留最小依赖链（4 个模块，彻底剥离 UI 与埋点干扰代码）=====
  m_salt: function (t, e) {
    var parts = ["WP", "2026", "LAB", "V4"];
    e.getVersion = function () {
      return parts[3];
    };
    e.getSalt = function (page) {
      return parts.join("_") + "#P" + ((Number(page) || 1) * 7 + 13);
    };
  },

  m_codec: function (t, e) {
    e.mixEncode = function (text, maskByte) {
      var buf = Buffer.from(String(text), "utf8");
      var out = Buffer.alloc(buf.length);
      for (var i = 0; i < buf.length; i++) {
        out[i] = buf[i] ^ ((maskByte + i * 3) & 0xff);
      }
      return out.toString("base64").replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
    };
  },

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
});

// ===== 第 3 步：对外封装统一签名入口 =====
const signerModule = wpRequire("m_signer");

function signParams(params) {
  return signerModule.signRequest(params);
}

module.exports = { signParams, wpRequire };

if (require.main === module) {
  const args = process.argv.slice(2);
  const jsonIdx = args.indexOf("--json");

  if (jsonIdx !== -1) {
    const payload = JSON.parse(args[jsonIdx + 1] || "{}");
    const result = signParams(payload);
    process.stdout.write(JSON.stringify(result) + "\n");
  } else {
    const sample = { keyword: "爬虫接单", page: 1, ts: 1700000000 };
    const result = signParams(sample);
    console.log("[L4 Webpack 抠取版 | Node.js] 最小加载器导出调用成功");
    console.log(`  输入参数 : ${JSON.stringify(sample)}`);
    console.log(`  保留模块 : m_signer -> [m_salt, m_codec, m_hash] (已剥离 4 个无关模块)`);
    console.log(`  x_token  : ${result.x_token}`);
  }
}
