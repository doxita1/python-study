/**
 * ============================================================================
 * L28 毕业综合靶场 A：政企招投标 Webpack 模块包（portal-sign + AES-128-CBC 解密）
 * ============================================================================
 *
 * 对照《年假作业合集》中“福建公共资源交易平台 + 山西政采”高频真实架构：
 *   - 内部采用典型 Webpack 模块加载器（__webpack_require__ + 5 个分工模块）；
 *   - 请求头 `portal-sign`：参数按 key 排序拼串 + 固定平台盐值 + 时间戳 -> MD5().toUpperCase()；
 *   - 响应体 `{"Code": 200, "Data": "<Base64 AES-128-CBC>"}`：前端调用解密模块还原招标公告列表。
 *
 * 本模块同时支持：
 *   1. `node webpack_portal_signer.js` 直接自测；
 *   2. 被 Python `PersistentNodeWorker`（toolkit/node_sign_server.py）一次常驻加载、零重启开销高速签 5 页！
 */

"use strict";

const crypto = require("crypto");

// 模拟从目标政企站抠出的精简 Webpack 5 模块包（仅保留最小依赖图）
const portalApp = (function webpackBootstrap(modules) {
  const installedModules = {};

  function __webpack_require__(moduleId) {
    if (installedModules[moduleId]) {
      return installedModules[moduleId].exports;
    }
    const module = (installedModules[moduleId] = {
      id: moduleId,
      loaded: false,
      exports: {},
    });
    modules[moduleId].call(module.exports, module, module.exports, __webpack_require__);
    module.loaded = true;
    return module.exports;
  }

  return __webpack_require__("m_entry");
})({
  // 模块 1：平台常量配置（盐值、AES-128 Key 与 IV）
  m_cfg(module) {
    module.exports = {
      PORTAL_SALT: "FJ_SX_PORTAL_SALT_2026",
      AES_KEY: Buffer.from("L28_GOV_BID_KEY6", "utf8"),
      AES_IV: Buffer.from("L28_GOV_BID_IV06", "utf8"),
    };
  },

  // 模块 2：规范化参数拼接（过滤空值 + key 字典序排序）
  m_canon(module) {
    module.exports = function buildCanonical(params) {
      const keys = Object.keys(params || {})
        .filter((k) => params[k] !== undefined && params[k] !== null && params[k] !== "")
        .sort();
      return keys.map((k) => `${k}=${params[k]}`).join("&");
    };
  },

  // 模块 3：大写 MD5 portal-sign 生成器
  m_md5(module, _exports, __webpack_require__) {
    const cfg = __webpack_require__("m_cfg");
    const buildCanonical = __webpack_require__("m_canon");
    module.exports = function makePortalSign(params, ts) {
      const canon = buildCanonical(params);
      const raw = `${canon}&ts=${Number(ts)}&salt=${cfg.PORTAL_SALT}`;
      return crypto.createHash("md5").update(raw, "utf8").digest("hex").toUpperCase();
    };
  },

  // 模块 4：AES-128-CBC 响应密文解密器
  m_aes(module, _exports, __webpack_require__) {
    const cfg = __webpack_require__("m_cfg");
    module.exports = {
      encryptData(obj) {
        const cipher = crypto.createCipheriv("aes-128-cbc", cfg.AES_KEY, cfg.AES_IV);
        const enc = Buffer.concat([cipher.update(JSON.stringify(obj), "utf8"), cipher.final()]);
        return enc.toString("base64");
      },
      decryptData(cipherB64) {
        const raw = Buffer.from(String(cipherB64), "base64");
        const decipher = crypto.createDecipheriv("aes-128-cbc", cfg.AES_KEY, cfg.AES_IV);
        const plain = Buffer.concat([decipher.update(raw), decipher.final()]).toString("utf8");
        return JSON.parse(plain);
      },
    };
  },

  // 模块 5：对外业务门面
  m_entry(module, _exports, __webpack_require__) {
    const makePortalSign = __webpack_require__("m_md5");
    const aesMod = __webpack_require__("m_aes");
    module.exports = {
      signPortalRequest(params, ts) {
        const tsNum = Number(ts);
        const portalSign = makePortalSign(params, tsNum);
        return {
          "portal-sign": portalSign,
          "X-Ts": String(tsNum),
        };
      },
      encryptPortalData: aesMod.encryptData,
      decryptPortalData: aesMod.decryptData,
    };
  },
});

module.exports = portalApp;

if (require.main === module) {
  const sampleParams = { kind: "GCJS", pageNo: 1, pageSize: 5 };
  const hdrs = portalApp.signPortalRequest(sampleParams, 1700000000);
  const enc = portalApp.encryptPortalData({ records: [{ id: "BID-01", title: "市政道路改造招标公告" }] });
  const dec = portalApp.decryptPortalData(enc);
  if (dec.records[0].id !== "BID-01" || hdrs["portal-sign"].length !== 32) {
    throw new Error("Webpack portal signer self-test failed!");
  }
  console.log("[L28 webpack_portal_signer.js] Webpack 5模块 portal-sign + AES 解密自测 PASS");
  console.log(`  portal-sign : ${hdrs["portal-sign"]} (大写32位MD5)`);
  console.log(`  密文还原    : ${dec.records[0].id} | ${dec.records[0].title}`);
}
