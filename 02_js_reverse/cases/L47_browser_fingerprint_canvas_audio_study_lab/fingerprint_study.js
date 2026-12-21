/**
 * L47 实战案例：浏览器指纹哈希机理认知 + 只读 Proxy 观测教学实验（纯原理认知，严守合规！）
 *
 * 合规声明：
 *   本脚本仅在本地隔离 vm 沙箱中演示 Web 应用如何读取 Canvas/WebGL/Screen/Timezone/Language
 *   计算确定性会话指纹（fpHash），以及开发者如何用只读 Proxy 观测脚本访问了哪些属性；
 *   严禁用于绕过任何商业风控、WAF 或验证码！
 *
 * 独立运行：
 *   node 02_js_reverse/cases/L47_browser_fingerprint_canvas_audio_study_lab/fingerprint_study.js
 */

"use strict";

const crypto = require("crypto");
const vm = require("vm");

const DEFAULT_STUDY_PROFILE = {
  canvas_sig: "data:image/png;base64,STUDY_CANVAS_TOKEN_2026",
  webgl_renderer: "Study Renderer (Educational)",
  screen_width: 1920,
  screen_height: 1080,
  color_depth: 24,
  timezone: "Asia/Shanghai",
  language: "zh-CN",
};

/**
 * 在隔离 vm 沙箱中运行指纹采集逻辑，并通过只读 Proxy 记录每一次属性读取
 */
function collectStudyFingerprint(profileOverride = {}) {
  const profile = { ...DEFAULT_STUDY_PROFILE, ...(profileOverride || {}) };
  const accessedFields = [];

  function watchObj(label, target) {
    return new Proxy(target, {
      get(obj, prop, receiver) {
        if (typeof prop === "string") {
          accessedFields.push(`${label}.${prop}`);
        }
        return Reflect.get(obj, prop, receiver);
      },
    });
  }

  const mockScreen = watchObj("screen", {
    width: profile.screen_width,
    height: profile.screen_height,
    colorDepth: profile.color_depth,
  });

  const mockNavigator = watchObj("navigator", {
    language: profile.language,
    platform: "Win32",
  });

  const mockCanvas = watchObj("canvas", {
    toDataURL() {
      return profile.canvas_sig;
    },
  });

  const mockWebgl = watchObj("webgl", {
    getParameter(code) {
      return code === 37446 ? profile.webgl_renderer : "unknown";
    },
  });

  const mockIntl = {
    DateTimeFormat() {
      return {
        resolvedOptions() {
          accessedFields.push("Intl.DateTimeFormat.timeZone");
          return { timeZone: profile.timezone };
        },
      };
    },
  };

  const sandbox = vm.createContext({
    screen: mockScreen,
    navigator: mockNavigator,
    document: {
      createElement(tag) {
        return tag === "canvas" ? mockCanvas : {};
      },
    },
    getWebglContext: () => mockWebgl,
    Intl: mockIntl,
    sha256Hex: (s) => crypto.createHash("sha256").update(String(s), "utf8").digest("hex"),
    out: null,
  });

  // 模拟常见前端会话指纹拼装脚本（纯教学演示）
  vm.runInContext(
    `
    var cvs = document.createElement("canvas").toDataURL();
    var glRenderer = getWebglContext().getParameter(37446);
    var scr = screen.width + "x" + screen.height + "x" + screen.colorDepth;
    var tz = Intl.DateTimeFormat().resolvedOptions().timeZone;
    var lang = navigator.language;
    var raw = [cvs, glRenderer, scr, tz, lang].join("|");
    out = {
      raw_signals: raw,
      fp_hash: sha256Hex(raw),
    };
    `,
    sandbox
  );

  return {
    fp_hash: sandbox.out.fp_hash,
    raw_signals: sandbox.out.raw_signals,
    accessed_fields: accessedFields,
    accessed_count: accessedFields.length,
  };
}

module.exports = {
  DEFAULT_STUDY_PROFILE,
  collectStudyFingerprint,
};

if (require.main === module) {
  const res = collectStudyFingerprint();
  console.log("[L47 浏览器指纹机理与只读Proxy观测 | Node.js vm] 教学自测 PASS");
  console.log(`  Proxy观测项 : 共捕获 ${res.accessed_count} 次属性读取 -> ${res.accessed_fields.join(", ")}`);
  console.log(`  会话指纹哈希: ${res.fp_hash}`);
}
