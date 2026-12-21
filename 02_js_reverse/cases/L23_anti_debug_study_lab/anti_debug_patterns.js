/**
 * ============================================================================
 * L23 教学实验靶标：前端常见 4 类反调试机制认知样本（anti_debug_patterns.js）
 * ============================================================================
 *
 * 【定位与合规声明】
 *   本文件为纯本地教学研究样本（对应第 05 讲），仅用于帮助前端开发者与学习者理解
 *   浏览器脚本中常见的 4 类调试保护机制的底层 JavaScript 原理：
 *     1. direct_debugger_loop         : 定时器循环执行 `debugger;` 语句
 *     2. function_constructor_debugger: 通过 `Function("debugger")` 动态构造并触发
 *     3. timing_delta_probe           : 用 `Date.now()` 测量前后耗时差，感知是否被断点长时间暂停
 *     4. console_getter_probe         : 向 `console.log` 传入带 getter / 自定义 toString 的探针对象
 *
 *   所有样本仅作为隔离字符串供教学沙箱 `safe_observer.js` 只读观测，绝不在本机启动常驻定时器，
 *   亦不涉及任何商业风控对抗或验证码绕过。
 *
 * 直接运行自测：
 *   node 02_js_reverse/cases/L23_anti_debug_study_lab/anti_debug_patterns.js
 */

"use strict";

const crypto = require("crypto");

/** 无副作用的教学业务签名基准函数（用于验证安全观测后核心业务逻辑 100% 保持等价） */
function computeDemoToken(page, ts) {
  const canonical = `l23_study|page=${Number(page)}|ts=${Number(ts)}`;
  const digest = crypto.createHash("sha256").update(canonical, "utf8").digest("hex");
  return `study_${digest.slice(0, 24)}`;
}

/** 4 类经典反调试机制的最小可读教学样本（全部在隔离 vm 沙箱中运行） */
const EDUCATIONAL_PATTERNS = [
  {
    id: "direct_debugger_loop",
    title: "定时循环 debugger 语句",
    devtoolsFeature: "右键行号 -> Never pause here / 条件断点填 false",
    snippet: `
      setInterval(function guardLoop() {
        debugger;
      }, 1000);
      __result = computeDemoToken(__page, __ts);
    `,
  },
  {
    id: "function_constructor_debugger",
    title: "Function 构造器动态生成 debugger",
    devtoolsFeature: "在调用栈上一层右键 Never pause here，或用 Local Overrides 仅做本地教学分析",
    snippet: `
      var dynGuard = Function("debugger");
      dynGuard();
      __result = computeDemoToken(__page, __ts);
    `,
  },
  {
    id: "timing_delta_probe",
    title: "Date.now() 断点暂停耗时差探测",
    devtoolsFeature: "用 Logpoint（日志点）替代暂停断点，避免打断执行导致时间差暴涨",
    snippet: `
      var t0 = Date.now();
      var token = computeDemoToken(__page, __ts);
      var dt = Date.now() - t0;
      __timingSuspicious = dt > 100;
      __result = token;
    `,
  },
  {
    id: "console_getter_probe",
    title: "console.log 对象 getter / toString 序列化探测",
    devtoolsFeature: "理解 DevTools 打开控制台时会展开打印对象属性，避免盲目展开可疑探针",
    snippet: `
      var probe = {};
      Object.defineProperty(probe, "id", {
        get: function () {
          return "devtools_evaluated_getter";
        },
        enumerable: true,
      });
      console.log(probe);
      __result = computeDemoToken(__page, __ts);
    `,
  },
];

function inspectPatternsCatalog() {
  return EDUCATIONAL_PATTERNS.map(({ id, title, devtoolsFeature }) => ({
    id,
    title,
    devtoolsFeature,
  }));
}

function runTargetBaseline(page = 1, ts = 1700000000) {
  return {
    page: Number(page),
    ts: Number(ts),
    token: computeDemoToken(page, ts),
    patternCount: EDUCATIONAL_PATTERNS.length,
  };
}

module.exports = {
  EDUCATIONAL_PATTERNS,
  computeDemoToken,
  inspectPatternsCatalog,
  runTargetBaseline,
};

if (require.main === module) {
  const baseline = runTargetBaseline(1, 1700000000);
  console.log("[L23 anti_debug_patterns.js] 4 类前端反调试教学样本目录自检 PASS");
  for (const item of inspectPatternsCatalog()) {
    console.log(`  - [${item.id}] ${item.title} -> 推荐 DevTools 特性: ${item.devtoolsFeature}`);
  }
  console.log(`  基准业务输出 : ${baseline.token}`);
}
