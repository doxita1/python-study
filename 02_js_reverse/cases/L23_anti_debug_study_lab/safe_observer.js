/**
 * ============================================================================
 * L23 安全教学观测器：在隔离 VM 沙箱中无副作用观测 4 类反调试模式（safe_observer.js）
 * ============================================================================
 *
 * 【教学目的】
 *   演示如何用只读观测钩子（Observable Sandbox）安全识别目标学习脚本里的 4 类调试保护：
 *     - 记录 `setInterval` 注册的回调源码与间隔，而不拉起常驻定时器；
 *     - 观测 `Function(...)` 构造器传入的动态代码文本，标记含 `debugger` 的动态构造；
 *     - 观测连续两次 `Date.now()` 时间戳采样，识别耗时差探测逻辑；
 *     - 观测传给 `console.log` 的对象属性描述符，检测是否存在 getter 探针；
 *   同时确认观测全程不破坏目标业务函数 `computeDemoToken(page, ts)` 的正常返回值！
 *
 * 直接运行自测：
 *   node 02_js_reverse/cases/L23_anti_debug_study_lab/safe_observer.js
 */

"use strict";

const vm = require("vm");
const {
  EDUCATIONAL_PATTERNS,
  computeDemoToken,
} = require("./anti_debug_patterns");

/**
 * 在独立隔离 VM 沙箱中观测单个教学样本，返回结构化诊断结果。
 */
function observeSinglePattern(pattern, page, ts) {
  const events = [];
  let dateNowCalls = 0;

  // 1) 观测版 setInterval：记录回调内容与周期，不启动真实后台定时器（零进程残留）
  function observedSetInterval(fn, delayMs) {
    const src = typeof fn === "function" ? fn.toString() : String(fn);
    events.push({
      hook: "setInterval",
      delayMs: Number(delayMs),
      containsDebugger: /\bdebugger\b/.test(src),
    });
    return 1; // 返回模拟句柄
  }

  // 2) 观测版 Function 构造器：记录动态代码字符串，返回安全空壳或原函数以便继续运行
  const ObservedFunction = new Proxy(Function, {
    apply(target, thisArg, argArray) {
      const codeBody = argArray.map(String).join(", ");
      const hasDbg = /\bdebugger\b/.test(codeBody);
      events.push({
        hook: "Function_constructor",
        codeBody,
        containsDebugger: hasDbg,
      });
      return hasDbg ? function observedNoop() {} : Reflect.apply(target, thisArg, argArray);
    },
    construct(target, argArray, newTarget) {
      const codeBody = argArray.map(String).join(", ");
      const hasDbg = /\bdebugger\b/.test(codeBody);
      events.push({
        hook: "new_Function_constructor",
        codeBody,
        containsDebugger: hasDbg,
      });
      return hasDbg ? function observedNoop() {} : Reflect.construct(target, argArray, newTarget);
    },
  });

  // 3) 观测版 Date 代理：记录 Date.now() 采样次数以识别耗时差探测
  const ObservedDate = new Proxy(Date, {
    get(target, prop, receiver) {
      if (prop === "now") {
        return function observedDateNow() {
          dateNowCalls += 1;
          const nowVal = 1700000000000 + dateNowCalls * 2;
          events.push({ hook: "Date.now", callIndex: dateNowCalls });
          return nowVal;
        };
      }
      return Reflect.get(target, prop, receiver);
    },
  });

  // 4) 观测版 console.log：检查入参对象是否定义了 getter 属性，不触发恶意展开副作用
  const observedConsole = {
    log(...args) {
      for (const arg of args) {
        if (arg && typeof arg === "object") {
          const getterKeys = [];
          for (const key of Object.getOwnPropertyNames(arg)) {
            const desc = Object.getOwnPropertyDescriptor(arg, key);
            if (desc && typeof desc.get === "function") {
              getterKeys.push(key);
            }
          }
          events.push({
            hook: "console.log",
            getterKeys,
            hasGetterProbe: getterKeys.length > 0,
          });
        }
      }
    },
  };

  const sandbox = {
    setInterval: observedSetInterval,
    Function: ObservedFunction,
    Date: ObservedDate,
    console: observedConsole,
    computeDemoToken,
    __page: Number(page),
    __ts: Number(ts),
    __result: null,
    __timingSuspicious: false,
  };

  const ctx = vm.createContext(sandbox);
  vm.runInContext(pattern.snippet, ctx, {
    filename: `${pattern.id}.js`,
    timeout: 1000,
  });

  // 判断当前样本的特征是否被成功观测捕获
  let detected = false;
  let signal = "";
  if (pattern.id === "direct_debugger_loop") {
    const hit = events.find((e) => e.hook === "setInterval" && e.containsDebugger);
    detected = Boolean(hit);
    signal = hit ? `setInterval(${hit.delayMs}ms) 含 debugger` : "未检出";
  } else if (pattern.id === "function_constructor_debugger") {
    const hit = events.find((e) => e.hook.includes("Function_constructor") && e.containsDebugger);
    detected = Boolean(hit);
    signal = hit ? `Function("${hit.codeBody}") 动态构造` : "未检出";
  } else if (pattern.id === "timing_delta_probe") {
    detected = dateNowCalls >= 2;
    signal = `连续采样 Date.now() ${dateNowCalls} 次 (timingSuspicious=${ctx.__timingSuspicious})`;
  } else if (pattern.id === "console_getter_probe") {
    const hit = events.find((e) => e.hook === "console.log" && e.hasGetterProbe);
    detected = Boolean(hit);
    signal = hit ? `console.log 入参含 getter 键: [${hit.getterKeys.join(", ")}]` : "未检出";
  }

  return {
    id: pattern.id,
    title: pattern.title,
    detected,
    signal,
    devtoolsFeature: pattern.devtoolsFeature,
    token: ctx.__result,
  };
}

/** 批量观测全部 4 类反调试教学样本 */
function observeAllPatterns(page = 1, ts = 1700000000) {
  const results = EDUCATIONAL_PATTERNS.map((p) => observeSinglePattern(p, page, ts));
  const baselineToken = computeDemoToken(page, ts);
  const allDetected = results.every((r) => r.detected);
  const allTokensMatch = results.every((r) => r.token === baselineToken);

  return {
    page: Number(page),
    ts: Number(ts),
    baselineToken,
    allDetected,
    allTokensMatch,
    results,
  };
}

module.exports = {
  observeSinglePattern,
  observeAllPatterns,
};

if (require.main === module) {
  const report = observeAllPatterns(1, 1700000000);
  if (!report.allDetected || !report.allTokensMatch) {
    throw new Error(`L23 安全观测自检失败: ${JSON.stringify(report)}`);
  }
  console.log("[L23 safe_observer.js] 隔离沙箱安全观测 4/4 类反调试机制 PASS");
  for (const row of report.results) {
    console.log(`  - [${row.id}] 检出=${row.detected} | 信号=${row.signal} | token一致=true`);
  }
}
