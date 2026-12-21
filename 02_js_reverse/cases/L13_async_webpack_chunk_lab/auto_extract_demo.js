/**
 * L13 实战案例：Webpack 自动模块收集器（清缓存 c={} + Hook __webpack_require__）
 *
 * 对应第 18 讲高手绝招：
 *   当网站把 24 个（真实站点往往 500+ 个！）模块分散在多个异步 Chunk 里时，
 *   人工顺着报错一个一个补模块太慢！
 *   正确做法：
 *     1. 清空模块缓存 `c = {}`（防止已加载的模块绕过加载器直接走缓存！）
 *     2. 在加载器入口挂 Hook：`collected[id] = allModules[id]`
 *     3. 触发一次目标签名函数 -> 自动录下本次执行经过的最小依赖链（24 -> 4 个模块！）
 *     4. 把录下的 4 个模块源码自动拼成一个极简独立 Webpack 文件，扔进干净 `vm` 沙箱执行验证！
 *
 * 独立运行：
 *   node 02_js_reverse/cases/L13_async_webpack_chunk_lab/auto_extract_demo.js
 */

"use strict";

const vm = require("vm");
const { createWebpackApp, signWithFullApp } = require("./runtime_and_chunks");

/**
 * 1) 对多 Chunk 运行时注入收集 Hook，触发一次目标模块调用，自动捕获最小依赖子集
 */
function collectMinimalModules(entryModuleId, triggerPayload) {
  const app = createWebpackApp();
  const { allModules, installedModules } = app;

  // 关键第 1 步：清空模块缓存（模拟实战里在 Console 里清空 c={}，确保所有依赖都会重新经过加载器！）
  for (const k of Object.keys(installedModules)) {
    delete installedModules[k];
  }

  // 关键第 2 步：给加载器套上收集器 Hook（等价于 DevTools 条件断点 `window._mods[t]=e[t], 0`）
  const collected = {};
  const traceOrder = [];

  function hookedRequire(moduleId) {
    if (!collected[moduleId]) {
      if (!allModules[moduleId]) {
        throw new Error(`[Collector] 找不到模块: ${moduleId}`);
      }
      collected[moduleId] = allModules[moduleId];
      traceOrder.push(moduleId);
    }
    if (installedModules[moduleId]) {
      return installedModules[moduleId].exports;
    }
    const mod = (installedModules[moduleId] = { i: moduleId, l: false, exports: {} });
    allModules[moduleId].call(mod.exports, mod, mod.exports, hookedRequire);
    mod.l = true;
    return mod.exports;
  }

  // 关键第 3 步：触发一次签名，让依赖树自动“显形”
  const entryExports = hookedRequire(entryModuleId);
  entryExports.sign(triggerPayload);

  return {
    totalModules: Object.keys(allModules).length,
    collectedIds: traceOrder,
    collectedMap: collected,
  };
}

/**
 * 2) 把收集到的最小模块字典序列化为一份干净、零外部依赖的独立 Webpack 加载器源码
 */
function generateStandaloneBundleCode(collectedMap, entryModuleId) {
  const entries = Object.keys(collectedMap)
    .map((id) => `  ${JSON.stringify(id)}: ${collectedMap[id].toString()}`)
    .join(",\n");

  return `"use strict";
var __wp_require = null;
!(function (modules) {
  var cache = {};
  function r(id) {
    if (cache[id]) return cache[id].exports;
    var m = (cache[id] = { i: id, l: false, exports: {} });
    modules[id].call(m.exports, m, m.exports, r);
    m.l = true;
    return m.exports;
  }
  __wp_require = r;
})({
${entries}
});
globalThis.__extractedSign = function (params) {
  return __wp_require(${JSON.stringify(entryModuleId)}).sign(params);
};
`;
}

/**
 * 3) 自动收集 -> 生成极简包 -> 在零外部依赖的 vm 沙箱中执行并对比原包输出！
 */
function extractAndVerify(testPayloads) {
  const payloads =
    Array.isArray(testPayloads) && testPayloads.length > 0
      ? testPayloads
      : [{ endpoint: "/api/notice/list", keyword: "政采公告", page: 1, ts: 1700000000 }];

  const { totalModules, collectedIds, collectedMap } = collectMinimalModules(
    "m_api_signer",
    payloads[0]
  );
  const minimalCode = generateStandaloneBundleCode(collectedMap, "m_api_signer");

  // 在干净的空 vm 沙箱中执行自动生成的最小包（无需向仓库写入任何临时文件！）
  const sandbox = {};
  sandbox.globalThis = sandbox;
  vm.createContext(sandbox);
  vm.runInContext(minimalCode, sandbox);

  const comparisons = payloads.map((p) => {
    const fullRes = signWithFullApp(p);
    const extractedRes = sandbox.__extractedSign(p);
    return {
      params: p,
      full_sign: fullRes.sign,
      extracted_sign: extractedRes.sign,
      matched: fullRes.sign === extractedRes.sign,
    };
  });

  const allMatched = comparisons.every((c) => c.matched);
  if (!allMatched) {
    throw new Error("自动抠取的最小 Webpack 包与原包输出不一致！");
  }

  return {
    total_modules: totalModules,
    extracted_modules: collectedIds.length,
    pruned_modules: totalModules - collectedIds.length,
    extracted_ids: collectedIds,
    minimal_code_bytes: Buffer.byteLength(minimalCode, "utf8"),
    all_matched: allMatched,
    comparisons,
  };
}

module.exports = {
  collectMinimalModules,
  generateStandaloneBundleCode,
  extractAndVerify,
};

if (require.main === module) {
  const report = extractAndVerify([
    { endpoint: "/api/notice/list", keyword: "政采公告", page: 1, ts: 1700000000 },
    { endpoint: "/api/medicare/drug", keyword: "国家医保目录", page: 2, ts: 1700000088 },
  ]);
  console.log("[L13 自动模块收集器 | Node.js] 多 Chunk Webpack 自动裁剪验算 PASS");
  console.log(
    `  模块裁剪   : ${report.total_modules} -> ${report.extracted_modules} 个模块 (自动剔除 ${report.pruned_modules} 个干扰模块)`
  );
  console.log(`  捕获依赖链 : ${report.extracted_ids.join(" -> ")}`);
  console.log(`  极简包体积 : ${report.minimal_code_bytes} bytes (纯内存 vm 沙箱验证，零仓库脏文件)`);
  console.log(`  一致性验算 : ${report.comparisons.length}/${report.comparisons.length} 组载荷与原包 100% 逐字节一致`);
}
