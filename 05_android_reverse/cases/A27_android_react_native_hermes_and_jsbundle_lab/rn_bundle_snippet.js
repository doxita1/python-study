/**
 * A27 教学模拟：React Native (index.android.bundle / Hermes) JS 层签名片段。
 *
 * 逆向关键知识点：
 * 1. React Native 跨平台 App 常采用「JS 层组装参数 + NativeModule Java 层加签」双层签名结构！
 * 2. JS 的 encodeURIComponent() 把空格编码为 "%20"（而非表单的 "+"），
 *    且保留 - _ . ! ~ * ' ( )；Python 必须用 urllib.parse.quote(val, safe="-_.!~*'()") 精确对齐！
 * 3. 本文件可直接用 Node.js 独立运行自测，也可通过命令行参数供 Python 验证双语一致性。
 */

"use strict";

const crypto = require("crypto");

const RN_JS_SALT = "A27#RnJsLayerSalt2026";

/**
 * 对齐 React Native JS 层 encodeURIComponent 规范化拼接并生成第 1 层 X-Rn-Js-Token
 * @param {Record<string, string|number>} params
 * @param {string} ts
 * @returns {{canonical: string, js_token: string}}
 */
function buildRnJsToken(params, ts) {
  const keys = Object.keys(params).sort();
  const canonical = keys
    .map((k) => `${encodeURIComponent(k)}=${encodeURIComponent(String(params[k]))}`)
    .join("&");
  const jsToken = crypto
    .createHash("sha256")
    .update(`${canonical}|${ts}|${RN_JS_SALT}`, "utf8")
    .digest("hex");
  return { canonical, js_token: jsToken };
}

module.exports = {
  RN_JS_SALT,
  buildRnJsToken,
};

if (require.main === module) {
  // 支持 CLI 传 JSON 参数供 Python 一致性校验：node rn_bundle_snippet.js '{"params":{...},"ts":"..."}'
  if (process.argv[2]) {
    const req = JSON.parse(process.argv[2]);
    process.stdout.write(JSON.stringify(buildRnJsToken(req.params, String(req.ts))));
    process.exit(0);
  }

  const demo = buildRnJsToken({ page: 1, keyword: "RN 跨平台双签" }, "1760000000");
  if (!demo.canonical.includes("%20") || demo.js_token.length !== 64) {
    throw new Error("RN JS layer token self-test failed!");
  }
  console.log("[A27 JS Self-Test] PASS");
  console.log(`  encodeURIComponent uses %20 for space: true | js_token_len=${demo.js_token.length}`);
}
