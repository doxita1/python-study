/**
 * A13 — Hybrid WebView 页面端第 1 层 JS 签名脚本（可直接在 Node.js 运行，零外部依赖）
 *
 * 在手机 WebView 内运行时：
 *   - Layer 1 (本脚本 H5 JS)：对参数按键排序拼接 -> 计算 SHA-256 前 16 位 hex -> 拼出 `layer1Payload`
 *   - Layer 2 (Android Java)：调用 `window.AndroidBridge.nativeSign(layer1Payload)` 完成跨端二次加签
 *
 * 在 PC 端验证运行：
 *   node 05_android_reverse/cases/A13_android_webview_jsbridge_hybrid_lab/webview_page_sign.js
 *   node 05_android_reverse/cases/A13_android_webview_jsbridge_hybrid_lab/webview_page_sign.js --params '{"page":1,"cat":"hybrid"}' --ts 1760000000
 */

"use strict";

const crypto = require("crypto");

const H5_LAYER1_SALT = "h5_webview_salt_v1";

function buildLayer1Payload(params, ts) {
  const keys = Object.keys(params || {}).sort();
  const canonical = keys.map((k) => `${k}=${params[k]}`).join("&");
  const h5Hash16 = crypto
    .createHash("sha256")
    .update(`${canonical}|ts=${ts}|${H5_LAYER1_SALT}`, "utf8")
    .digest("hex")
    .slice(0, 16);
  const layer1Payload = `${canonical}|ts=${ts}|h5=${h5Hash16}`;
  return { canonical, h5Hash16, layer1Payload };
}

/**
 * 模拟 H5 页面里通过 `window.AndroidBridge.nativeSign(...)` 完成双层签名。
 * 如果缺少 AndroidBridge（例如直接在 PC 浏览器打开该 H5 页面），仅能产出 Layer 1，无法通过服务端校验！
 */
function signHybridInWebView(params, ts, bridgeObj) {
  const l1 = buildLayer1Payload(params, ts);
  const bridge = bridgeObj || (typeof globalThis.window !== "undefined" ? globalThis.window.AndroidBridge : null);
  if (!bridge || typeof bridge.nativeSign !== "function") {
    return {
      mode: "layer1_only",
      layer1Payload: l1.layer1Payload,
      hybridSign: `h5only_${l1.h5Hash16}`,
    };
  }
  return {
    mode: "dual_layer",
    layer1Payload: l1.layer1Payload,
    hybridSign: String(bridge.nativeSign(l1.layer1Payload)),
  };
}

module.exports = {
  H5_LAYER1_SALT,
  buildLayer1Payload,
  signHybridInWebView,
};

if (require.main === module) {
  const args = process.argv.slice(2);
  const paramsIdx = args.indexOf("--params");
  const tsIdx = args.indexOf("--ts");

  if (paramsIdx !== -1 && tsIdx !== -1) {
    const params = JSON.parse(args[paramsIdx + 1]);
    const ts = Number(args[tsIdx + 1]);
    const l1 = buildLayer1Payload(params, ts);
    process.stdout.write(JSON.stringify(l1) + "\n");
  } else {
    const demo = buildLayer1Payload({ page: 1, cat: "hybrid" }, 1760000000);
    if (demo.h5Hash16.length !== 16 || !demo.layer1Payload.includes("|h5=")) {
      throw new Error("Layer 1 H5 签名自测失败");
    }
    console.log("[A13 webview_page_sign.js] Hybrid WebView Layer-1 H5 JS 引擎自测 PASS");
    console.log(`  layer1Payload=${demo.layer1Payload}`);
  }
}
