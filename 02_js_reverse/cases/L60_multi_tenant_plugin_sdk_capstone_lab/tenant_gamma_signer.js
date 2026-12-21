/**
 * ============================================================================
 * L60 租户 Gamma 专属 JS 签名与 RC4 响应解密引擎（tenant_gamma_signer.js）
 * ============================================================================
 *
 * 在 `SignerRegistry` 多站点插件架构中，租户 Gamma 演示“魔改/遗留前端逻辑不重写 Python，
 * 直接由常驻 `PersistentNodeWorker` 托管并透明接入统一 SDK 接口”的最佳工程实践！
 *
 * 直接运行自测：
 *   node 02_js_reverse/cases/L60_multi_tenant_plugin_sdk_capstone_lab/tenant_gamma_signer.js
 */

"use strict";

const crypto = require("crypto");

const GAMMA_SECRET = "L60_TENANT_GAMMA_SECRET_2026";
const GAMMA_RC4_KEY = Buffer.from("L60_GAMMA_RC4_KEY", "utf8");

function rc4Buf(dataBuf, keyBuf) {
  const S = new Uint8Array(256);
  for (let i = 0; i < 256; i += 1) S[i] = i;
  let j = 0;
  for (let i = 0; i < 256; i += 1) {
    j = (j + S[i] + keyBuf[i % keyBuf.length]) & 0xff;
    const t = S[i]; S[i] = S[j]; S[j] = t;
  }
  const out = Buffer.allocUnsafe(dataBuf.length);
  let i = 0; j = 0;
  for (let idx = 0; idx < dataBuf.length; idx += 1) {
    i = (i + 1) & 0xff;
    j = (j + S[i]) & 0xff;
    const t = S[i]; S[i] = S[j]; S[j] = t;
    out[idx] = dataBuf[idx] ^ S[(S[i] + S[j]) & 0xff];
  }
  return out;
}

/** 租户 Gamma 多轮混合签名：HMAC-SHA256 -> 半段交叉拼接 -> SHA256 前 32 位 */
function signGammaRequest(params, ts) {
  const page = Number(params.page || 1);
  const tsNum = Number(ts);
  const r1 = crypto
    .createHmac("sha256", GAMMA_SECRET)
    .update(`gamma|page=${page}|ts=${tsNum}`, "utf8")
    .digest("hex");
  const folded = `${r1.slice(32)}:${r1.slice(0, 32)}`;
  const token = "gm_" + crypto.createHash("sha256").update(folded, "utf8").digest("hex").slice(0, 32);
  return {
    headers: {
      "X-Tenant": "gamma",
      "X-Ts": String(tsNum),
      "X-Gamma-Token": token,
    },
    body: { page, ts: tsNum },
  };
}

function decryptGammaRc4(cipherHex) {
  const plain = rc4Buf(Buffer.from(String(cipherHex), "hex"), GAMMA_RC4_KEY).toString("utf8");
  return JSON.parse(plain);
}

module.exports = {
  signGammaRequest,
  decryptGammaRc4,
};

if (require.main === module) {
  const signed = signGammaRequest({ page: 1 }, 1700000000);
  const sampleHex = rc4Buf(Buffer.from('{"items":[{"id":"G-1"}]}', "utf8"), GAMMA_RC4_KEY).toString("hex");
  const dec = decryptGammaRc4(sampleHex);
  if (dec.items[0].id !== "G-1") throw new Error("Gamma self-test failed");
  console.log("[L60 tenant_gamma_signer.js] 租户 Gamma 混合签名 + RC4 引擎自测 PASS");
  console.log(`  X-Gamma-Token : ${signed.headers["X-Gamma-Token"]}`);
}
