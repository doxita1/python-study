/**
 * L58: 批量嵌套 JSON 递归规范化签名 + Idempotency-Key 幂等防重（Node.js 零依赖实现）
 *
 * 重点注意：
 * 1. 普通 Object.keys(payload).sort() 只排序最外层键，嵌套在 filters[] 或 range{} 里的键顺序依然可能与 Python 不一致！
 * 2. V8 的 JSON.stringify 会把 "2"、"10" 这类数字字符串键强行按数值升序前置，因此推荐直接递归拼接规范 JSON 字符串，
 *    既对任意层级的对象键做严格字典序递归排序，又严格保留数组元素顺序！
 * 3. 签名公式：X-Batch-Sign = HMAC-SHA256(secret, recursive_canonical_json + "|" + idempotency_key + "|" + timestamp)
 */

"use strict";

const crypto = require("crypto");

const DEMO_HMAC_SECRET = "L58#BatchCanonicalDemoSecret2026";

/**
 * 10 行核心：递归深度排序规范化 JSON 序列化器（严格保留数组顺序，对象键逐层字典序排序）
 * @param {any} value
 * @returns {string}
 */
function recursiveCanonicalJson(value) {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return "[" + value.map((item) => recursiveCanonicalJson(item)).join(",") + "]";
  }
  const keys = Object.keys(value)
    .filter((k) => value[k] !== undefined)
    .sort();
  return (
    "{" +
    keys.map((k) => `${JSON.stringify(k)}:${recursiveCanonicalJson(value[k])}`).join(",") +
    "}"
  );
}

/**
 * 反例实现：仅对顶层键排序，不递归处理嵌套字典与数组内对象
 * @param {object} obj
 * @returns {string}
 */
function naiveTopLevelCanonicalJson(obj) {
  const keys = Object.keys(obj).sort();
  return "{" + keys.map((k) => `${JSON.stringify(k)}:${JSON.stringify(obj[k])}`).join(",") + "}";
}

/**
 * 计算批量接口签名（供 Python 通过 NodeRunner 调用）
 */
function signBatchRequest(payload, idempotencyKey, timestamp, secret = DEMO_HMAC_SECRET) {
  const canonical = recursiveCanonicalJson(payload);
  const signingString = `${canonical}|${idempotencyKey}|${timestamp}`;
  const signature = crypto
    .createHmac("sha256", Buffer.from(secret, "utf8"))
    .update(signingString, "utf8")
    .digest("hex");
  return {
    canonical,
    signature,
  };
}

module.exports = {
  DEMO_HMAC_SECRET,
  recursiveCanonicalJson,
  naiveTopLevelCanonicalJson,
  signBatchRequest,
};

if (require.main === module) {
  const payloadA = {
    meta: { strict: true, region: "华东" },
    batch_id: "B-001",
    filters: [
      { range: { max: 500, min: 100 }, category: "数码配件", active: true },
      { active: false, category: "办公外设", range: { min: 20, max: 99 } },
    ],
  };
  const payloadB = {
    filters: [
      { active: true, category: "数码配件", range: { min: 100, max: 500 } },
      { range: { max: 99, min: 20 }, active: false, category: "办公外设" },
    ],
    batch_id: "B-001",
    meta: { region: "华东", strict: true },
  };

  const sigA = signBatchRequest(payloadA, "idem-self-01", "1760000000");
  const sigB = signBatchRequest(payloadB, "idem-self-01", "1760000000");
  const naiveA = naiveTopLevelCanonicalJson(payloadA);
  const naiveB = naiveTopLevelCanonicalJson(payloadB);

  if (sigA.canonical !== sigB.canonical || sigA.signature !== sigB.signature) {
    throw new Error("Recursive canonical JSON must normalize different nested key orders!");
  }
  if (naiveA === naiveB) {
    throw new Error("Expected naive top-level-only sort to differ on nested object key order!");
  }

  console.log("[L58 JS Self-Test] PASS");
  console.log(`  Recursive canonical match across scrambled nested keys: true (len=${sigA.canonical.length})`);
  console.log(`  Naive top-level-only sort diverges on nested objects: ${naiveA !== naiveB}`);
  console.log(`  HMAC-SHA256 signature len=${sigA.signature.length} hex chars`);
}
