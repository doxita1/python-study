/**
 * 闯关 05 配套 Webpack 风格模拟模块（challenge_05_webpack_module.js）
 *
 * 演示真实 Webpack 扣代码的高频坑：
 *   当把对象方法单独拎出来导出（`detachedSign: SignerService.sign`）时，
 *   执行阶段 `this` 不再指向 `SignerService`，导致 `this.version` / `this.salt` 变成 `undefined`，
 *   不会抛异常，却会静默算出一个完全错误的签名！
 */

"use strict";

const crypto = require("crypto");

const SignerService = {
  version: "v5",
  salt: "wp_ctx_salt_2026",

  sign(payload) {
    // 若丢失 this 上下文，this.version 和 this.salt 都会变成 undefined！
    const ver = this && this.version;
    const salt = this && this.salt;
    const preimage = `${ver}|${payload}|${salt}`;
    const digest = crypto.createHash("sha256").update(preimage, "utf8").digest("hex");
    return {
      preimage,
      sign: digest,
    };
  },
};

module.exports = {
  // 常见错误导出：把方法从对象上拆下来，丢失 this 绑定！
  detachedSign: SignerService.sign,
  // 正确方式 1：导出整个对象，通过 NodeRunner.call("SignerService.sign", payload) 保留 this
  SignerService,
  // 正确方式 2：显式 .bind(SignerService) 绑定上下文后导出
  boundSign: SignerService.sign.bind(SignerService),
};

if (require.main === module) {
  const sample = "page=1&type=books";
  console.log("[detachedSign -> 错误 this]:", module.exports.detachedSign(sample));
  console.log("[boundSign    -> 正确 this]:", module.exports.boundSign(sample));
}
