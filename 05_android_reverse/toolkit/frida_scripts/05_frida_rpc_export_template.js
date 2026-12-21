/**
 * ============================================================================
 * 05 — Frida RPC 主动调用导出模板（05_frida_rpc_export_template.js）
 * ============================================================================
 *
 * 【用途（对应第 17 讲 Frida RPC 自主调用）】
 *   把目标 App 内部现成的 Java 签名方法通过 `rpc.exports` 暴露给电脑端 Python 脚本，
 *   无需手动逐行重写几十个复杂混淆类！配套 Python 调用端见 `../frida_rpc_bridge.py`。
 *
 * 【重要命名坑】
 *   Frida `rpc.exports` 里的键名 **必须全部小写且不能包含大写字母或下划线以外的非法字符**，
 *   在 Python 端通过 `script.exports_sync.get_sign(...)` 调用（Frida 会自动映射 camelCase / snake_case）。
 */

"use strict";

const TARGET_SIGN_CLASS = "com.demo.shopapp.SignUtil";

function invokeStaticSign(payloadJson) {
  return new Promise(function (resolve, reject) {
    Java.perform(function () {
      try {
        const SignUtil = Java.use(TARGET_SIGN_CLASS);
        const result = SignUtil.signRequest(String(payloadJson));
        resolve(String(result));
      } catch (err) {
        reject(new Error("invokeStaticSign 失败: " + err.message));
      }
    });
  });
}

function listLoadedTargetClasses(prefix) {
  return new Promise(function (resolve, reject) {
    Java.perform(function () {
      try {
        const matched = [];
        const needle = String(prefix || "com.demo.");
        Java.enumerateLoadedClasses({
          onMatch: function (name) {
            if (name.indexOf(needle) === 0 && matched.length < 30) {
              matched.push(name);
            }
          },
          onComplete: function () {
            resolve(matched);
          },
        });
      } catch (err) {
        reject(err);
      }
    });
  });
}

if (typeof rpc !== "undefined") {
  rpc.exports = {
    ping: function () {
      return "pong_from_frida_rpc";
    },
    getsign: function (payloadJson) {
      return invokeStaticSign(payloadJson);
    },
    findclasses: function (prefix) {
      return listLoadedTargetClasses(prefix);
    },
  };
}
