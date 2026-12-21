/**
 * A20 — 第 20 关毕业大满贯：只读观察 + Frida RPC 主动调用模板
 *
 * 合规边界：
 *   - 仅用于授权调试与教学场景下的 `GCMParameterSpec` 只读观测与 `rpc.exports` 签名主动调用，
 *     严禁任何商业反爬绕过、脱壳攻击或未授权数据抓取。
 *
 * 语法校验（无需手机，PC 端直接运行）：
 *   node --check 05_android_reverse/cases/A20_android_grand_capstone_20th_e2e_lab/capstone_frida_rpc.js
 */

"use strict";

function observeGcmSpec() {
  Java.perform(() => {
    const GCMParameterSpec = Java.use("javax.crypto.spec.GCMParameterSpec");
    GCMParameterSpec.$init.overload("int", "[B").implementation = function (tLen, ivBytes) {
      console.log(`[A20-GCM] GCMParameterSpec tagBits=${tLen} ivLen=${ivBytes ? ivBytes.length : 0}`);
      return this.$init(tLen, ivBytes);
    };
  });
}

function invokeCapstoneNativeSign(deviceId, cursor, ts, rpcSalt) {
  let result = "";
  Java.perform(() => {
    const Stub = Java.use("com.demo.capstone.sec.CapstoneNativeStub");
    result = String(Stub.nativeSign(String(deviceId), String(cursor), Number(ts), String(rpcSalt)));
  });
  return result;
}

if (typeof rpc !== "undefined") {
  rpc.exports = {
    ping() {
      return { ok: true, stage: "A20_capstone_rpc" };
    },
    capstonesign(deviceId, cursor, ts, rpcSalt) {
      return invokeCapstoneNativeSign(deviceId, cursor, ts, rpcSalt);
    },
  };
}

if (typeof Java !== "undefined" && Java.available) {
  observeGcmSpec();
} else if (typeof console !== "undefined") {
  console.log("[A20 capstone_frida_rpc.js] 第20关毕业大满贯 Frida RPC 与 GCM 观察模板语法检查就绪");
}
