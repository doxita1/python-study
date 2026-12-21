/**
 * A2 教学模拟：只读观察型 Frida Java Hook 脚本（观测 OkHttp AuthInterceptor 与 javax.crypto.Mac）。
 *
 * 合规说明：本脚本严格为只读观察用途，仅打印方法入参、输出签名与调用栈，不篡改任何业务逻辑或安全控制。
 * 用法（真机/模拟器学习场景）：
 *   frida -U -f com.demo.shop -l 05_android_reverse/cases/A2_java_hmac_okhttp_interceptor_lab/hook_okhttp_hmac.js
 */

"use strict";

function bytesToHex(byteArray) {
  if (!byteArray) {
    return "";
  }
  const out = [];
  for (let i = 0; i < byteArray.length; i += 1) {
    // Java byte 范围 -128..127，必须 & 0xff 转为无符号 0..255
    const unsigned = byteArray[i] & 0xff;
    out.push(unsigned.toString(16).padStart(2, "0"));
  }
  return out.join("");
}

function getShortStackTrace() {
  const Log = Java.use("android.util.Log");
  const Exception = Java.use("java.lang.Exception");
  const full = Log.getStackTraceString(Exception.$new());
  return full.split("\n").slice(0, 6).join("\n");
}

function startObserveOkHttpHmac() {
  Java.perform(function () {
    // 1. 直接观测目标拦截器的签名函数
    try {
      const AuthInterceptor = Java.use("com.demo.shop.net.AuthInterceptor");
      AuthInterceptor.computeSign.overload(
        "java.lang.String",
        "java.lang.String",
        "java.lang.String",
        "java.lang.String",
        "java.lang.String"
      ).implementation = function (method, path, canonicalQuery, ts, bodyMd5) {
        const result = this.computeSign(method, path, canonicalQuery, ts, bodyMd5);
        console.log("\n[A2 Observer] AuthInterceptor.computeSign()");
        console.log(`  method=${method} | path=${path} | ts=${ts}`);
        console.log(`  canonicalQuery=${canonicalQuery}`);
        console.log(`  bodyMd5=${bodyMd5}`);
        console.log(`  X-App-Sign=${result}`);
        console.log("  stack:\n" + getShortStackTrace());
        return result;
      };
    } catch (err) {
      console.log("[A2 Observer] AuthInterceptor not loaded yet: " + err);
    }

    // 2. 兜底观测标准 javax.crypto.Mac，哪怕类名被混淆也能抓出 HMAC 摘要调用栈
    const Mac = Java.use("javax.crypto.Mac");
    Mac.doFinal.overload("[B").implementation = function (inputBytes) {
      const outBytes = this.doFinal(inputBytes);
      console.log(`\n[A2 Observer] Mac.doFinal([B) algo=${this.getAlgorithm()}`);
      console.log(`  input_len=${inputBytes.length} | output_hex=${bytesToHex(outBytes)}`);
      return outBytes;
    };
  });
}

if (typeof Java !== "undefined" && Java.available) {
  startObserveOkHttpHmac();
}
