/**
 * A17 教学模拟：只读观察型 Frida Hook 脚本（观测 Kotlin Gson 序列化与 AES/GCM/NoPadding + AAD）。
 *
 * 合规说明：严格只读观察用途，打印 GCMParameterSpec(tLen, iv)、Cipher.updateAAD 与 Gson.toJson 文本，
 * 帮助确认 Kotlin Gson 是否过滤了 null 字段以及 AAD 的准确值。
 * 用法（真机/模拟器学习场景）：
 *   frida -U -f com.demo.kotlinshop -l 05_android_reverse/cases/A17_android_kotlin_coroutines_and_aes_gcm_lab/hook_kotlin_gcm.js
 */

"use strict";

function bytesToHex(arr) {
  if (!arr) {
    return "";
  }
  const out = [];
  for (let i = 0; i < arr.length; i += 1) {
    out.push((arr[i] & 0xff).toString(16).padStart(2, "0"));
  }
  return out.join("");
}

function startObserveKotlinGcm() {
  Java.perform(function () {
    const GCMParameterSpec = Java.use("javax.crypto.spec.GCMParameterSpec");
    GCMParameterSpec.$init.overload("int", "[B").implementation = function (tLenBits, ivBytes) {
      console.log(`[A17 Kotlin Observer] GCMParameterSpec tag_bits=${tLenBits} iv_len=${ivBytes.length} iv_hex=${bytesToHex(ivBytes)}`);
      return this.$init(tLenBits, ivBytes);
    };

    const Cipher = Java.use("javax.crypto.Cipher");
    Cipher.updateAAD.overload("[B").implementation = function (aadBytes) {
      const JavaString = Java.use("java.lang.String");
      console.log(`[A17 Kotlin Observer] Cipher.updateAAD("${JavaString.$new(aadBytes, "UTF-8")}")`);
      return this.updateAAD(aadBytes);
    };

    Cipher.doFinal.overload("[B").implementation = function (inputBytes) {
      const outBytes = this.doFinal(inputBytes);
      const algo = String(this.getAlgorithm());
      if (algo.toUpperCase().includes("GCM")) {
        console.log(
          `[A17 Kotlin Observer] Cipher.doFinal(${algo}) in_len=${inputBytes.length} -> out_len=${outBytes.length} (tail 16B = AuthTag)`
        );
      }
      return outBytes;
    };

    try {
      const Gson = Java.use("com.google.gson.Gson");
      Gson.toJson.overload("java.lang.Object").implementation = function (obj) {
        const jsonStr = this.toJson(obj);
        console.log(`[A17 Kotlin Observer] Gson.toJson() -> ${String(jsonStr).slice(0, 120)}`);
        return jsonStr;
      };
    } catch (_err) {
      // 目标 App 若使用 Moshi / kotlinx.serialization 可按同类方式观察
    }
  });
}

if (typeof Java !== "undefined" && Java.available) {
  startObserveKotlinGcm();
}
