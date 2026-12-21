/**
 * A3 教学模拟：自研 Frida「算法助手」只读观察脚本（对应课程第 15 讲算法助手开发）。
 *
 * 原理：无论业务类名被混淆成 a.b.c 还是 d.e.f，只要 App 底层调用了 JDK 标准加密 API，
 * 统一 Hook SecretKeySpec / IvParameterSpec / Cipher.init / Cipher.doFinal 即可自动打印：
 *   - 加密模式（AES/CBC/PKCS5Padding）
 *   - Key 与 IV 的 Hex / UTF-8
 *   - 明文与密文预览 + 触发调用栈（10 秒反向定位混淆业务类！）
 *
 * 合规说明：严格只读观察用途，不修改任何明文、密文或安全校验流程。
 */

"use strict";

function bytesToHex(arr) {
  if (!arr) {
    return "";
  }
  const hex = [];
  for (let i = 0; i < arr.length; i += 1) {
    hex.push((arr[i] & 0xff).toString(16).padStart(2, "0"));
  }
  return hex.join("");
}

function bytesToUtf8Preview(arr, maxLen = 80) {
  if (!arr) {
    return "";
  }
  const JavaString = Java.use("java.lang.String");
  const text = JavaString.$new(arr, "UTF-8").toString();
  return text.length > maxLen ? text.slice(0, maxLen) + "..." : text;
}

function shortStack(maxFrames = 5) {
  const Log = Java.use("android.util.Log");
  const Exception = Java.use("java.lang.Exception");
  return Log.getStackTraceString(Exception.$new())
    .split("\n")
    .slice(0, maxFrames)
    .join("\n");
}

function startAlgoHelperObserver() {
  Java.perform(function () {
    const SecretKeySpec = Java.use("javax.crypto.spec.SecretKeySpec");
    SecretKeySpec.$init.overload("[B", "java.lang.String").implementation = function (keyBytes, algo) {
      console.log(`\n[AlgoHelper] SecretKeySpec algo=${algo} len=${keyBytes.length}`);
      console.log(`  key_hex=${bytesToHex(keyBytes)} | utf8=${bytesToUtf8Preview(keyBytes, 40)}`);
      return this.$init(keyBytes, algo);
    };

    const IvParameterSpec = Java.use("javax.crypto.spec.IvParameterSpec");
    IvParameterSpec.$init.overload("[B").implementation = function (ivBytes) {
      console.log(`\n[AlgoHelper] IvParameterSpec len=${ivBytes.length}`);
      console.log(`  iv_hex=${bytesToHex(ivBytes)} | utf8=${bytesToUtf8Preview(ivBytes, 40)}`);
      return this.$init(ivBytes);
    };

    const Cipher = Java.use("javax.crypto.Cipher");
    Cipher.init.overload("int", "java.security.Key", "java.security.spec.AlgorithmParameterSpec").implementation =
      function (opmode, key, params) {
        const modeLabel = opmode === 1 ? "ENCRYPT_MODE" : opmode === 2 ? "DECRYPT_MODE" : String(opmode);
        console.log(`\n[AlgoHelper] Cipher.init transformation=${this.getAlgorithm()} mode=${modeLabel}`);
        return this.init(opmode, key, params);
      };

    Cipher.doFinal.overload("[B").implementation = function (inputBytes) {
      const outputBytes = this.doFinal(inputBytes);
      console.log(`\n[AlgoHelper] Cipher.doFinal transformation=${this.getAlgorithm()}`);
      console.log(`  in_len=${inputBytes.length} | in_utf8=${bytesToUtf8Preview(inputBytes)}`);
      console.log(`  out_len=${outputBytes.length} | out_hex_prefix=${bytesToHex(outputBytes).slice(0, 32)}...`);
      console.log("  stack:\n" + shortStack(5));
      return outputBytes;
    };
  });
}

if (typeof Java !== "undefined" && Java.available) {
  startAlgoHelperObserver();
}
