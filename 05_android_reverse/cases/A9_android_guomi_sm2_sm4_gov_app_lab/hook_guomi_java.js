/**
 * A9 教学模拟：只读观察型 Frida 国密 Hook 脚本（观测 SM3 / SM2 C1C3C2 / SM4-CBC）。
 *
 * 合规说明：本脚本严格用于只读观察参数、密钥长度与算法模式（C1C3C2 vs C1C2C3），
 * 不篡改任何业务校验或安全机制。
 * 用法（真机/模拟器学习场景）：
 *   frida -U -f com.demo.gov -l 05_android_reverse/cases/A9_android_guomi_sm2_sm4_gov_app_lab/hook_guomi_java.js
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

function startObserveGuomi() {
  Java.perform(function () {
    // 1. 观测应用封装层 GuomiAppCrypto
    try {
      const Guomi = Java.use("com.demo.gov.crypto.GuomiAppCrypto");
      Guomi.wrapKeyWithSm2C1C3C2.overload("[B", "java.lang.String").implementation = function (
        sm4Key,
        pubHex
      ) {
        const wrapped = this.wrapKeyWithSm2C1C3C2(sm4Key, pubHex);
        console.log("\n[A9 Guomi Observer] wrapKeyWithSm2C1C3C2()");
        console.log(`  sm4_key_len=${sm4Key.length} | sm4_key_hex=${bytesToHex(sm4Key)}`);
        console.log(`  sm2_pub_len=${pubHex.length} | starts_with_04=${pubHex.startsWith("04")}`);
        console.log(`  wrapped_b64_len=${wrapped.length} | has_newline=${wrapped.includes("\n")}`);
        return wrapped;
      };
    } catch (err) {
      console.log("[A9 Guomi Observer] GuomiAppCrypto not loaded: " + err);
    }

    // 2. 观测 BouncyCastle SM2Engine 确认到底用的是 C1C3C2 还是 C1C2C3！
    try {
      const SM2Engine = Java.use("org.bouncycastle.crypto.engines.SM2Engine");
      SM2Engine.$init.overload("org.bouncycastle.crypto.engines.SM2Engine$Mode").implementation =
        function (modeObj) {
          console.log(`[A9 Guomi Observer] BC SM2Engine initialized with mode=${modeObj.toString()}`);
          return this.$init(modeObj);
        };
    } catch (_err) {
      // 若 App 使用其他国密库可按需补充观察点
    }

    // 3. 兜底观测 Cipher.init 确认 SM4/CBC/PKCS7Padding
    const Cipher = Java.use("javax.crypto.Cipher");
    Cipher.init.overload("int", "java.security.Key", "java.security.spec.AlgorithmParameterSpec").implementation =
      function (opmode, key, params) {
        const algo = String(this.getAlgorithm());
        if (algo.toUpperCase().includes("SM4")) {
          console.log(`[A9 Guomi Observer] Cipher.init algo=${algo} opmode=${opmode}`);
        }
        return this.init(opmode, key, params);
      };
  });
}

if (typeof Java !== "undefined" && Java.available) {
  startObserveGuomi();
}
