/**
 * ============================================================================
 * 01 — Java 标准加密算法只读观测脚本 / 迷你「算法助手」（01_java_crypto_tracer.js）
 * ============================================================================
 *
 * 【用途（对应第 15 讲 算法助手开发）】
 *   纯只读观测 App 运行期间调用的 Java 标准加密 API，并自动打印入参、Key/IV、结果与调用栈：
 *     - java.security.MessageDigest (MD5 / SHA-1 / SHA-256)
 *     - javax.crypto.Mac (HmacSHA256 / HmacMD5)
 *     - javax.crypto.spec.SecretKeySpec (对称加密 Key)
 *     - javax.crypto.spec.IvParameterSpec (CBC / CFB / OFB / CTR IV)
 *     - javax.crypto.Cipher (AES / DES / RSA 加密与解密)
 *
 * 【运行命令（真机/模拟器就绪后）】
 *   frida -U -f com.example.target -l 05_android_reverse/toolkit/frida_scripts/01_java_crypto_tracer.js
 *   frida -U -F -l 05_android_reverse/toolkit/frida_scripts/01_java_crypto_tracer.js
 *
 * 【合规声明】本脚本仅做只读参数观测与教学分析，不修改任何返回值、不绕过风控/校验。
 */

"use strict";

function bytesToHex(javaByteArray) {
  if (!javaByteArray) return "<null>";
  const arr = Java.array("byte", javaByteArray);
  let out = "";
  for (let i = 0; i < arr.length; i += 1) {
    // 关键避坑：Java byte 为有符号 -128..127，转 Hex 必须先 & 0xff！
    out += (arr[i] & 0xff).toString(16).padStart(2, "0");
  }
  return out;
}

function bytesToPrintableUtf8(javaByteArray, maxLen) {
  if (!javaByteArray) return "<null>";
  try {
    const JavaString = Java.use("java.lang.String");
    const s = JavaString.$new(javaByteArray, "UTF-8").toString();
    const cleaned = s.replace(/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/g, ".");
    return cleaned.length > maxLen ? `${cleaned.slice(0, maxLen)}...(len=${cleaned.length})` : cleaned;
  } catch (_) {
    return "<non-utf8>";
  }
}

function getJavaStack(maxFrames) {
  try {
    const ExceptionCls = Java.use("java.lang.Exception");
    const frames = ExceptionCls.$new().getStackTrace();
    const lines = [];
    const limit = Math.min(frames.length, maxFrames || 6);
    for (let i = 1; i < limit; i += 1) {
      lines.push("    at " + frames[i].toString());
    }
    return lines.join("\n");
  } catch (_) {
    return "    <stack unavailable>";
  }
}

function installCryptoTracer() {
  Java.perform(function () {
    console.log("[CryptoTracer] 正在挂载只读 Java 加密算法观测点...");

    // 1. SecretKeySpec 构造观测（捕获 AES / DES / HMAC 密钥）
    const SecretKeySpec = Java.use("javax.crypto.spec.SecretKeySpec");
    SecretKeySpec.$init.overload("[B", "java.lang.String").implementation = function (keyBytes, algo) {
      console.log(
        `[SecretKeySpec] algo=${algo} | len=${keyBytes ? keyBytes.length : 0}` +
          ` | hex=${bytesToHex(keyBytes)} | utf8=${bytesToPrintableUtf8(keyBytes, 48)}`
      );
      return this.$init(keyBytes, algo);
    };

    // 2. IvParameterSpec 构造观测（捕获 IV / Nonce）
    const IvParameterSpec = Java.use("javax.crypto.spec.IvParameterSpec");
    IvParameterSpec.$init.overload("[B").implementation = function (ivBytes) {
      console.log(
        `[IvParameterSpec] len=${ivBytes ? ivBytes.length : 0}` +
          ` | hex=${bytesToHex(ivBytes)} | utf8=${bytesToPrintableUtf8(ivBytes, 48)}`
      );
      return this.$init(ivBytes);
    };

    // 3. MessageDigest 哈希摘要观测（MD5 / SHA-1 / SHA-256）
    const MessageDigest = Java.use("java.security.MessageDigest");
    MessageDigest.update.overload("[B").implementation = function (input) {
      console.log(
        `[MessageDigest.update] algo=${this.getAlgorithm()} | utf8=${bytesToPrintableUtf8(input, 80)}`
      );
      return this.update(input);
    };
    MessageDigest.digest.overload().implementation = function () {
      const res = this.digest();
      console.log(`[MessageDigest.digest] algo=${this.getAlgorithm()} | out_hex=${bytesToHex(res)}`);
      console.log(getJavaStack(5));
      return res;
    };
    MessageDigest.digest.overload("[B").implementation = function (input) {
      const res = this.digest(input);
      console.log(
        `[MessageDigest.digest([B)] algo=${this.getAlgorithm()}` +
          ` | in_utf8=${bytesToPrintableUtf8(input, 80)} | out_hex=${bytesToHex(res)}`
      );
      console.log(getJavaStack(5));
      return res;
    };

    // 4. Mac (HMAC) 观测
    const Mac = Java.use("javax.crypto.Mac");
    Mac.doFinal.overload("[B").implementation = function (input) {
      const res = this.doFinal(input);
      console.log(
        `[Mac.doFinal] algo=${this.getAlgorithm()}` +
          ` | in_utf8=${bytesToPrintableUtf8(input, 80)} | mac_hex=${bytesToHex(res)}`
      );
      console.log(getJavaStack(5));
      return res;
    };

    // 5. Cipher 对称/非对称加解密观测（只打印前 96 字符避免刷屏）
    const Cipher = Java.use("javax.crypto.Cipher");
    Cipher.doFinal.overload("[B").implementation = function (input) {
      const res = this.doFinal(input);
      console.log(
        `[Cipher.doFinal] transform=${this.getAlgorithm()}` +
          `\n  in_len=${input ? input.length : 0} | in_utf8=${bytesToPrintableUtf8(input, 96)}` +
          `\n  out_len=${res ? res.length : 0} | out_hex=${bytesToHex(res).slice(0, 96)}` +
          `\n  out_utf8=${bytesToPrintableUtf8(res, 96)}`
      );
      console.log(getJavaStack(5));
      return res;
    };

    console.log("[CryptoTracer] 全部 5 类只读加密观测点已就绪！");
  });
}

if (typeof Java !== "undefined" && Java.available) {
  installCryptoTracer();
}
