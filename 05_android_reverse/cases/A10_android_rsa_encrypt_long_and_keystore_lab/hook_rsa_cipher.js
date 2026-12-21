/**
 * A10 教学模拟：只读观察型 Frida Hook 脚本（观测 assets/*.der 公钥加载与 RSA 分段加密块大小）。
 *
 * 合规说明：严格只读观察用途，仅打印打开的资产文件名、DER 公钥长度、分段明文块长度及调用栈。
 * 用法（真机/模拟器学习场景）：
 *   frida -U -f com.demo.tender -l 05_android_reverse/cases/A10_android_rsa_encrypt_long_and_keystore_lab/hook_rsa_cipher.js
 */

"use strict";

function bytesToHexPrefix(arr, maxBytes = 16) {
  if (!arr) {
    return "";
  }
  const limit = Math.min(arr.length, maxBytes);
  const out = [];
  for (let i = 0; i < limit; i += 1) {
    out.push((arr[i] & 0xff).toString(16).padStart(2, "0"));
  }
  return out.join("");
}

function startObserveRsaLong() {
  Java.perform(function () {
    // 1. 观测 AssetManager.open 看 App 从 assets/ 读取了哪个 .der/.cer 文件
    const AssetManager = Java.use("android.content.res.AssetManager");
    AssetManager.open.overload("java.lang.String").implementation = function (fileName) {
      if (String(fileName).endsWith(".der") || String(fileName).endsWith(".cer") || String(fileName).endsWith(".pem")) {
        console.log(`[A10 RSA Observer] AssetManager.open("${fileName}")`);
      }
      return this.open(fileName);
    };

    // 2. 观测 X509EncodedKeySpec.$init 捕获二进制 DER 公钥头（ASN.1 SEQUENCE 固定 0x30 0x81 / 0x30 0x82）
    const X509Spec = Java.use("java.security.spec.X509EncodedKeySpec");
    X509Spec.$init.overload("[B").implementation = function (encodedKey) {
      console.log(
        `[A10 RSA Observer] X509EncodedKeySpec len=${encodedKey.length} prefix_hex=${bytesToHexPrefix(encodedKey, 8)}`
      );
      return this.$init(encodedKey);
    };

    // 3. 观测 Cipher.doFinal([B, int, int) 分段加密偏移与块长（确认是否为 117 / 245 字节分块）
    const Cipher = Java.use("javax.crypto.Cipher");
    Cipher.doFinal.overload("[B", "int", "int").implementation = function (input, offset, len) {
      const algo = String(this.getAlgorithm());
      const out = this.doFinal(input, offset, len);
      if (algo.toUpperCase().startsWith("RSA")) {
        console.log(
          `[A10 RSA Observer] Cipher.doFinal(${algo}) offset=${offset} chunk_in=${len} block_out=${out.length}`
        );
      }
      return out;
    };
  });
}

if (typeof Java !== "undefined" && Java.available) {
  startObserveRsaLong();
}
