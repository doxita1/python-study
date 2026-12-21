/**
 * A8 — 严格只读观察型 Frida iOS CommonCrypto (`CCCrypt`) 与 `NSURLSession` 协议观测模板
 * （对应 6 讲 iOS 逆向课程：ObjC Runtime 与底层加密 API 观察）
 *
 * 合规边界：
 *   - 仅用于授权测试环境下的协议字段与加解密输入/输出观察，不包含任何绕过/破解/篡改逻辑！
 *
 * 语法校验（无需 iOS 设备，在 PC 端直接运行）：
 *   node --check 05_android_reverse/cases/A8_app_capture_tls_and_ios_bridge_lab/ios_cccrypt_observer.js
 */

"use strict";

const CC_OP_NAMES = {
  0: "kCCEncrypt",
  1: "kCCDecrypt",
};

const CC_ALG_NAMES = {
  0: "kCCAlgorithmAES128",
  1: "kCCAlgorithmDES",
  2: "kCCAlgorithm3DES",
};

function observeCCCrypt() {
  const cccryptPtr = Module.findExportByName("libcommonCrypto.dylib", "CCCrypt");
  if (!cccryptPtr) {
    console.log("[A8-iOS] 未找到 libcommonCrypto.dylib!CCCrypt 导出符号");
    return;
  }

  // CCCrypt 原型:
  // CCCryptorStatus CCCrypt(
  //   CCOperation op, CCAlgorithm alg, CCOptions options,
  //   const void *key, size_t keyLength,
  //   const void *iv,
  //   const void *dataIn, size_t dataInLength,
  //   void *dataOut, size_t dataOutAvailable, size_t *dataOutMoved
  // );
  Interceptor.attach(cccryptPtr, {
    onEnter(args) {
      this.op = args[0].toInt32();
      this.alg = args[1].toInt32();
      this.options = args[2].toInt32();
      this.keyPtr = args[3];
      this.keyLen = args[4].toInt32();
      this.ivPtr = args[5];
      this.inPtr = args[6];
      this.inLen = args[7].toInt32();
      this.outPtr = args[8];
      this.outMovedPtr = args[10];

      const opName = CC_OP_NAMES[this.op] || `OP(${this.op})`;
      const algName = CC_ALG_NAMES[this.alg] || `ALG(${this.alg})`;
      const isPkcs7 = (this.options & 1) !== 0;
      const isEcb = (this.options & 2) !== 0;

      console.log(
        `[A8-iOS] CCCrypt ${opName} | ${algName} | mode=${isEcb ? "ECB" : "CBC"} | pkcs7=${isPkcs7} | keyLen=${this.keyLen} | inLen=${this.inLen}`
      );
      if (this.keyLen > 0 && !this.keyPtr.isNull()) {
        console.log("[A8-iOS] Key preview:\n" + hexdump(this.keyPtr, { length: Math.min(this.keyLen, 32), ansi: false }));
      }
      if (!isEcb && !this.ivPtr.isNull()) {
        console.log("[A8-iOS] IV preview:\n" + hexdump(this.ivPtr, { length: 16, ansi: false }));
      }
    },
    onLeave(retval) {
      if (retval.toInt32() === 0 && !this.outMovedPtr.isNull()) {
        const outLen = this.outMovedPtr.readU64 ? Number(this.outMovedPtr.readU64()) : this.outMovedPtr.readU32();
        console.log(`[A8-iOS] CCCrypt OK -> outLen=${outLen}`);
        if (outLen > 0 && !this.outPtr.isNull()) {
          console.log(hexdump(this.outPtr, { length: Math.min(outLen, 48), ansi: false }));
        }
      }
    },
  });
}

function observeNSURLSession() {
  if (typeof ObjC === "undefined" || !ObjC.available) {
    return;
  }
  const cls = ObjC.classes.NSURLSession;
  if (!cls || !cls["- dataTaskWithRequest:completionHandler:"]) {
    return;
  }
  Interceptor.attach(cls["- dataTaskWithRequest:completionHandler:"].implementation, {
    onEnter(args) {
      const req = new ObjC.Object(args[2]);
      const urlStr = req.URL().absoluteString().toString();
      const method = req.HTTPMethod().toString();
      console.log(`[A8-iOS] NSURLSession -> ${method} ${urlStr}`);
    },
  });
}

if (typeof Interceptor !== "undefined" && typeof Module !== "undefined") {
  observeCCCrypt();
  observeNSURLSession();
} else if (typeof console !== "undefined") {
  console.log("[A8 ios_cccrypt_observer.js] iOS CommonCrypto/NSURLSession 只读观察脚本语法检查就绪");
}
