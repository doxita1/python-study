/**
 * A14 — iOS Frida Objective-C 只读观察 + RPC 主动调用模板（对照 iOS 逆向课程第 04–06 讲）
 *
 * 合规边界：
 *   - 仅用于授权测试环境下的 Objective-C 签名方法观察与 RPC 主动调用练习，
 *     不包含任何越狱对抗、商业 DRM/证书绕过或未授权抓取逻辑。
 *
 * 注意 Frida rpc.exports 黄金铁律：
 *   - 导出方法名必须全小写（如 `ping`, `iossign`），避免 Python 端因驼峰大小写转换报错！
 *
 * 语法校验（无需 iOS 设备，PC 端直接运行）：
 *   node --check 05_android_reverse/cases/A14_ios_frida_objc_rpc_and_swift_sign_lab/ios_frida_rpc_export.js
 */

"use strict";

function observeCCHmac() {
  const ptr = Module.findExportByName("libcommonCrypto.dylib", "CCHmac");
  if (!ptr) {
    return;
  }
  Interceptor.attach(ptr, {
    onEnter(args) {
      // CCHmac(CCHmacAlgorithm alg, const void *key, size_t keyLen, const void *data, size_t dataLen, void *macOut)
      const alg = args[0].toInt32(); // 2 = kCCHmacAlgSHA256
      const keyLen = args[2].toInt32();
      const dataLen = args[4].toInt32();
      console.log(`[A14-iOS] CCHmac alg=${alg} keyLen=${keyLen} dataLen=${dataLen}`);
    },
  });
}

function invokeVcspSign(paramsObj, tsStr) {
  if (typeof ObjC === "undefined" || !ObjC.available) {
    throw new Error("ObjC runtime 不可用（请在 iOS Frida 环境注入执行）");
  }
  const NSMutableDictionary = ObjC.classes.NSMutableDictionary;
  const NSString = ObjC.classes.NSString;
  const VCSPUtil = ObjC.classes.VCSPUtil;
  if (!VCSPUtil) {
    throw new Error("当前进程未加载 VCSPUtil 类");
  }

  const dict = NSMutableDictionary.dictionary();
  for (const [k, v] of Object.entries(paramsObj || {})) {
    dict.setObject_forKey_(NSString.stringWithString_(String(v)), NSString.stringWithString_(String(k)));
  }
  const signNs = VCSPUtil.signWithParams_timestamp_(dict, NSString.stringWithString_(String(tsStr)));
  return signNs.toString();
}

if (typeof rpc !== "undefined") {
  rpc.exports = {
    ping() {
      return { ok: true, runtime: "ios-objc-frida-rpc" };
    },
    iossign(paramsJson, tsStr) {
      const paramsObj = typeof paramsJson === "string" ? JSON.parse(paramsJson) : paramsJson;
      return invokeVcspSign(paramsObj, tsStr);
    },
  };
}

if (typeof Interceptor !== "undefined" && typeof Module !== "undefined") {
  observeCCHmac();
} else if (typeof console !== "undefined") {
  console.log("[A14 ios_frida_rpc_export.js] iOS ObjC + CCHmac Frida RPC 模板语法检查就绪");
}
