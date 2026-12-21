/**
 * A26 — 严格只读观察型 Frida iOS Keychain (`SecItemAdd` / `SecItemCopyMatching`) 与 Swift 会话观测模板
 *
 * 合规边界：
 *   - 仅用于授权调试环境下观察自有/测试 App 读写 Keychain 条目（`kSecAttrService` / `kSecAttrAccount`）
 *     与网络接口时序，绝不导出真实用户敏感凭证，也不包含任何越狱对抗或安全绕过逻辑！
 *
 * 语法校验（无需 iOS 设备，PC 端直接运行）：
 *   node --check 05_android_reverse/cases/A26_ios_swift_crypto_and_ecdh_keychain_lab/ios_swift_keychain_observer.js
 */

"use strict";

function observeKeychainApi(symbolName) {
  const ptr = Module.findExportByName("Security", symbolName);
  if (!ptr) {
    console.log(`[A26-iOS] 未找到 Security!${symbolName}`);
    return;
  }
  Interceptor.attach(ptr, {
    onEnter(args) {
      if (typeof ObjC === "undefined" || !ObjC.available || args[0].isNull()) {
        return;
      }
      const queryDict = new ObjC.Object(args[0]);
      const service = queryDict.objectForKey_("svce");
      const account = queryDict.objectForKey_("acct");
      // 仅打印元信息标签（service/account），绝不直接打印敏感 kSecValueData 原文
      console.log(
        `[A26-iOS] ${symbolName} service=${service ? service.toString() : "<none>"} account=${account ? account.toString() : "<none>"}`
      );
    },
    onLeave(retval) {
      console.log(`[A26-iOS] ${symbolName} OSStatus=${retval.toInt32()}`);
    },
  });
}

if (typeof Interceptor !== "undefined" && typeof Module !== "undefined") {
  observeKeychainApi("SecItemAdd");
  observeKeychainApi("SecItemCopyMatching");
} else if (typeof console !== "undefined") {
  console.log("[A26 ios_swift_keychain_observer.js] iOS Keychain 只读观察脚本语法检查就绪");
}
