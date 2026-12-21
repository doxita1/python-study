/**
 * A23 教学模拟：只读观察型 Frida Native SO Hook 脚本（观测 libcustom_sign.so 魔改 MD5 与自定义 Base64）。
 *
 * 合规说明：严格只读观察用途，打印输入待签原文与输出自定义 Base64 令牌，用于辅助判断算法是否被魔改。
 * 用法（真机/模拟器学习场景）：
 *   frida -U -f com.demo.customso -l 05_android_reverse/cases/A23_android_jni_whitebox_and_custom_base64_so_lab/hook_custom_so.js
 */

"use strict";

function attachCustomSo(moduleName) {
  const targetAddr = Module.findExportByName(moduleName, "native_custom_sign");
  if (!targetAddr) {
    console.log(`[A23 SO Observer] native_custom_sign not exported in ${moduleName} (check RegisterNatives)`);
    return;
  }

  Interceptor.attach(targetAddr, {
    onEnter: function (args) {
      this.payloadStr = args[0].isNull() ? "" : args[0].readUtf8String();
      this.tsStr = args[1].isNull() ? "" : args[1].readUtf8String();
      this.outBuf = args[2];
      console.log(`\n[A23 SO Observer] native_custom_sign onEnter ts=${this.tsStr}`);
      console.log(`  payload=${this.payloadStr.slice(0, 80)}`);
    },
    onLeave: function (_retval) {
      if (this.outBuf && !this.outBuf.isNull()) {
        const outToken = this.outBuf.readUtf8String();
        console.log(`  out_token=${outToken} (len=${outToken ? outToken.length : 0})`);
      }
    },
  });
}

if (typeof Module !== "undefined" && typeof Interceptor !== "undefined") {
  attachCustomSo("libcustom_sign.so");
}
