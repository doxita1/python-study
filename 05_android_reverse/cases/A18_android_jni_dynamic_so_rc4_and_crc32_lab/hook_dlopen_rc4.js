/**
 * A18 — 严格只读观察型 Frida `android_dlopen_ext` 延迟加载 + RC4/CRC32 封包观测脚本
 *
 * 解决新手经典报错：「启动时 Module.findBaseAddress("libgame_net.so") 返回 null」！
 * 原理：Hook `android_dlopen_ext`，在 `onLeave` 确认目标 SO 刚刚被加载进内存的那一瞬间，
 * 再安全挂钩 `native_pack_frame` 打印密钥、明文长度与尾部 4 字节小端 CRC32。
 *
 * 语法校验（无需手机，PC 端直接运行）：
 *   node --check 05_android_reverse/cases/A18_android_jni_dynamic_so_rc4_and_crc32_lab/hook_dlopen_rc4.js
 */

"use strict";

const TARGET_SO = "libgame_net.so";
let attached = false;

function attachRc4FrameObserver(modBase) {
  if (attached) {
    return;
  }
  const symPtr = Module.findExportByName(TARGET_SO, "native_pack_frame");
  if (!symPtr) {
    console.log(`[A18-SO] ${TARGET_SO} @ ${modBase} 未导出 native_pack_frame（若为静态符号请按偏移加 base）`);
    return;
  }
  attached = true;
  console.log(`[A18-SO] 已挂钩 ${TARGET_SO}!native_pack_frame @ ${symPtr}`);

  Interceptor.attach(symPtr, {
    onEnter(args) {
      // native_pack_frame(keyPtr, klen, plainPtr, len, outFramePtr)
      this.klen = args[1].toInt32();
      this.plen = args[3].toInt32();
      this.outPtr = args[4];
      console.log(`[A18-SO] >>> pack_frame klen=${this.klen} plainLen=${this.plen}`);
      if (this.klen > 0 && !args[0].isNull()) {
        console.log("[A18-SO] Key bytes:\n" + hexdump(args[0], { length: Math.min(this.klen, 32), ansi: false }));
      }
    },
    onLeave(retval) {
      const totalLen = retval.toInt32();
      if (totalLen >= 4 && !this.outPtr.isNull()) {
        const crcVal = this.outPtr.add(totalLen - 4).readU32();
        console.log(`[A18-SO] <<< pack_frame totalLen=${totalLen} trailing_crc32_le=0x${crcVal.toString(16).padStart(8, "0")}`);
      }
    },
  });
}

function watchLazyDlopen() {
  const existing = Module.findBaseAddress(TARGET_SO);
  if (existing) {
    attachRc4FrameObserver(existing);
    return;
  }
  const dlopenPtr = Module.findExportByName(null, "android_dlopen_ext");
  if (!dlopenPtr) {
    console.log("[A18-SO] 未找到 android_dlopen_ext");
    return;
  }
  Interceptor.attach(dlopenPtr, {
    onEnter(args) {
      this.path = args[0].readCString() || "";
    },
    onLeave() {
      if (this.path.includes(TARGET_SO)) {
        const base = Module.findBaseAddress(TARGET_SO);
        console.log(`[A18-SO] 捕获延迟加载 ${TARGET_SO} @ ${base}`);
        if (base) {
          attachRc4FrameObserver(base);
        }
      }
    },
  });
}

if (typeof Interceptor !== "undefined" && typeof Module !== "undefined") {
  watchLazyDlopen();
} else if (typeof console !== "undefined") {
  console.log("[A18 hook_dlopen_rc4.js] android_dlopen_ext + RC4/CRC32 只读观察脚本语法检查就绪");
}
