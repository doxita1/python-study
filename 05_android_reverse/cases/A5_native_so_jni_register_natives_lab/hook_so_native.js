/**
 * A5 — 只读观察型 Frida Native SO Hook 模板（严禁任何绕过/破坏逻辑）
 *
 * 适用场景：
 *   1. 在真机/模拟器上观察目标 SO（如 libnative_sign.so）何时被 android_dlopen_ext 加载；
 *   2. 观察 libart.so 中的 RegisterNatives 调用，打印动态注册的 Java 方法名、JNI 签名与 SO 内偏移；
 *   3. 挂钩目标 Native 函数，按 ARM64 调用约定（x0=JNIEnv*, x1=jclass, x2=jstring, x3=jlong）
 *      打印入参和返回值，以及内存中前 32 字节的 hexdump。
 *
 * 运行命令（需连接已就绪的调试设备）：
 *   frida -U -f com.demo.app -l 05_android_reverse/cases/A5_native_so_jni_register_natives_lab/hook_so_native.js
 *
 * 语法校验（无需手机，在 PC 端直接运行）：
 *   node --check 05_android_reverse/cases/A5_native_so_jni_register_natives_lab/hook_so_native.js
 */

"use strict";

const TARGET_SO = "libnative_sign.so";

function readJStringSafe(jstringPtr) {
  try {
    return Java.vm.getEnv().getStringUtfChars(jstringPtr, null).readUtf8String();
  } catch (err) {
    return `<unreadable:${err.message}>`;
  }
}

function attachTargetNativeFunc(funcPtr, label) {
  console.log(`[A5-SO] Attach ${label} @ ${funcPtr}`);
  Interceptor.attach(funcPtr, {
    onEnter(args) {
      // ARM64 JNI 静态方法调用约定:
      // args[0] (x0) = JNIEnv*
      // args[1] (x1) = jclass
      // args[2] (x2) = jstring payload
      // args[3] (x3) = jlong ts
      this.payloadStr = readJStringSafe(args[2]);
      this.tsVal = args[3].toInt32 ? args[3].toString() : String(args[3]);
      console.log(`[A5-SO] >>> ${label} payload="${this.payloadStr}" ts=${this.tsVal}`);
    },
    onLeave(retval) {
      const retStr = readJStringSafe(retval);
      console.log(`[A5-SO] <<< ${label} return="${retStr}"`);
      if (retval && !retval.isNull()) {
        console.log(hexdump(retval, { offset: 0, length: 32, header: true, ansi: false }));
      }
    },
  });
}

function hookRegisterNatives() {
  const symbols = Module.enumerateSymbolsSync("libart.so");
  const regSym = symbols.find(
    (s) => s.name.includes("RegisterNatives") && !s.name.includes("CheckJNI")
  );
  if (!regSym) {
    console.log("[A5-SO] 未找到 libart.so RegisterNatives 符号");
    return;
  }

  Interceptor.attach(regSym.address, {
    onEnter(args) {
      // RegisterNatives(JNIEnv* env, jclass clazz, const JNINativeMethod* methods, jint nMethods)
      const methodsPtr = args[2];
      const count = args[3].toInt32();
      const ptrSize = Process.pointerSize;
      for (let i = 0; i < count; i++) {
        const entry = methodsPtr.add(i * ptrSize * 3);
        const name = entry.readPointer().readCString();
        const sig = entry.add(ptrSize).readPointer().readCString();
        const fnPtr = entry.add(ptrSize * 2).readPointer();
        const mod = Process.findModuleByAddress(fnPtr);
        if (mod && mod.name === TARGET_SO) {
          const offset = fnPtr.sub(mod.base);
          console.log(`[A5-SO] RegisterNatives -> ${name}${sig} @ ${mod.name}+${offset}`);
          if (name === "nativeSign") {
            attachTargetNativeFunc(fnPtr, `${mod.name}!${name}`);
          }
        }
      }
    },
  });
}

function watchDlopen() {
  const dlopenPtr = Module.findExportByName(null, "android_dlopen_ext");
  if (!dlopenPtr) {
    return;
  }
  Interceptor.attach(dlopenPtr, {
    onEnter(args) {
      this.soPath = args[0].readCString() || "";
    },
    onLeave() {
      if (this.soPath.includes(TARGET_SO)) {
        const base = Module.findBaseAddress(TARGET_SO);
        console.log(`[A5-SO] ${TARGET_SO} loaded @ ${base}`);
      }
    },
  });
}

if (typeof Interceptor !== "undefined" && typeof Module !== "undefined") {
  watchDlopen();
  hookRegisterNatives();
} else if (typeof console !== "undefined") {
  console.log("[A5 hook_so_native.js] Frida Native 观察脚本语法与结构检查就绪（请在 Frida 环境注入运行）");
}
