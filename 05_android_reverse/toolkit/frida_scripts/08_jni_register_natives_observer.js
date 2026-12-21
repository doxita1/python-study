/**
 * ============================================================================
 * 08 — JNI RegisterNatives 动态注册表只读观测脚本（08_jni_register_natives_observer.js）
 * ============================================================================
 *
 * 【用途（对应第 18–21 讲 Native SO 动态注册定位）】
 *   许多 SO 不会导出 `Java_com_xxx_sign` 静态符号，而是在 `JNI_OnLoad` 中调用 `RegisterNatives`
 *   把 Java `native` 方法悄悄绑定到任意 SO 偏移地址！
 *   本脚本纯只读观测 `libart.so` 的 `RegisterNatives` 调用，自动打印一张清晰映射表：
 *     [Java 类名] :: [方法名][JNI 签名]  ==>  [目标 .so 名称 + 精确相对偏移 0x...]
 *   把打印出的偏移直接按 `G` 贴进 IDA / Ghidra 即可秒定位真实 C/汇编函数！
 *
 * 【运行命令】
 *   frida -U -f com.example.target -l 05_android_reverse/toolkit/frida_scripts/08_jni_register_natives_observer.js
 *
 * 【合规声明】仅作只读符号注册表观察，不修改函数指针、不绕过保护。
 */

"use strict";

function safeReadStr(ptrVal) {
  try {
    return ptrVal && !ptrVal.isNull() ? ptrVal.readCString() : "<null>";
  } catch (_) {
    return "<unreadable>";
  }
}

function tryGetJavaClassName(jclassPtr) {
  try {
    if (typeof Java !== "undefined" && Java.available) {
      const env = Java.vm.tryGetEnv();
      if (env && jclassPtr && !jclassPtr.isNull()) {
        return env.getClassName(jclassPtr);
      }
    }
  } catch (_) {
    // 早期阶段 Java VM 尚未完全就绪时优雅降级
  }
  return "<jclass@" + String(jclassPtr) + ">";
}

function installRegisterNativesObserver() {
  const libart = Process.findModuleByName("libart.so");
  if (!libart) {
    console.log("[RegNativesObserver] 未找到 libart.so（请确认运行在 Android ART 环境）");
    return;
  }

  let regAddr = null;
  const symbols = libart.enumerateSymbols();
  for (let i = 0; i < symbols.length; i += 1) {
    const sym = symbols[i];
    if (
      sym.name.indexOf("art") !== -1 &&
      sym.name.indexOf("JNI") !== -1 &&
      sym.name.indexOf("RegisterNatives") !== -1 &&
      sym.name.indexOf("CheckJNI") === -1
    ) {
      regAddr = sym.address;
      console.log(`[RegNativesObserver] 已定位 ART RegisterNatives: ${sym.name} @ ${regAddr}`);
      break;
    }
  }

  if (!regAddr) {
    console.log("[RegNativesObserver] 未在 libart.so 符号表中匹配到 RegisterNatives");
    return;
  }

  Interceptor.attach(regAddr, {
    onEnter: function (args) {
      // jint RegisterNatives(JNIEnv *env, jclass clazz, const JNINativeMethod *methods, jint nMethods)
      const clazz = args[1];
      const methodsPtr = args[2];
      const count = args[3].toInt32();
      const clsName = tryGetJavaClassName(clazz);
      const ptrSize = Process.pointerSize;

      console.log(`\n[RegisterNatives] 类=${clsName} | 注册方法数=${count}`);
      for (let i = 0; i < count; i += 1) {
        const item = methodsPtr.add(i * ptrSize * 3);
        const mName = safeReadStr(item.readPointer());
        const mSig = safeReadStr(item.add(ptrSize).readPointer());
        const fnPtr = item.add(ptrSize * 2).readPointer();
        const mod = Process.findModuleByAddress(fnPtr);
        const loc = mod
          ? `${mod.name} + 0x${fnPtr.sub(mod.base).toString(16)} (abs=${fnPtr})`
          : `unknown(${fnPtr})`;
        console.log(`  [${i}] ${clsName}.${mName}${mSig}  ==>  ${loc}`);
      }
    },
  });
}

if (typeof Interceptor !== "undefined" && typeof Process !== "undefined") {
  installRegisterNativesObserver();
}
