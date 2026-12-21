/**
 * ============================================================================
 * 04 — Native SO 层只读追踪模板（04_native_so_tracer.js）
 * ============================================================================
 *
 * 【用途（对应第 18–21 讲 Frida Hook SO）】
 *   1. 观测 `android_dlopen_ext`：精准捕获目标 `.so` 加载完成的瞬间（解决 Spawn 阶段 SO 尚未加载报错）；
 *   2. 观测 `JNI_OnLoad` 与 `libart.so` 的 `RegisterNatives`：自动打印动态注册的 Java 方法名、JNI 签名与真实 SO 偏移地址；
 *   3. 示范 `Interceptor.attach` 读取 ARM64 寄存器参数（`args[0]=JNIEnv*`, `args[1]=jclass/jobject`, `args[2..]=实参`）与 `hexdump`。
 *
 * 【运行命令】
 *   frida -U -f com.example.target -l 05_android_reverse/toolkit/frida_scripts/04_native_so_tracer.js
 *
 * 【合规声明】仅作只读符号与内存学习观测，不修改指令、不绕过商业保护。
 */

"use strict";

const TARGET_SO_NAME = "libdemosign.so";
const TARGET_FUNC_OFFSET = 0x1234; // 按 IDA / Ghidra 看到的静态偏移按需替换

function safeReadUtf8(ptrVal) {
  try {
    return ptrVal && !ptrVal.isNull() ? ptrVal.readCString() : "<null>";
  } catch (_) {
    return "<unreadable>";
  }
}

/**
 * 观测指定 SO 偏移处的 C/JNI 函数入参与返回值（按需传入真实偏移）。
 */
function attachTargetOffset(soBase, relOffset) {
  const targetAddr = soBase.add(relOffset);
  console.log(`[SOTracer] Attach ${TARGET_SO_NAME} + 0x${relOffset.toString(16)} => ${targetAddr}`);

  Interceptor.attach(targetAddr, {
    onEnter: function (args) {
      // ARM64 JNI 约定：args[0]=x0(JNIEnv*), args[1]=x1(jclass/jobject), args[2]=x2(arg0)...
      this.bufPtr = args[2];
      this.bufLen = args[3] ? args[3].toInt32() : 0;
      console.log(`[Native.onEnter] x2=${this.bufPtr} | len=${this.bufLen}`);
      if (this.bufPtr && !this.bufPtr.isNull() && this.bufLen > 0 && this.bufLen <= 256) {
        console.log(hexdump(this.bufPtr, { length: this.bufLen, header: false, ansi: false }));
      }
    },
    onLeave: function (retval) {
      console.log(`[Native.onLeave] x0(retval) = ${retval}`);
    },
  });
}

/**
 * 观测 libart.so 中的 RegisterNatives，把动态注册的 Java 方法直接映射到 SO 偏移！
 */
function observeRegisterNatives() {
  const libart = Process.findModuleByName("libart.so");
  if (!libart) {
    console.log("[SOTracer] 未找到 libart.so");
    return;
  }
  const symbols = libart.enumerateSymbols();
  let regAddr = null;
  for (let i = 0; i < symbols.length; i += 1) {
    const name = symbols[i].name;
    if (name.indexOf("art") !== -1 && name.indexOf("JNI") !== -1 && name.indexOf("RegisterNatives") !== -1 && name.indexOf("CheckJNI") === -1) {
      regAddr = symbols[i].address;
      console.log(`[SOTracer] 命中 RegisterNatives 符号: ${name} @ ${regAddr}`);
      break;
    }
  }
  if (!regAddr) return;

  Interceptor.attach(regAddr, {
    onEnter: function (args) {
      const methodsPtr = args[2];
      const methodCount = args[3].toInt32();
      const ptrSize = Process.pointerSize;
      for (let i = 0; i < methodCount; i += 1) {
        const entry = methodsPtr.add(i * ptrSize * 3);
        const mName = safeReadUtf8(entry.readPointer());
        const mSig = safeReadUtf8(entry.add(ptrSize).readPointer());
        const fnPtr = entry.add(ptrSize * 2).readPointer();
        const mod = Process.findModuleByAddress(fnPtr);
        const modInfo = mod ? `${mod.name} + 0x${fnPtr.sub(mod.base).toString(16)}` : String(fnPtr);
        console.log(`[RegisterNatives] ${mName}${mSig}  ==>  ${modInfo}`);
      }
    },
  });
}

/**
 * 观测 android_dlopen_ext，在目标 SO 加载完成后立刻打印基址与 JNI_OnLoad。
 */
function watchSoLoad(soName) {
  const dlopenPtr = Module.findExportByName(null, "android_dlopen_ext");
  if (!dlopenPtr) return;

  Interceptor.attach(dlopenPtr, {
    onEnter: function (args) {
      const loadedPath = safeReadUtf8(args[0]);
      this.matched = loadedPath.indexOf(soName) !== -1;
      if (this.matched) {
        console.log(`[dlopen] 检测到正在加载目标 SO: ${loadedPath}`);
      }
    },
    onLeave: function () {
      if (!this.matched) return;
      const mod = Process.findModuleByName(soName);
      if (!mod) return;
      console.log(`[dlopen] 目标 SO 加载完成: ${mod.name} | base=${mod.base} | size=${mod.size}`);
      const jniOnLoad = mod.findExportByName("JNI_OnLoad");
      if (jniOnLoad) {
        console.log(`[dlopen] 导出 JNI_OnLoad @ ${jniOnLoad} (offset=0x${jniOnLoad.sub(mod.base).toString(16)})`);
      }
      if (TARGET_FUNC_OFFSET > 0 && TARGET_FUNC_OFFSET < mod.size) {
        attachTargetOffset(mod.base, TARGET_FUNC_OFFSET);
      }
    },
  });
}

if (typeof Interceptor !== "undefined" && typeof Process !== "undefined") {
  observeRegisterNatives();
  watchSoLoad(TARGET_SO_NAME);
}
