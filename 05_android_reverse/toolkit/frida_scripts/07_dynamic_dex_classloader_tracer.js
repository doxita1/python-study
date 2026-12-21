/**
 * ============================================================================
 * 07 — 动态 DEX 与自定义 ClassLoader 只读追踪脚本（07_dynamic_dex_classloader_tracer.js）
 * ============================================================================
 *
 * 【用途（对应第 12–16 讲 Frida Java 动态加载类找不到报错排坑）】
 *   当 `Java.use("com.demo.plugin.SignUtil")` 报错 `ClassNotFoundException` 时，
 *   往往是因为目标类位于动态插件/热更新 DEX 中，由自定义 `DexClassLoader` 加载而非默认 ClassLoader！
 *   本脚本纯只读观测：
 *     1. `dalvik.system.DexClassLoader.$init` / `PathClassLoader.$init` / `InMemoryDexClassLoader.$init`
 *     2. 枚举当前进程全部已加载 ClassLoader，精确定位持有目标类的 ClassLoader！
 *
 * 【运行命令】
 *   frida -U -f com.example.target -l 05_android_reverse/toolkit/frida_scripts/07_dynamic_dex_classloader_tracer.js
 *
 * 【合规声明】仅作 ClassLoader 与动态类加载生命周期只读观测，不修改加载逻辑、不脱壳。
 */

"use strict";

const TARGET_PLUGIN_CLASS = "com.demo.plugin.SignUtil"; // 按需修改为目标动态类名

function printShortStack(limit) {
  try {
    const frames = Java.use("java.lang.Exception").$new().getStackTrace();
    for (let i = 1; i < Math.min(frames.length, limit || 5); i += 1) {
      console.log("    at " + frames[i].toString());
    }
  } catch (_) {
    // ignore
  }
}

function observeClassLoaders() {
  Java.perform(function () {
    console.log("[ClassLoaderTracer] 正在挂载只读 DexClassLoader / InMemoryDexClassLoader 观测点...");

    // 1. DexClassLoader(dexPath, optimizedDirectory, librarySearchPath, parent)
    try {
      const DexCL = Java.use("dalvik.system.DexClassLoader");
      DexCL.$init.overload(
        "java.lang.String",
        "java.lang.String",
        "java.lang.String",
        "java.lang.ClassLoader"
      ).implementation = function (dexPath, optDir, libPath, parent) {
        console.log(`\n[DexClassLoader.$init] dexPath=${dexPath} | libPath=${libPath}`);
        printShortStack(4);
        return this.$init(dexPath, optDir, libPath, parent);
      };
    } catch (e) {
      console.log("[ClassLoaderTracer] DexClassLoader Hook 跳过:", e.message);
    }

    // 2. PathClassLoader(dexPath, librarySearchPath, parent)
    try {
      const PathCL = Java.use("dalvik.system.PathClassLoader");
      PathCL.$init.overload(
        "java.lang.String",
        "java.lang.String",
        "java.lang.ClassLoader"
      ).implementation = function (dexPath, libPath, parent) {
        console.log(`[PathClassLoader.$init] dexPath=${dexPath}`);
        return this.$init(dexPath, libPath, parent);
      };
    } catch (_) {
      // ignore
    }

    // 3. InMemoryDexClassLoader(ByteBuffer, ClassLoader) (Android 8.0+)
    try {
      const MemCL = Java.use("dalvik.system.InMemoryDexClassLoader");
      MemCL.$init.overload("java.nio.ByteBuffer", "java.lang.ClassLoader").implementation = function (buf, parent) {
        const cap = buf ? buf.capacity() : 0;
        console.log(`\n[InMemoryDexClassLoader.$init] ByteBuffer capacity=${cap} bytes`);
        printShortStack(4);
        return this.$init(buf, parent);
      };
    } catch (_) {
      // Android 8 以下无此类，正常忽略
    }
  });
}

/**
 * 枚举全部活跃 ClassLoader，只读查找目标插件类所在的加载器。
 */
function findClassAcrossLoaders(className) {
  Java.perform(function () {
    let loaderIdx = 0;
    let matched = false;
    Java.enumerateClassLoaders({
      onMatch: function (loader) {
        loaderIdx += 1;
        try {
          if (loader.findClass(className)) {
            matched = true;
            console.log(`[ClassLoaderFinder] 在 Loader #${loaderIdx} (${loader.$className}) 中找到目标类: ${className}`);
          }
        } catch (_) {
          // 当前 loader 不含该类，继续下一个
        }
      },
      onComplete: function () {
        console.log(`[ClassLoaderFinder] 扫描完成（共检查 ${loaderIdx} 个 ClassLoader，命中=${matched}）。`);
      },
    });
  });
}

if (typeof Java !== "undefined" && Java.available) {
  observeClassLoaders();
  findClassAcrossLoaders(TARGET_PLUGIN_CLASS);
}
