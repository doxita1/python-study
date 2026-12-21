/**
 * A25 — 严格只读观察型 Frida MultiDex / `DexClassLoader` 动态插件类定位观测模板
 *
 * 解决新手经典报错：`Error: java.lang.ClassNotFoundException: com.plugin.CryptoCore`！
 * 原理：
 *   1. 观察 `dalvik.system.DexClassLoader.$init` 记录所有动态加载的插件 DEX 路径；
 *   2. 遍历 `Java.enumerateClassLoaders`，把 `Java.classFactory.loader` 切换到真正持有目标类的 ClassLoader，
 *      再只读挂钩 `com.plugin.CryptoCore.signPluginRequest` 打印入参与签名结果。
 *
 * 语法校验（无需手机，PC 端直接运行）：
 *   node --check 05_android_reverse/cases/A25_android_multi_dex_and_plugin_loader_lab/hook_multidex_loader.js
 */

"use strict";

const TARGET_PLUGIN_CLASS = "com.plugin.CryptoCore";

function attachPluginInLoader(loader) {
  const prevLoader = Java.classFactory.loader;
  try {
    Java.classFactory.loader = loader;
    const CryptoCore = Java.use(TARGET_PLUGIN_CLASS);
    CryptoCore.signPluginRequest
      .overload("java.lang.String", "int", "long")
      .implementation = function (apiPath, page, ts) {
        const res = this.signPluginRequest(apiPath, page, ts);
        console.log(`[A25-Plugin] signPluginRequest(${apiPath}, page=${page}, ts=${ts}) -> ${res}`);
        return res;
      };
    console.log(`[A25-Plugin] 已在动态 ClassLoader 中成功挂钩 ${TARGET_PLUGIN_CLASS}`);
    return true;
  } catch (_err) {
    return false;
  } finally {
    Java.classFactory.loader = prevLoader;
  }
}

function observeMultiDexAndPlugin() {
  Java.perform(() => {
    const DexClassLoader = Java.use("dalvik.system.DexClassLoader");
    DexClassLoader.$init
      .overload("java.lang.String", "java.lang.String", "java.lang.String", "java.lang.ClassLoader")
      .implementation = function (dexPath, optDir, libPath, parent) {
        console.log(`[A25-Plugin] DexClassLoader 加载插件: ${dexPath}`);
        return this.$init(dexPath, optDir, libPath, parent);
      };

    Java.enumerateClassLoaders({
      onMatch(loader) {
        try {
          if (loader.findClass(TARGET_PLUGIN_CLASS)) {
            attachPluginInLoader(loader);
          }
        } catch (_notFound) {
          // 当前 ClassLoader 不包含目标插件类，继续扫描下一个
        }
      },
      onComplete() {
        console.log("[A25-Plugin] ClassLoader 枚举扫描完成");
      },
    });
  });
}

if (typeof Java !== "undefined" && Java.available) {
  observeMultiDexAndPlugin();
} else if (typeof console !== "undefined") {
  console.log("[A25 hook_multidex_loader.js] MultiDex & DexClassLoader 只读观察脚本语法检查就绪");
}
