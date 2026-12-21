/**
 * ============================================================================
 * 03 — 通用重载安全 Java 方法观测模板（03_java_method_hook_template.js）
 * ============================================================================
 *
 * 【用途（对应第 11–13 讲 Frida Java 基础与重载坑）】
 *   1. 自动遍历目标方法的所有 `overloads`，彻底告别新手高频报错 `Error: method has more than one overload`；
 *   2. 内置 `bytesToHex` / `bytesToUtf8` / `printStack` / `inspectInstances (Java.choose)` 常用工具；
 *   3. 只需修改顶部的 `TARGET_CLASS` 和 `TARGET_METHOD` 即可立即复用！
 *
 * 【运行命令】
 *   frida -U -F -l 05_android_reverse/toolkit/frida_scripts/03_java_method_hook_template.js
 */

"use strict";

const TARGET_CLASS = "com.demo.shopapp.SignUtil";
const TARGET_METHOD = "buildSign";
const PRINT_STACK = true;

function bytesToHex(javaByteArray) {
  if (!javaByteArray) return "<null>";
  const arr = Java.array("byte", javaByteArray);
  let hex = "";
  for (let i = 0; i < arr.length; i += 1) {
    hex += (arr[i] & 0xff).toString(16).padStart(2, "0");
  }
  return hex;
}

function bytesToUtf8(javaByteArray) {
  if (!javaByteArray) return "<null>";
  try {
    return Java.use("java.lang.String").$new(javaByteArray, "UTF-8").toString();
  } catch (_) {
    return `<bytes hex=${bytesToHex(javaByteArray).slice(0, 64)}>`;
  }
}

function formatArg(arg) {
  if (arg === null || arg === undefined) return String(arg);
  if (arg.$className === "[B") {
    return `byte[${arg.length}](hex=${bytesToHex(arg).slice(0, 48)})`;
  }
  try {
    return String(arg);
  } catch (_) {
    return "<unprintable>";
  }
}

function printJavaStack(maxDepth) {
  const frames = Java.use("java.lang.Exception").$new().getStackTrace();
  for (let i = 1; i < Math.min(frames.length, maxDepth || 6); i += 1) {
    console.log("    at " + frames[i].toString());
  }
}

/**
 * 重载安全观测封装：自动 Hook 指定方法名的全部重载版本（纯只读记录，不篡改行为）。
 */
function observeAllOverloads(className, methodName) {
  Java.perform(function () {
    const Cls = Java.use(className);
    const methodObj = Cls[methodName];
    if (!methodObj || !methodObj.overloads) {
      console.log(`[HookTemplate] 未找到方法: ${className}.${methodName}`);
      return;
    }

    const overloads = methodObj.overloads;
    console.log(`[HookTemplate] 发现 ${overloads.length} 个重载: ${className}.${methodName}`);

    overloads.forEach(function (ov, idx) {
      const sigTypes = ov.argumentTypes.map((t) => t.className).join(", ");
      ov.implementation = function () {
        const argList = [];
        for (let i = 0; i < arguments.length; i += 1) {
          argList.push(`arg${i}=${formatArg(arguments[i])}`);
        }
        const retval = ov.apply(this, arguments);
        console.log(`\n[CALL #${idx}] ${className}.${methodName}(${sigTypes})`);
        console.log(`  IN : ${argList.join(" | ")}`);
        console.log(`  OUT: ${formatArg(retval)}`);
        if (PRINT_STACK) printJavaStack(5);
        return retval;
      };
    });
  });
}

/**
 * 可选：使用 Java.choose 搜索堆中已存在的目标类实例（用于排查对象成员变量/盐值状态）。
 */
function findLiveInstances(className, maxCount) {
  Java.perform(function () {
    let seen = 0;
    Java.choose(className, {
      onMatch: function (instance) {
        seen += 1;
        console.log(`[Java.choose #${seen}] instance = ${instance.toString()}`);
        if (seen >= (maxCount || 3)) return "stop";
      },
      onComplete: function () {
        console.log(`[Java.choose] 扫描完成，共命中 ${seen} 个实例。`);
      },
    });
  });
}

if (typeof Java !== "undefined" && Java.available) {
  observeAllOverloads(TARGET_CLASS, TARGET_METHOD);
}
