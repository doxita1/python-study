/**
 * A15 教学模拟：只读观察型 Frida SharedPreferences Hook 脚本（追踪动态密钥写入与读取）。
 *
 * 合规说明：严格只读观察用途，仅观测 app_sec_prefs 中关键键名的读写长度与调用栈，不篡改存储值。
 * 用法（真机/模拟器学习场景）：
 *   frida -U -f com.demo.member -l 05_android_reverse/cases/A15_android_sharedprefs_and_device_token_lab/hook_sharedprefs.js
 */

"use strict";

function maskPreview(val) {
  if (!val) {
    return "<empty>";
  }
  const s = String(val);
  return s.length <= 8 ? `<len=${s.length}>` : `${s.slice(0, 4)}***<len=${s.length}>`;
}

function startObserveSharedPrefs() {
  Java.perform(function () {
    const INTERESTING_KEYS = ["device_id", "enc_seed", "session_token", "aes_key"];

    const SpImpl = Java.use("android.app.SharedPreferencesImpl");
    SpImpl.getString.overload("java.lang.String", "java.lang.String").implementation = function (
      key,
      defVal
    ) {
      const value = this.getString(key, defVal);
      if (INTERESTING_KEYS.includes(String(key))) {
        console.log(`[A15 Prefs Observer] getString("${key}") -> ${maskPreview(value)}`);
      }
      return value;
    };

    const EditorImpl = Java.use("android.app.SharedPreferencesImpl$EditorImpl");
    EditorImpl.putString.overload("java.lang.String", "java.lang.String").implementation = function (
      key,
      value
    ) {
      if (INTERESTING_KEYS.includes(String(key))) {
        console.log(`[A15 Prefs Observer] putString("${key}", ${maskPreview(value)})`);
      }
      return this.putString(key, value);
    };
  });
}

if (typeof Java !== "undefined" && Java.available) {
  startObserveSharedPrefs();
}
