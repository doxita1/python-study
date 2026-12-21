/**
 * ============================================================================
 * 09 — SharedPreferences 与 SQLite 只读观测脚本（09_sharedpreferences_and_sqlite_observer.js）
 * ============================================================================
 *
 * 【用途（对应 A15 动态密钥链排坑）】
 *   当在 JADX 源码里搜不到硬编码 AES/HMAC 密钥时，App 往往是在首次启动请求 `/device/register`
 *   后把动态密钥/种子存进了 `SharedPreferences`（`/data/data/<pkg>/shared_prefs/*.xml`）或 SQLite！
 *   本脚本纯只读观测：
 *     1. `android.app.SharedPreferencesImpl.getString` 与 `EditorImpl.putString`（自动脱敏敏感凭证）
 *     2. `android.database.sqlite.SQLiteDatabase.rawQuery`（打印查询 SQL 与调用栈）
 *
 * 【运行命令】
 *   frida -U -F -l 05_android_reverse/toolkit/frida_scripts/09_sharedpreferences_and_sqlite_observer.js
 *
 * 【安全与合规】自动遮蔽 token / cookie / password / secret 等敏感键的真实值，仅作只读教学观测。
 */

"use strict";

const SENSITIVE_KEY_RE = /(token|cookie|session|password|passwd|secret|auth|bearer|credential)/i;
const INTERESTING_KEY_RE = /(seed|key|sign|salt|device|token|aes|iv|enc|session|uid)/i;

function maskValue(key, val) {
  const s = val === null || val === undefined ? "<null>" : String(val);
  if (SENSITIVE_KEY_RE.test(String(key || ""))) {
    return `<REDACTED:len=${s.length}>`;
  }
  return s.length > 64 ? `${s.slice(0, 60)}...(len=${s.length})` : s;
}

function getShortStack(limit) {
  try {
    const frames = Java.use("java.lang.Exception").$new().getStackTrace();
    const out = [];
    for (let i = 1; i < Math.min(frames.length, limit || 5); i += 1) {
      out.push("    at " + frames[i].toString());
    }
    return out.join("\n");
  } catch (_) {
    return "    <stack unavailable>";
  }
}

function installStorageObserver() {
  Java.perform(function () {
    console.log("[StorageObserver] 正在挂载 SharedPreferences 与 SQLite 只读观测点...");

    // 1. SharedPreferencesImpl.getString(key, defValue)
    try {
      const SPImpl = Java.use("android.app.SharedPreferencesImpl");
      SPImpl.getString.overload("java.lang.String", "java.lang.String").implementation = function (key, defVal) {
        const res = this.getString(key, defVal);
        if (INTERESTING_KEY_RE.test(String(key))) {
          console.log(`[SP.getString] key=${key} => ${maskValue(key, res)}`);
          console.log(getShortStack(4));
        }
        return res;
      };
    } catch (e) {
      console.log("[StorageObserver] SharedPreferencesImpl.getString 跳过:", e.message);
    }

    // 2. SharedPreferencesImpl$EditorImpl.putString(key, value)
    try {
      const EditorImpl = Java.use("android.app.SharedPreferencesImpl$EditorImpl");
      EditorImpl.putString.overload("java.lang.String", "java.lang.String").implementation = function (key, val) {
        if (INTERESTING_KEY_RE.test(String(key))) {
          console.log(`[SP.putString] key=${key} <= ${maskValue(key, val)}`);
          console.log(getShortStack(4));
        }
        return this.putString(key, val);
      };
    } catch (e) {
      console.log("[StorageObserver] EditorImpl.putString 跳过:", e.message);
    }

    // 3. SQLiteDatabase.rawQuery(sql, selectionArgs)
    try {
      const SQLiteDB = Java.use("android.database.sqlite.SQLiteDatabase");
      SQLiteDB.rawQuery.overload("java.lang.String", "[Ljava.lang.String;").implementation = function (sql, selArgs) {
        const sqlStr = String(sql || "");
        if (/token|key|session|config|cache|user/i.test(sqlStr)) {
          console.log(`[SQLite.rawQuery] sql=${sqlStr.slice(0, 120)} | args_count=${selArgs ? selArgs.length : 0}`);
        }
        return this.rawQuery(sql, selArgs);
      };
    } catch (e) {
      console.log("[StorageObserver] SQLiteDatabase.rawQuery 跳过:", e.message);
    }

    console.log("[StorageObserver] 只读存储观测点已就绪！");
  });
}

if (typeof Java !== "undefined" && Java.available) {
  installStorageObserver();
}
