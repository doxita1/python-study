/*
 * A25 — 大型 App MultiDex (`classes2.dex`) / 动态插件 `DexClassLoader` 加密类参考
 * （JADX 反编译风格教学示例）
 *
 * 为什么新手在 `classes.dex` 里死活搜不到加密类，且用 Frida `Java.use("com.plugin.CryptoCore")` 报 ClassNotFoundException？
 *   1. 大型 App 超过 65536 方法数上限后会拆成 `classes.dex` + `classes2.dex` + `classes3.dex`...（MultiDex）；
 *   2. 更常见的插件化架构还会通过 `DexClassLoader` 在运行时动态加载 `plugin_sec.dex`，
 *      默认的系统 ClassLoader 根本看不到这个插件类——必须用 `Java.enumerateClassLoaders` 找到加载它的那个 ClassLoader！
 */

package com.plugin;

import java.nio.charset.StandardCharsets;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

public class CryptoCore {

    private static final String PLUGIN_HMAC_SALT = "multidex_plugin_salt_2026";

    public static String signPluginRequest(String apiPath, int page, long ts) {
        try {
            String base = "plugin_v2|" + apiPath + "|page=" + page + "|ts=" + ts;
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(PLUGIN_HMAC_SALT.getBytes(StandardCharsets.UTF_8), "HmacSHA256"));
            byte[] raw = mac.doFinal(base.getBytes(StandardCharsets.UTF_8));
            StringBuilder sb = new StringBuilder("plg_");
            for (int i = 0; i < 16; i++) {
                sb.append(String.format("%02x", raw[i] & 0xFF));
            }
            return sb.toString();
        } catch (Exception e) {
            throw new RuntimeException("plugin sign failed", e);
        }
    }
}
