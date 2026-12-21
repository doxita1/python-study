package com.demo.shop.net;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Map;
import java.util.TreeMap;

/**
 * A1 教学模拟：JADX 反编译出的典型安卓 Java 层签名工具类（对应课程第 1-7 讲）。
 *
 * 新手阅读 JADX 的 4 个关键线索：
 * 1. TreeMap<String, String> -> 参数会按 key 字典序自动升序排列！
 * 2. APP_SALT 常量字符串 -> 全局搜索 "sign" 或接口路径顺藤摸瓜就能看到。
 * 3. MessageDigest.getInstance("MD5") -> 标准 MD5 摘要算法。
 * 4. (b & 0xFF) -> Java byte 为有符号数（-128..127），转十六进制时必须 & 0xFF 变回无符号 0..255。
 */
public final class SignUtil {
    private static final String APP_SALT = "demo_android_salt_2026";

    private SignUtil() {
    }

    public static String buildSign(Map<String, String> rawParams) {
        TreeMap<String, String> sorted = new TreeMap<>(rawParams);
        StringBuilder sb = new StringBuilder();
        for (Map.Entry<String, String> entry : sorted.entrySet()) {
            if ("sign".equals(entry.getKey()) || entry.getValue() == null) {
                continue;
            }
            if (sb.length() > 0) {
                sb.append('&');
            }
            sb.append(entry.getKey()).append('=').append(entry.getValue());
        }
        sb.append("&salt=").append(APP_SALT);
        return md5Hex(sb.toString());
    }

    private static String md5Hex(String input) {
        try {
            MessageDigest md = MessageDigest.getInstance("MD5");
            byte[] digest = md.digest(input.getBytes(StandardCharsets.UTF_8));
            StringBuilder hex = new StringBuilder(digest.length * 2);
            for (byte b : digest) {
                hex.append(String.format("%02x", b & 0xFF));
            }
            return hex.toString();
        } catch (Exception e) {
            throw new RuntimeException("MD5 unavailable", e);
        }
    }
}
