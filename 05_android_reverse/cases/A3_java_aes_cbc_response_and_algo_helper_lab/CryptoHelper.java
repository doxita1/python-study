package com.demo.shop.crypto;

import android.util.Base64;
import java.nio.charset.StandardCharsets;
import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * A3 教学模拟：Android 商业 App 最常见的 AES-128-CBC 双向加解密工具类（对应课程第 15 讲算法助手开发）。
 *
 * 新手 2 个高频必踩坑：
 * 1. Java 写的是 "AES/CBC/PKCS5Padding"，在 Python pycryptodome 中等价于 pad(data, 16, style="pkcs7")！
 * 2. Android 必须传 Base64.NO_WRAP（不插入换行符）；如果错用 Base64.DEFAULT，
 *    每 76 个字符就会多出 '\n'，服务端校验直接返回 HTTP 400！
 */
public final class CryptoHelper {
    private static final String AES_TRANSFORMATION = "AES/CBC/PKCS5Padding";
    private static final String DEMO_KEY = "A3DemoAesKey0016";
    private static final String DEMO_IV = "A3DemoAesIv00016";

    private CryptoHelper() {
    }

    public static String encryptJson(String plainJson) {
        try {
            SecretKeySpec keySpec = new SecretKeySpec(DEMO_KEY.getBytes(StandardCharsets.UTF_8), "AES");
            IvParameterSpec ivSpec = new IvParameterSpec(DEMO_IV.getBytes(StandardCharsets.UTF_8));
            Cipher cipher = Cipher.getInstance(AES_TRANSFORMATION);
            cipher.init(Cipher.ENCRYPT_MODE, keySpec, ivSpec);
            byte[] encrypted = cipher.doFinal(plainJson.getBytes(StandardCharsets.UTF_8));
            return Base64.encodeToString(encrypted, Base64.NO_WRAP);
        } catch (Exception e) {
            throw new RuntimeException("AES encrypt failed", e);
        }
    }

    public static String decryptJson(String cipherB64) {
        try {
            SecretKeySpec keySpec = new SecretKeySpec(DEMO_KEY.getBytes(StandardCharsets.UTF_8), "AES");
            IvParameterSpec ivSpec = new IvParameterSpec(DEMO_IV.getBytes(StandardCharsets.UTF_8));
            Cipher cipher = Cipher.getInstance(AES_TRANSFORMATION);
            cipher.init(Cipher.DECRYPT_MODE, keySpec, ivSpec);
            byte[] raw = Base64.decode(cipherB64, Base64.NO_WRAP);
            byte[] plain = cipher.doFinal(raw);
            return new String(plain, StandardCharsets.UTF_8);
        } catch (Exception e) {
            throw new RuntimeException("AES decrypt failed", e);
        }
    }
}
