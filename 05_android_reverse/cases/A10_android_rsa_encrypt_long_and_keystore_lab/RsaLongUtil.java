package com.demo.tender.crypto;

import android.content.Context;
import android.util.Base64;
import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.spec.X509EncodedKeySpec;
import javax.crypto.Cipher;

/**
 * A10 教学模拟：金融 / 招标采购类 Android App 经典 assets/*.der 公钥加载 + RSA 分段加密工具类。
 *
 * 逆向必看 2 个关键点：
 * 1. assets/server_pub.der 是原始二进制 X.509 DER 公钥（没有 -----BEGIN PUBLIC KEY----- 文本头！），
 *    直接当 UTF-8 文本打开全是乱码；在 Python 中直接 RSA.import_key(der_bytes) 即可加载！
 * 2. 1024-bit RSA (PKCS1Padding) 单块明文上限 = 1024/8 - 11 = 117 字节！
 *    中文 UTF-8 JSON 很容易超过 117 字节，Java 通过 ByteArrayOutputStream 每 117 字节切一块分别加密再拼接。
 */
public final class RsaLongUtil {
    private static final String RSA_TRANSFORMATION = "RSA/ECB/PKCS1Padding";
    private static final int MAX_ENCRYPT_BLOCK = 117; // 1024-bit RSA PKCS1Padding 最大明文块

    private RsaLongUtil() {
    }

    public static PublicKey loadPublicKeyFromAssets(Context context, String assetName) throws Exception {
        byte[] derBytes;
        try (InputStream is = context.getAssets().open(assetName);
             ByteArrayOutputStream out = new ByteArrayOutputStream()) {
            byte[] buf = new byte[1024];
            int n;
            while ((n = is.read(buf)) != -1) {
                out.write(buf, 0, n);
            }
            derBytes = out.toByteArray();
        }
        X509EncodedKeySpec keySpec = new X509EncodedKeySpec(derBytes);
        return KeyFactory.getInstance("RSA").generatePublic(keySpec);
    }

    public static String encryptLong(String plainJson, PublicKey pubKey) throws Exception {
        byte[] input = plainJson.getBytes(StandardCharsets.UTF_8);
        Cipher cipher = Cipher.getInstance(RSA_TRANSFORMATION);
        cipher.init(Cipher.ENCRYPT_MODE, pubKey);

        try (ByteArrayOutputStream out = new ByteArrayOutputStream()) {
            int offset = 0;
            while (offset < input.length) {
                int chunkLen = Math.min(MAX_ENCRYPT_BLOCK, input.length - offset);
                byte[] encryptedBlock = cipher.doFinal(input, offset, chunkLen);
                out.write(encryptedBlock);
                offset += chunkLen;
            }
            return Base64.encodeToString(out.toByteArray(), Base64.NO_WRAP);
        }
    }
}
