package com.demo.gov.crypto;

import android.util.Base64;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Map;
import java.util.TreeMap;
import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * A9 教学模拟：政务 / 民生 / 医疗类 Android App 经典双国密混合加密工具类。
 *
 * 协议特征（JADX 抓包高频组合）：
 * 1. X-Sm3-Sign : TreeMap 升序拼接 Query/元参数 + "&salt=" + SM3_SALT -> 标准 SM3 64 位小写 Hex
 * 2. X-Enc-Key  : 每次请求随机生成 16 字节 SM4 会话密钥，用服务端 04 开头 130 位 Hex 未压缩 SM2 公钥，
 *                 按 C1C3C2 顺序加密（密文前带 0x04），再 Base64.NO_WRAP 放入请求头！
 * 3. data       : 用随机 16 字节 SM4 密钥 + 固定/约定 IV 做 SM4/CBC/PKCS7Padding，再 Base64.NO_WRAP！
 */
public final class GuomiAppCrypto {
    public static final String SM3_SALT = "A9#GovSm3Salt2026";
    public static final String SM4_IV = "A9GovSm4Iv000016";

    private GuomiAppCrypto() {
    }

    public static String computeSm3Sign(Map<String, String> params) {
        TreeMap<String, String> sorted = new TreeMap<>(params);
        StringBuilder sb = new StringBuilder();
        for (Map.Entry<String, String> entry : sorted.entrySet()) {
            if (sb.length() > 0) {
                sb.append('&');
            }
            sb.append(entry.getKey()).append('=').append(entry.getValue());
        }
        sb.append("&salt=").append(SM3_SALT);
        // 底层调用 BouncyCastle SM3Digest（64 位小写十六进制）
        return nativeOrBcSm3Hex(sb.toString().getBytes(StandardCharsets.UTF_8));
    }

    public static byte[] generateSessionSm4Key() {
        byte[] key = new byte[16];
        new SecureRandom().nextBytes(key);
        return key;
    }

    public static String wrapKeyWithSm2C1C3C2(byte[] sm4Key16, String pubKeyHexWith04) {
        // BouncyCastle SM2Engine(Mode.C1C3C2) 输出默认带 0x04 开头（Python gmssl 需去掉首字节 0x04！）
        byte[] c1c3c2With04 = bcSm2EncryptC1C3C2(sm4Key16, pubKeyHexWith04);
        return Base64.encodeToString(c1c3c2With04, Base64.NO_WRAP);
    }

    public static String encryptSm4CbcNoWrap(String plainJson, byte[] sm4Key16) throws Exception {
        Cipher cipher = Cipher.getInstance("SM4/CBC/PKCS7Padding", "BC");
        cipher.init(
                Cipher.ENCRYPT_MODE,
                new SecretKeySpec(sm4Key16, "SM4"),
                new IvParameterSpec(SM4_IV.getBytes(StandardCharsets.UTF_8)));
        byte[] ct = cipher.doFinal(plainJson.getBytes(StandardCharsets.UTF_8));
        return Base64.encodeToString(ct, Base64.NO_WRAP);
    }

    public static String decryptSm4CbcNoWrap(String cipherB64, byte[] sm4Key16) throws Exception {
        Cipher cipher = Cipher.getInstance("SM4/CBC/PKCS7Padding", "BC");
        cipher.init(
                Cipher.DECRYPT_MODE,
                new SecretKeySpec(sm4Key16, "SM4"),
                new IvParameterSpec(SM4_IV.getBytes(StandardCharsets.UTF_8)));
        byte[] plain = cipher.doFinal(Base64.decode(cipherB64, Base64.NO_WRAP));
        return new String(plain, StandardCharsets.UTF_8);
    }

    // 以下为 BouncyCastle 调用占位声明（对应完整实现见 mock_server_and_client.py）
    private static String nativeOrBcSm3Hex(byte[] input) {
        throw new UnsupportedOperationException("BC SM3Digest stub");
    }

    private static byte[] bcSm2EncryptC1C3C2(byte[] data, String pubKeyHexWith04) {
        throw new UnsupportedOperationException("BC SM2Engine(Mode.C1C3C2) stub");
    }
}
