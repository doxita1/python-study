package com.demo.member.session;

import android.content.Context;
import android.content.SharedPreferences;
import android.util.Base64;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * A15 教学模拟：找不到硬编码 AES 密钥？—— 动态 /api/device/register + SharedPreferences 持久化密钥链。
 *
 * 逆向定位套路：
 * 1. JADX 里找不到写死的 16 字节 AES Key，只看到 prefs.getString("enc_seed", "")！
 * 2. 反查 "enc_seed" 的写入位置（putString("enc_seed", ...)），立刻定位到首次启动调用的
 *    POST /api/device/register 接口！
 * 3. 在 Python 爬虫里只需先模拟调一次 /api/device/register 拿到动态 device_id + enc_seed，
 *    按同样公式派生 16 字节 AES 会话密钥即可全程畅通。
 */
public final class DeviceSessionStore {
    public static final String PREFS_NAME = "app_sec_prefs";
    public static final String KEY_DEVICE_ID = "device_id";
    public static final String KEY_ENC_SEED = "enc_seed";
    private static final String APP_PEPPER = "A15#AppPepper2026";
    private static final String AES_IV = "A15SessionIv0016";

    private final SharedPreferences prefs;

    public DeviceSessionStore(Context context) {
        this.prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE);
    }

    public void saveRegistration(String deviceId, String encSeed) {
        prefs.edit()
                .putString(KEY_DEVICE_ID, deviceId)
                .putString(KEY_ENC_SEED, encSeed)
                .apply();
    }

    public String getDeviceId() {
        return prefs.getString(KEY_DEVICE_ID, "");
    }

    public String getEncSeed() {
        return prefs.getString(KEY_ENC_SEED, "");
    }

    public byte[] deriveSessionAesKey() throws Exception {
        String material = getDeviceId() + ":" + getEncSeed() + ":" + APP_PEPPER;
        byte[] sha256 = MessageDigest.getInstance("SHA-256")
                .digest(material.getBytes(StandardCharsets.UTF_8));
        byte[] key16 = new byte[16];
        System.arraycopy(sha256, 0, key16, 0, 16);
        return key16;
    }

    public String encryptBody(String plainJson) throws Exception {
        Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");
        cipher.init(
                Cipher.ENCRYPT_MODE,
                new SecretKeySpec(deriveSessionAesKey(), "AES"),
                new IvParameterSpec(AES_IV.getBytes(StandardCharsets.UTF_8)));
        return Base64.encodeToString(cipher.doFinal(plainJson.getBytes(StandardCharsets.UTF_8)), Base64.NO_WRAP);
    }

    public String computeDeviceSign(String ts, int page, String cipherB64) throws Exception {
        byte[] cipherHash = MessageDigest.getInstance("SHA-256")
                .digest(cipherB64.getBytes(StandardCharsets.UTF_8));
        String signingStr = getDeviceId() + "|" + ts + "|" + page + "|" + bytesToHex(cipherHash);
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(getEncSeed().getBytes(StandardCharsets.UTF_8), "HmacSHA256"));
        return bytesToHex(mac.doFinal(signingStr.getBytes(StandardCharsets.UTF_8)));
    }

    private static String bytesToHex(byte[] bytes) {
        StringBuilder sb = new StringBuilder(bytes.length * 2);
        for (byte b : bytes) {
            sb.append(String.format("%02x", b & 0xFF));
        }
        return sb.toString();
    }
}
