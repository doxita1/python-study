package com.demo.kotlinshop.repo;

import android.util.Base64;
import com.google.gson.Gson;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * A17 教学模拟：2026 现代 Kotlin App 用 JADX 反编译出的协程状态机（ContinuationImpl + invokeSuspend）。
 *
 * 新手阅读 Kotlin suspend 函数 3 条心法：
 * 1. Kotlin 的 suspend fun 编译后会变成带 `int label` 的状态机 `switch (this.label)`：
 *    case 0 = 挂起前准备（拼 JSON、算哈希、AES-GCM 加密）；
 *    case 1 = 网络调用返回后（拿密文响应、AES-GCM 解密还原）。
 * 2. Kotlin/Java 默认 `new Gson().toJson(obj)` 会【自动跳过所有值为 null 的字段】！
 *    例如 QueryPayload(page=1, keyword="手机", remark=null) 序列化后根本没有 "remark"！
 * 3. Android `Cipher.getInstance("AES/GCM/NoPadding")` + `GCMParameterSpec(128, iv12)`：
 *    `doFinal()` 返回的是 `ciphertext || tag16` 拼接在一起的字节数组！
 */
public final class KotlinRepoDecompiled {
    private static final String AES_256_KEY = "A17#KotlinCoroutinesAes256Key!32"; // 32 字节
    private static final String PAYLOAD_HMAC_KEY = "A17#KotlinGsonHashSecret2026";
    private final Gson gson = new Gson(); // 默认不序列化 null 字段

    public static final class QueryPayload {
        public final int page;
        public final String keyword;
        public final String remark; // 为 null 时 Gson 自动省略！

        public QueryPayload(int page, String keyword, String remark) {
            this.page = page;
            this.keyword = keyword;
            this.remark = remark;
        }
    }

    /** 模拟 JADX 反编译出的 suspend fun 状态机核心骨架（switch (this.label)） */
    public Object invokeSuspend(int label, int page, String keyword, String ts, byte[] serverResp) throws Exception {
        switch (label) {
            case 0: {
                // Step 0: 构造 Kotlin data class（remark=null 会被 Gson 自动省略）
                QueryPayload req = new QueryPayload(page, keyword, null);
                String json = gson.toJson(req);

                // Step 1: 计算去掉 null 后的 JSON HMAC-SHA256
                String payloadHash = hmacSha256Hex(PAYLOAD_HMAC_KEY, json);

                // Step 2: 生成 12 字节随机 IV + AAD，用 AES/GCM/NoPadding 加密（末尾自动拼 16 字节 AuthTag）
                byte[] iv12 = new byte[12];
                new SecureRandom().nextBytes(iv12);
                String aad = "v1:" + page + ":" + ts;
                byte[] ctAndTag = encryptAesGcm(json.getBytes(StandardCharsets.UTF_8), iv12, aad);

                return new String[] {
                    aad,
                    Base64.encodeToString(iv12, Base64.NO_WRAP),
                    payloadHash,
                    Base64.encodeToString(ctAndTag, Base64.NO_WRAP)
                };
            }
            case 1: {
                // 挂起点恢复：解密服务端返回的 AES-256-GCM 密文（serverResp 同样为 ct || tag16）
                return serverResp;
            }
            default:
                throw new IllegalStateException("call to 'resume' before 'invoke' with coroutine");
        }
    }

    public static byte[] encryptAesGcm(byte[] plain, byte[] iv12, String aad) throws Exception {
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(
                Cipher.ENCRYPT_MODE,
                new SecretKeySpec(AES_256_KEY.getBytes(StandardCharsets.UTF_8), "AES"),
                new GCMParameterSpec(128, iv12));
        cipher.updateAAD(aad.getBytes(StandardCharsets.US_ASCII));
        return cipher.doFinal(plain); // 返回 ciphertext || tag(16B)
    }

    private static String hmacSha256Hex(String key, String text) throws Exception {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(key.getBytes(StandardCharsets.UTF_8), "HmacSHA256"));
        byte[] out = mac.doFinal(text.getBytes(StandardCharsets.UTF_8));
        StringBuilder sb = new StringBuilder(out.length * 2);
        for (byte b : out) {
            sb.append(String.format("%02x", b & 0xFF));
        }
        return sb.toString();
    }
}
