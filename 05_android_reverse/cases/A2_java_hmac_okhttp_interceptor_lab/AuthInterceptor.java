package com.demo.shop.net;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import okhttp3.HttpUrl;
import okhttp3.Interceptor;
import okhttp3.Request;
import okhttp3.RequestBody;
import okhttp3.Response;
import okio.Buffer;

/**
 * A2 教学模拟：真实商业 App 中最高频的 OkHttp3 Interceptor 统一加签拦截器（对应课程第 10-14 讲）。
 *
 * 逆向定位口诀：在 JADX 里直接搜 "X-App-Sign" 或 "implements Interceptor"，
 * 几乎 100% 一步直达请求统一签名入口！
 */
public final class AuthInterceptor implements Interceptor {
    private static final String APP_HMAC_SECRET = "A2#DemoOkHttpHmacKey2026";

    @Override
    public Response intercept(Chain chain) throws IOException {
        Request orig = chain.request();
        String method = orig.method().toUpperCase();
        HttpUrl url = orig.url();
        String path = url.encodedPath();
        String canonicalQuery = buildCanonicalQuery(url);
        String deviceTs = String.valueOf(System.currentTimeMillis() / 1000L);
        String bodyMd5 = md5Hex(readRequestBody(orig.body()));

        String appSign = computeSign(method, path, canonicalQuery, deviceTs, bodyMd5);
        Request signed = orig.newBuilder()
                .header("X-Device-Ts", deviceTs)
                .header("X-Body-Md5", bodyMd5)
                .header("X-App-Sign", appSign)
                .build();
        return chain.proceed(signed);
    }

    public static String buildCanonicalQuery(HttpUrl url) {
        List<String> names = new ArrayList<>(url.queryParameterNames());
        Collections.sort(names);
        StringBuilder sb = new StringBuilder();
        for (String name : names) {
            if (sb.length() > 0) {
                sb.append('&');
            }
            sb.append(name).append('=').append(url.queryParameter(name));
        }
        return sb.toString();
    }

    public static String computeSign(
            String method, String path, String canonicalQuery, String ts, String bodyMd5) {
        String signingStr = method + "\n" + path + "\n" + canonicalQuery + "\n" + ts + "\n" + bodyMd5;
        return hmacSha256Hex(APP_HMAC_SECRET, signingStr);
    }

    private static byte[] readRequestBody(RequestBody body) throws IOException {
        if (body == null) {
            return new byte[0];
        }
        Buffer buf = new Buffer();
        body.writeTo(buf);
        return buf.readByteArray();
    }

    private static String md5Hex(byte[] raw) {
        try {
            byte[] digest = MessageDigest.getInstance("MD5").digest(raw);
            return bytesToHex(digest);
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
    }

    private static String hmacSha256Hex(String secret, String message) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(secret.getBytes(StandardCharsets.UTF_8), "HmacSHA256"));
            return bytesToHex(mac.doFinal(message.getBytes(StandardCharsets.UTF_8)));
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
    }

    private static String bytesToHex(byte[] bytes) {
        StringBuilder sb = new StringBuilder(bytes.length * 2);
        for (byte b : bytes) {
            sb.append(String.format("%02x", b & 0xFF));
        }
        return sb.toString();
    }
}
