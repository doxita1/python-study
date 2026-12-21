/*
 * A29 — Android OkHttp3 `CookieJar` + `Authenticator` (JWT 401 自动续签 + X-Nonce 防重放 + +35s 时钟校准)
 * （JADX 反编译风格教学参考）
 *
 * 商业 App 最常见的弹性认证 4 件套：
 *   1. CookieJar：持久化登录下发的会话 Cookie（如 `app_sid`），续签接口也会校验该 Cookie；
 *   2. 时钟偏移校准：首次请求 `/api/mobile/time` 算出 `serverOffsetMs`，避免本地时钟偏差触发 `401 clock_skew`；
 *   3. 防重放 Nonce：每次请求（包含 401 续签后的重试请求！）都必须生成全新 `X-Nonce`，复用旧 Nonce 会触发 `409 replay_detected`；
 *   4. Authenticator：拦截 `401 token_expired`，自动调用 `/api/auth/refresh` 换新 JWT 并重算 `X-Nonce` / `X-Auth-Sign` 重试。
 */

package com.demo.auth.net;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.UUID;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

import okhttp3.Authenticator;
import okhttp3.Request;
import okhttp3.Response;
import okhttp3.Route;

public class TokenAuthenticator implements Authenticator {

    private static final String AUTH_HMAC_SECRET = "a29_okhttp_auth_secret_2026";
    private volatile String accessToken;
    private volatile String refreshToken;
    private volatile long serverOffsetMs = 0L;

    public interface RefreshApi {
        String refreshJwt(String refreshToken) throws IOException;
    }

    private final RefreshApi refreshApi;

    public TokenAuthenticator(String accessToken, String refreshToken, RefreshApi refreshApi) {
        this.accessToken = accessToken;
        this.refreshToken = refreshToken;
        this.refreshApi = refreshApi;
    }

    public void setServerOffsetMs(long offsetMs) {
        this.serverOffsetMs = offsetMs;
    }

    public static String signRequest(String path, long calibratedTsMs, String nonce) throws Exception {
        String base = path + "|ts=" + calibratedTsMs + "|nonce=" + nonce;
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(AUTH_HMAC_SECRET.getBytes(StandardCharsets.UTF_8), "HmacSHA256"));
        byte[] raw = mac.doFinal(base.getBytes(StandardCharsets.UTF_8));
        StringBuilder sb = new StringBuilder();
        for (byte b : raw) {
            sb.append(String.format("%02x", b & 0xFF));
        }
        return sb.toString();
    }

    @Override
    public synchronized Request authenticate(Route route, Response response) throws IOException {
        // 避免无限循环重试
        if (response.request().header("X-Auth-Retried") != null) {
            return null;
        }
        String newJwt = refreshApi.refreshJwt(this.refreshToken);
        this.accessToken = newJwt;

        // 关键排坑：401 续签后的重试必须生成全新的 X-Nonce 并重算签名，绝不能复用旧请求的 X-Nonce（否则 409！）
        long calibratedTs = System.currentTimeMillis() + serverOffsetMs;
        String freshNonce = UUID.randomUUID().toString().replace("-", "").substring(0, 16);
        String path = response.request().url().encodedPath();
        try {
            String freshSign = signRequest(path, calibratedTs, freshNonce);
            return response.request().newBuilder()
                    .header("Authorization", "Bearer " + newJwt)
                    .header("X-App-Ts", String.valueOf(calibratedTs))
                    .header("X-Nonce", freshNonce)
                    .header("X-Auth-Sign", freshSign)
                    .header("X-Auth-Retried", "1")
                    .build();
        } catch (Exception e) {
            throw new IOException("Re-sign failed during token refresh", e);
        }
    }
}
