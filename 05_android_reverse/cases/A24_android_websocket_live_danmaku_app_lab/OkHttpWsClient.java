/*
 * A24 — Android 直播弹幕 / 金融行情 App `OkHttpClient.newWebSocket` 建链签名与二进制帧监听骨架
 * （JADX 反编译风格教学参考）
 *
 * 实时推送类 App（直播间弹幕、礼物、行情 K 线）常见架构：
 *   1. 建链握手前先计算 `X-Ws-Sign = HMAC-SHA256(roomId + "|" + deviceId + "|" + ts)` 放进握手 Header；
 *   2. 握手成功后服务端持续推送 `ByteString` 二进制帧（Protobuf Wire 编码：event_type / sender / content / value）；
 *   3. 抓包工具里在 WebSocket Messages 页签看到的不是 JSON，而是一串十六进制二进制帧，需要拆解 Protobuf！
 */

package com.demo.live.ws;

import java.nio.charset.StandardCharsets;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

import okhttp3.OkHttpClient;
import okhttp3.Request;
import okhttp3.Response;
import okhttp3.WebSocket;
import okhttp3.WebSocketListener;
import okio.ByteString;

public class OkHttpWsClient {

    private static final String WS_HMAC_SECRET = "okhttp_ws_live_secret_2026";

    public static String computeWsSign(String roomId, String deviceId, long ts) throws Exception {
        String base = roomId + "|" + deviceId + "|" + ts;
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(WS_HMAC_SECRET.getBytes(StandardCharsets.UTF_8), "HmacSHA256"));
        byte[] raw = mac.doFinal(base.getBytes(StandardCharsets.UTF_8));
        StringBuilder sb = new StringBuilder();
        for (byte b : raw) {
            sb.append(String.format("%02x", b & 0xFF));
        }
        return sb.toString();
    }

    public static WebSocket connectLiveRoom(OkHttpClient client, String wsUrl, String roomId, String deviceId) throws Exception {
        long ts = System.currentTimeMillis() / 1000L;
        String sign = computeWsSign(roomId, deviceId, ts);
        Request req = new Request.Builder()
                .url(wsUrl + "?room=" + roomId)
                .header("X-Device-Id", deviceId)
                .header("X-Ws-Ts", String.valueOf(ts))
                .header("X-Ws-Sign", sign)
                .build();

        return client.newWebSocket(req, new WebSocketListener() {
            @Override
            public void onOpen(WebSocket ws, Response response) {
                // 握手成功，等待服务端二进制 Protobuf 弹幕/行情推送
            }

            @Override
            public void onMessage(WebSocket ws, ByteString bytes) {
                byte[] frame = bytes.toByteArray();
                // 交由 Protobuf 解码器解析 LiveEvent(seq, type, sender, text, value)
                decodeLiveProtoFrame(frame);
            }
        });
    }

    private static void decodeLiveProtoFrame(byte[] frame) {
        // 解析字段：1=seq, 2=event_type, 3=sender, 4=content, 5=amount
        if (frame == null || frame.length == 0) {
            return;
        }
    }
}
