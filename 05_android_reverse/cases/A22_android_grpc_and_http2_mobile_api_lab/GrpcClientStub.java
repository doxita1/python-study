package com.demo.mobile.grpc;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/**
 * A22 教学模拟：移动端大厂高频 gRPC / gRPC-Web 5 字节长度前缀帧封装与元数据签名工具。
 *
 * gRPC 二进制帧结构（大端序！）：
 *   [1 byte flags] + [4 bytes uint32 big-endian payload_length] + [payload_length bytes body]
 *   - flags = 0x00 : 未压缩的数据帧（内部才是真正的 Protobuf 字节！）
 *   - flags = 0x80 : gRPC-Web Trailer 元数据帧（ASCII 文本，如 "grpc-status: 0\r\ngrpc-message: OK\r\n"）
 *
 * 新手头号坑：直接把 gRPC 响应体扔进 Protobuf 解析器，前 5 字节 `00 00 00 00 XX` 会直接导致 Tag 解析崩溃！
 */
public final class GrpcClientStub {
    public static final String SERVICE_PATH = "/mobile.v1.FeedService/ListProducts";
    public static final String CONTENT_TYPE = "application/grpc-web+proto";
    public static final String GRPC_APP_SECRET = "A22#MobileGrpcSignSecret2026";

    private GrpcClientStub() {
    }

    public static byte[] packGrpcFrame(byte flags, byte[] payload) {
        ByteBuffer buf = ByteBuffer.allocate(5 + payload.length).order(ByteOrder.BIG_ENDIAN);
        buf.put(flags);
        buf.putInt(payload.length);
        buf.put(payload);
        return buf.array();
    }

    public static String signGrpcFrame(byte[] rawGrpcFrame, String ts) throws Exception {
        byte[] tsPart = ("|" + ts).getBytes(StandardCharsets.US_ASCII);
        byte[] combined = new byte[rawGrpcFrame.length + tsPart.length];
        System.arraycopy(rawGrpcFrame, 0, combined, 0, rawGrpcFrame.length);
        System.arraycopy(tsPart, 0, combined, rawGrpcFrame.length, tsPart.length);

        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(GRPC_APP_SECRET.getBytes(StandardCharsets.UTF_8), "HmacSHA256"));
        byte[] digest = mac.doFinal(combined);
        StringBuilder sb = new StringBuilder(digest.length * 2);
        for (byte b : digest) {
            sb.append(String.format("%02x", b & 0xFF));
        }
        return sb.toString();
    }
}
