package com.demo.feed.proto;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.zip.GZIPOutputStream;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/**
 * A16 教学模拟：移动端大厂省流量高频架构 —— Protobuf 序列化 -> 对【未压缩】原始字节算签名 -> Gzip 压缩发包！
 *
 * 新手 2 个最高频踩坑：
 * 1. 签名顺序搞反：拿抓包看到的 Gzip 压缩后字节（1f 8b 开头）去算 HMAC-SHA256，必然 403！
 *    因为 App 是在 OkHttp GzipInterceptor 压缩【之前】对原始 Protobuf 字节算的签名！
 * 2. 收到响应体看到开头 0x1f 0x8b 却直接扔进 Protobuf 解析器，必然报错乱码 —— 必须先 gunzip 再解析！
 */
public final class ProtoOkHttpClient {
    public static final String PROTO_HMAC_SECRET = "A16#ProtoWireHmacSecret2026";

    private ProtoOkHttpClient() {
    }

    public static String signRawProto(byte[] rawProtoBytes, String ts) throws Exception {
        ByteArrayOutputStream buf = new ByteArrayOutputStream(rawProtoBytes.length + 1 + ts.length());
        buf.write(rawProtoBytes);
        buf.write('|');
        buf.write(ts.getBytes(StandardCharsets.US_ASCII));

        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(PROTO_HMAC_SECRET.getBytes(StandardCharsets.UTF_8), "HmacSHA256"));
        byte[] digest = mac.doFinal(buf.toByteArray());
        StringBuilder sb = new StringBuilder(digest.length * 2);
        for (byte b : digest) {
            sb.append(String.format("%02x", b & 0xFF));
        }
        return sb.toString();
    }

    public static byte[] gzipCompress(byte[] rawBytes) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        try (GZIPOutputStream gz = new GZIPOutputStream(out)) {
            gz.write(rawBytes);
        }
        return out.toByteArray();
    }
}
