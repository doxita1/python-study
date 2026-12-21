/**
 * A16 教学模拟：只读观察型 Frida Hook 脚本（观测 Protobuf 序列化、签名顺序与 Gzip 压缩边界）。
 *
 * 合规说明：严格只读观察用途，用于确认签名发生在 Gzip 压缩之前还是之后，不篡改任何报文。
 * 用法（真机/模拟器学习场景）：
 *   frida -U -f com.demo.feed -l 05_android_reverse/cases/A16_android_okhttp_gzip_and_protobuf_wire_lab/hook_protobuf_okhttp.js
 */

"use strict";

function bytesToHexPrefix(arr, limit = 16) {
  if (!arr) {
    return "";
  }
  const n = Math.min(arr.length, limit);
  const out = [];
  for (let i = 0; i < n; i += 1) {
    out.push((arr[i] & 0xff).toString(16).padStart(2, "0"));
  }
  return out.join("");
}

function startObserveProtoGzip() {
  Java.perform(function () {
    try {
      const ProtoClient = Java.use("com.demo.feed.proto.ProtoOkHttpClient");
      ProtoClient.signRawProto.overload("[B", "java.lang.String").implementation = function (rawProto, ts) {
        const sig = this.signRawProto(rawProto, ts);
        console.log("\n[A16 Proto Observer] signRawProto() [BEFORE GZIP]");
        console.log(`  raw_proto_len=${rawProto.length} | head_hex=${bytesToHexPrefix(rawProto, 12)} | ts=${ts}`);
        console.log(`  X-Proto-Sign=${sig}`);
        return sig;
      };

      ProtoClient.gzipCompress.overload("[B").implementation = function (rawBytes) {
        const gz = this.gzipCompress(rawBytes);
        console.log(
          `[A16 Proto Observer] gzipCompress() raw=${rawBytes.length}B -> gzip=${gz.length}B (magic=${bytesToHexPrefix(gz, 2)})`
        );
        return gz;
      };
    } catch (err) {
      console.log("[A16 Proto Observer] ProtoOkHttpClient not loaded: " + err);
    }
  });
}

if (typeof Java !== "undefined" && Java.available) {
  startObserveProtoGzip();
}
