/*
 * A20 — 第 20 关毕业大满贯 App 核心链路反编译骨架（JADX 风格教学参考）
 *
 * 完整串联商用移动 App 常见 4 段式安全链路：
 *   1. 首次启动调用 `POST /api/device/init` 协商动态会话密钥 (`deviceId` + 32B `gcmKey` + `rpcSalt`)；
 *   2. 每页游标翻页调用 Native/RPC 方法 `CapstoneSigner.nativeSign(deviceId, cursor, ts, rpcSalt)` 生成 `X-Cap-Sign`；
 *   3. 服务端返回的每页商品数据采用 `AES/GCM/NoPadding`（12B IV + 密文 + 尾部 16B AuthTag），
 *      并绑定 `AAD = deviceId + "|" + cursor` 防跨游标重放；
 *   4. 客户端解密 JSON 后取出 `next_cursor` 继续拉取下一页，直到 `next_cursor == "END"`。
 */

package com.demo.capstone.sec;

import android.util.Base64;

import java.nio.charset.StandardCharsets;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

public class CapstoneNativeStub {

    static {
        System.loadLibrary("capstone_sign");
    }

    /** Native SO 动态签名入口（可通过 Frida RPC / Unidbg / 纯 Python 还原接入）。 */
    public static native String nativeSign(String deviceId, String cursor, long ts, String rpcSalt);

    /**
     * Java 端标准 AES-256-GCM 解密（`AES/GCM/NoPadding` + 128-bit Tag + AAD）。
     * 注意：Java `Cipher.doFinal()` 输入字节数组默认把 16 字节 AuthTag 拼在密文末尾！
     */
    public static String decryptCursorPayload(
            String encB64,
            String ivB64,
            byte[] gcmKey32,
            String deviceId,
            String cursor
    ) throws Exception {
        byte[] cipherAndTag = Base64.decode(encB64, Base64.NO_WRAP);
        byte[] iv12 = Base64.decode(ivB64, Base64.NO_WRAP);
        byte[] aad = (deviceId + "|" + cursor).getBytes(StandardCharsets.UTF_8);

        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(gcmKey32, "AES"), new GCMParameterSpec(128, iv12));
        cipher.updateAAD(aad);
        byte[] plain = cipher.doFinal(cipherAndTag);
        return new String(plain, StandardCharsets.UTF_8);
    }
}
