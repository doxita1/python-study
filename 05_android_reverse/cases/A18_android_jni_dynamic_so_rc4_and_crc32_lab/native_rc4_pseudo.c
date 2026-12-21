/*
 * A18 — 游戏 / 资讯 App Native SO 延迟加载 + RC4 + ARM64 小端序 CRC32 封包伪代码（教学用虚构示例）
 *
 * 实战高频现象：
 *   1. App 刚启动时 `Module.findBaseAddress("libgame_net.so")` 返回 `null`，因为该 SO 是在
 *      进入游戏大厅或业务页时才通过 `System.loadLibrary("game_net")` 延迟加载（需 Hook `android_dlopen_ext`）；
 *   2. 封包格式为 `[RC4(key, payload_bytes)][CRC32_LE_4B]`：
 *      - 密文长度与明文完全一致（流密码 RC4 无分组填充）；
 *      - 尾部附加 4 字节 ARM64 小端序无符号 CRC32（校验的是 RC4 密文字节，防止传输篡改）。
 */

#include <stdint.h>
#include <stddef.h>

extern uint32_t crc32_ieee(const uint8_t *buf, size_t len);

static void rc4_crypt(const uint8_t *key, size_t klen, const uint8_t *in, uint8_t *out, size_t len) {
    uint8_t S[256];
    for (int i = 0; i < 256; i++) {
        S[i] = (uint8_t)i;
    }
    int j = 0;
    for (int i = 0; i < 256; i++) {
        j = (j + S[i] + key[i % klen]) & 0xFF;
        uint8_t tmp = S[i];
        S[i] = S[j];
        S[j] = tmp;
    }
    int i = 0;
    j = 0;
    for (size_t n = 0; n < len; n++) {
        i = (i + 1) & 0xFF;
        j = (j + S[i]) & 0xFF;
        uint8_t tmp = S[i];
        S[i] = S[j];
        S[j] = tmp;
        out[n] = in[n] ^ S[(S[i] + S[j]) & 0xFF];
    }
}

/*
 * 打包网络帧：out_frame 长度 = len + 4
 * 前 len 字节：RC4 密文
 * 后 4 字节：ARM64 小端序无符号 uint32_t CRC32(密文)
 */
size_t native_pack_frame(const uint8_t *key, size_t klen, const uint8_t *plain, size_t len, uint8_t *out_frame) {
    rc4_crypt(key, klen, plain, out_frame, len);
    uint32_t crc = crc32_ieee(out_frame, len);
    out_frame[len + 0] = (uint8_t)(crc & 0xFFu);
    out_frame[len + 1] = (uint8_t)((crc >> 8) & 0xFFu);
    out_frame[len + 2] = (uint8_t)((crc >> 16) & 0xFFu);
    out_frame[len + 3] = (uint8_t)((crc >> 24) & 0xFFu);
    return len + 4;
}
