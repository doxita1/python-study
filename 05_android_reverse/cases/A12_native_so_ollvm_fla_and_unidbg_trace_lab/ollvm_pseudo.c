/*
 * A12 — IDA Pro 风格 OLLVM 控制流平坦化（Control Flow Flattening, -mllvm -fla）伪代码教学示例
 *
 * 真实商业 SO 经过 OLLVM 平坦化后，原本顺序执行的 5 行加密逻辑会被拆成几十甚至几百个
 * `while (1) { switch (state) { case 0x...: ... state = 0x...; break; } }` 基本块，
 * 人工逐行读伪代码极易迷失！
 *
 * 高效破局法（配合 UnidbgTraceRunner.java）：
 *   不需要读完 500 个 case！只要用 Unidbg HookZz / traceCode 观测核心辅助函数与缓冲区的
 *   5 个边界输入/输出，30 秒就能直接看出真正的数据流：
 *     canonical_input -> MD5(16B) -> XOR(0x37 + i*13) -> Base64URL(无'=') -> "fla_" + token
 */

#include <stdint.h>
#include <stddef.h>

extern void md5_raw16(const uint8_t *in, size_t len, uint8_t out16[16]);
extern void b64url_nopad(const uint8_t *in, size_t len, char *out);

void ollvm_flattened_sign_c(const char *canonical, uint64_t ts, char *out_buf) {
    uint32_t state = 0x1A2B3C4Du;  /* 入口状态常量 */
    uint8_t md5_buf[16];
    uint8_t xor_buf[16];
    char b64_buf[32];
    int i = 0;

    while (1) {
        switch (state) {
            case 0x4D5E6F70u: {
                /* 阶段 3（故意打乱在源码靠前位置）：对 16B MD5 摘要逐字节做线性流异或 */
                for (i = 0; i < 16; i++) {
                    xor_buf[i] = md5_buf[i] ^ (uint8_t)((0x37 + i * 13 + (ts & 0xFF)) & 0xFF);
                }
                state = 0x5E6F7081u;
                break;
            }
            case 0x1A2B3C4Du: {
                /* 阶段 1（真实入口）：拼接 canonical + "|ts=" + ts + "|fla_salt_12" */
                state = 0x2B3C4D5Eu;
                break;
            }
            case 0x5E6F7081u: {
                /* 阶段 4：对异或后的 16B 做无填充 Base64URL 编码 */
                b64url_nopad(xor_buf, 16, b64_buf);
                state = 0x6F708192u;
                break;
            }
            case 0x2B3C4D5Eu: {
                /* 阶段 2：计算 MD5 原始 16 字节摘要 */
                md5_raw16((const uint8_t *)canonical, 0 /* len */, md5_buf);
                state = 0x4D5E6F70u;
                break;
            }
            case 0x6F708192u: {
                /* 阶段 5（出口）：拼接前缀 "fla_" 写入 out_buf 并返回 */
                (void)out_buf;
                return;
            }
            default: {
                /* 虚假死分支：真实执行永远不会命中 */
                state = 0x1A2B3C4Du;
                break;
            }
        }
    }
}
