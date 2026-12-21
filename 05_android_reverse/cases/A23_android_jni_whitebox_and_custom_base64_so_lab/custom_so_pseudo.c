/*
 * A23 教学模拟：IDA Pro 反编译 libcustom_sign.so 得到的典型“双魔改” Native 签名伪 C 代码。
 *
 * 在 IDA Pro 中一眼识破两大魔改特征：
 * 1. .rodata 常量区里躺着一张 64 字符的【自定义 Base64 码表】（字母与数字全部倒序，尾部为 -_）：
 *      "ZYXWVUTSRQPONMLKJIHGFEDCBAzyxwvutsrqponmlkjihgfedcba9876543210-_"
 * 2. MD5_Init() 里 4 个经典魔数原本应为：
 *      A = 0x67452301, B = 0xEFCDAB89, C = 0x98BADCFE, D = 0x10325476
 *    本 SO 故意把第一个魔数 A 改成了 0x13579BDF！（其余 3 个与 64 轮正弦表全保持标准！）
 */

#include <stdint.h>
#include <stddef.h>

static const char CUSTOM_B64_TABLE[65] =
    "ZYXWVUTSRQPONMLKJIHGFEDCBAzyxwvutsrqponmlkjihgfedcba9876543210-_";

static const char SO_INTERNAL_SALT[] = "A23#NativeSoSalt2026";

typedef struct {
    uint32_t state[4];
    uint64_t bitcount;
    uint8_t buffer[64];
} CustomMd5Ctx;

void custom_md5_init(CustomMd5Ctx *ctx) {
    /* 注意！标准 MD5 state[0] 为 0x67452301，这里被魔改为 0x13579BDF！ */
    ctx->state[0] = 0x13579BDFU;
    ctx->state[1] = 0xEFCDAB89U;
    ctx->state[2] = 0x98BADCFEU;
    ctx->state[3] = 0x10325476U;
    ctx->bitcount = 0;
}

/*
 * 导出或 RegisterNatives 绑定的 Native 签名主流程：
 *   1. raw = payload + "|" + ts + "|" + SO_INTERNAL_SALT
 *   2. digest16 = custom_md5_digest(raw)           // init_a = 0x13579BDF
 *   3. token = custom_b64_encode(digest16, CUSTOM_B64_TABLE)
 */
int native_custom_sign(const char *payload, const char *ts, char *out_token, size_t out_cap);
