/*
 * A5 — IDA Pro / Ghidra 风格 Native SO 伪代码参考（教学用虚构示例）
 *
 * 展示两个安卓 Native 层最高频考点：
 *   1. 动态注册（RegisterNatives）：Java 层 `native String nativeSign(String payload, long ts)`
 *      不会以 `Java_com_demo_app_NativeSigner_nativeSign` 静态导出，而是在 `JNI_OnLoad` 里
 *      通过 `env->RegisterNatives(clazz, gMethods, 1)` 绑定到内部函数 `sub_1A40`（native_sign）。
 *   2. ARM64 小端序 32 位无符号运算：将 SHA-256 前 4 字节按 ARM64 小端序（Little-Endian）读成
 *      uint32_t，再与常量 `0x5A3C96F1u` 和 `(uint32_t)ts` 做异或混合。
 */

#include <jni.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

/* 外部静态链接的 SHA-256 辅助函数（示意） */
extern void sha256_bytes(const uint8_t *data, size_t len, uint8_t out32[32]);

static const char *SO_SALT = "so_salt_v5";
static const uint32_t XOR_MAGIC = 0x5A3C96F1u;

/*
 * ARM64 ABI 传参寄存器对照（用 Frida Interceptor.attach 观察时极有用）：
 *   x0 = JNIEnv *env
 *   x1 = jclass clazz
 *   x2 = jstring j_payload
 *   x3 = jlong ts
 *   返回值 = x0 (jstring)
 */
static jstring native_sign_impl(JNIEnv *env, jclass clazz, jstring j_payload, jlong ts) {
    (void)clazz;
    const char *payload = (*env)->GetStringUTFChars(env, j_payload, NULL);
    if (payload == NULL) {
        return NULL;
    }

    char buf[512];
    int n = snprintf(buf, sizeof(buf), "%s|ts=%lld|%s", payload, (long long)ts, SO_SALT);
    (*env)->ReleaseStringUTFChars(env, j_payload, payload);

    uint8_t digest[32];
    sha256_bytes((const uint8_t *)buf, (size_t)n, digest);

    /* ARM64 为小端序：digest[0] 是最低有效字节（对应 Python struct.unpack("<I", digest[:4])） */
    uint32_t head_le =
        ((uint32_t)digest[0]) |
        ((uint32_t)digest[1] << 8) |
        ((uint32_t)digest[2] << 16) |
        ((uint32_t)digest[3] << 24);

    uint32_t mixed = (head_le ^ XOR_MAGIC ^ (uint32_t)(ts & 0xFFFFFFFFu)) & 0xFFFFFFFFu;

    char hex_tail[17];
    for (int i = 0; i < 8; i++) {
        snprintf(hex_tail + i * 2, 3, "%02x", digest[i]);
    }

    char out[64];
    snprintf(out, sizeof(out), "so5_%08x_%s", mixed, hex_tail);
    return (*env)->NewStringUTF(env, out);
}

static JNINativeMethod gMethods[] = {
    { "nativeSign", "(Ljava/lang/String;J)Ljava/lang/String;", (void *)native_sign_impl }
};

JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM *vm, void *reserved) {
    (void)reserved;
    JNIEnv *env = NULL;
    if ((*vm)->GetEnv(vm, (void **)&env, JNI_VERSION_1_6) != JNI_OK) {
        return JNI_ERR;
    }
    jclass clazz = (*env)->FindClass(env, "com/demo/app/NativeSigner");
    if (clazz == NULL) {
        return JNI_ERR;
    }
    if ((*env)->RegisterNatives(env, clazz, gMethods, 1) < 0) {
        return JNI_ERR;
    }
    return JNI_VERSION_1_6;
}
