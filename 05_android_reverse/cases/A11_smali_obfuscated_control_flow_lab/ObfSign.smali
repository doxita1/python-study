.class public final Lcom/demo/shop/obf/ObfSign;
.super Ljava/lang/Object;
.source "ObfSign.java"

# A11 教学模拟：当 JADX 报 "Method dump skipped" 时，必须直接阅读的真实风格 Dalvik Smali 汇编。
# 方法签名：public static String sign(String payload, int channelMode)
# 寄存器说明：静态方法没有 this，因此 p0 = payload (String)，p1 = channelMode (int)，v0..v5 为局部变量。

.method public static sign(Ljava/lang/String;I)Ljava/lang/String;
    .locals 6
    .param p0, "payload"       # Ljava/lang/String;
    .param p1, "channelMode"   # I

    # 1. packed-switch 控制流分派：根据 p1 选择对应的渠道盐值存入 v0
    packed-switch p1, :pswitch_data_0

    # default 分支
    const-string v0, "CH_DEF_2026"
    goto :cond_salt_ready

    :pswitch_0
    const-string v0, "CH0_ANDROID_2026"
    goto :cond_salt_ready

    :pswitch_1
    const-string v0, "CH1_FINANCE_2026"
    goto :cond_salt_ready

    :pswitch_2
    const-string v0, "CH2_LOGISTICS_2026"

    :cond_salt_ready
    # 2. 拼接 v1 = p0 + "|" + v0
    new-instance v1, Ljava/lang/StringBuilder;
    invoke-direct {v1}, Ljava/lang/StringBuilder;-><init>()V
    invoke-virtual {v1, p0}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    const-string v2, "|"
    invoke-virtual {v1, v2}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    invoke-virtual {v1, v0}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    invoke-virtual {v1}, Ljava/lang/StringBuilder;->toString()Ljava/lang/String;
    move-result-object v1

    # 3. 转 UTF-8 字节数组 v2 = v1.getBytes(StandardCharsets.UTF_8)
    sget-object v2, Ljava/nio/charset/StandardCharsets;->UTF_8:Ljava/nio/charset/Charset;
    invoke-virtual {v1, v2}, Ljava/lang/String;->getBytes(Ljava/nio/charset/Charset;)[B
    move-result-object v2

    # 4. 关键陷阱循环：Dalvik aget-byte 会把每个 byte 符号扩展为有符号 int (-128..127)！
    #    v3 = 0x5a3c (32 位累加器), v4 = 0 (下标 i), v5 = v2.length
    const/16 v3, 0x5a3c
    const/4 v4, 0x0
    array-length v5, v2

    :loop_start
    if-ge v4, v5, :loop_end
    aget-byte v0, v2, v4          # 注意！若字节 >= 0x80（所有中文 UTF-8），v0 是负数 (-128..-1)！
    mul-int/lit8 v3, v3, 0x1f     # v3 = (v3 * 31) & 0xFFFFFFFF
    add-int v3, v3, v0            # v3 = (v3 + signed_byte) & 0xFFFFFFFF
    add-int/lit8 v4, v4, 0x1      # i++
    goto :loop_start

    :loop_end
    # 5. 将 32 位整数 v3 格式化为 8 位小写十六进制前缀，再与 v1 拼接后做 SHA-256
    invoke-static {v3, v1}, Lcom/demo/shop/obf/ObfSign;->formatAndSha256(ILjava/lang/String;)Ljava/lang/String;
    move-result-object v0
    return-object v0

    :pswitch_data_0
    .packed-switch 0x0
        :pswitch_0
        :pswitch_1
        :pswitch_2
    .end packed-switch
.end method
