/*
 * A12 — Unidbg HookZz / traceCode 缓冲区观测模板（对照安卓逆向第 20–23 讲：OLLVM 平坦化与 Trace 分析）
 *
 * 核心思路：
 *   面对被 OLLVM `-fla` 打散成几百个 switch 块的 SO，不要硬啃静态汇编！
 *   在 Unidbg 里给关键辅助边界（如 md5_raw16、xor_mask_buf、b64url_nopad）挂上 HookZz，
 *   或者在目标函数起止地址开启 `emulator.traceCode(start, end)`，直接把每个阶段的输入/输出字节打印出来，
 *   几分钟就能看穿整个黑盒算法管道！
 */

package com.demo.unidbg.trace;

import com.github.unidbg.AndroidEmulator;
import com.github.unidbg.Module;
import com.github.unidbg.arm.HookStatus;
import com.github.unidbg.arm.context.RegisterContext;
import com.github.unidbg.hook.hookzz.HookEntryInfo;
import com.github.unidbg.hook.hookzz.IHookZz;
import com.github.unidbg.hook.hookzz.InstrumentCallback;
import com.github.unidbg.hook.hookzz.WrapCallback;
import com.github.unidbg.hook.hookzz.HookZz;
import com.github.unidbg.pointer.UnidbgPointer;
import com.github.unidbg.utils.Inspector;

public class UnidbgTraceRunner {

    /**
     * 示意：挂钩目标 SO 内部 3 个关键辅助函数偏移，自动抓出 OLLVM 平坦化隐藏的数据流：
     *   1) offset 0x2100 -> md5_raw16(inPtr, len, out16Ptr)
     *   2) offset 0x2480 -> xor_mask_buf(in16Ptr, tsLowByte, out16Ptr)
     *   3) offset 0x2710 -> b64url_nopad(in16Ptr, len, outStrPtr)
     */
    public static void attachCryptoBoundaryHooks(AndroidEmulator emulator, Module targetModule) {
        IHookZz hookZz = HookZz.getInstance(emulator);

        // 边界 1：观察 MD5 输入字符串与 16 字节原始摘要输出
        hookZz.wrap(targetModule.base + 0x2100L, new WrapCallback<RegisterContext>() {
            private UnidbgPointer outPtr;

            @Override
            public void preCall(AndroidEmulator emu, RegisterContext ctx, HookEntryInfo info) {
                UnidbgPointer inPtr = ctx.getPointerArg(0);
                int inLen = ctx.getIntArg(1);
                this.outPtr = ctx.getPointerArg(2);
                Inspector.inspect(inPtr.getByteArray(0, inLen), "[Trace Step 1] md5_raw16 IN");
            }

            @Override
            public void postCall(AndroidEmulator emu, RegisterContext ctx, HookEntryInfo info) {
                Inspector.inspect(outPtr.getByteArray(0, 16), "[Trace Step 2] md5_raw16 OUT (16B)");
            }
        });

        // 边界 2：观察 XOR 混淆后 16 字节输出
        hookZz.instrument(targetModule.base + 0x24A8L, new InstrumentCallback<RegisterContext>() {
            @Override
            public void dbiCall(AndroidEmulator emu, RegisterContext ctx, HookEntryInfo info) {
                UnidbgPointer xorBuf = ctx.getPointerArg(2);
                Inspector.inspect(xorBuf.getByteArray(0, 16), "[Trace Step 3] xor_buf OUT (16B)");
            }
        });

        // 边界 3：观察最终 Base64URL 编码结果
        hookZz.wrap(targetModule.base + 0x2710L, new WrapCallback<RegisterContext>() {
            private UnidbgPointer outStrPtr;

            @Override
            public void preCall(AndroidEmulator emu, RegisterContext ctx, HookEntryInfo info) {
                this.outStrPtr = ctx.getPointerArg(2);
            }

            @Override
            public void postCall(AndroidEmulator emu, RegisterContext ctx, HookEntryInfo info) {
                System.out.println("[Trace Step 4] b64url_nopad OUT = " + outStrPtr.getString(0));
            }
        });
    }

    /**
     * 当连辅助函数偏移都看不出时，可直接对目标函数地址区间开启指令级 Trace，
     * 过滤出所有 `eor` / `lsl` / `lsr` / `bl` 关键指令快速定位核心循环。
     */
    public static void enableScopedTrace(AndroidEmulator emulator, Module targetModule, long startOff, long endOff) {
        emulator.traceCode(targetModule.base + startOff, targetModule.base + endOff);
        HookStatus.RET(emulator, 0);
    }
}
