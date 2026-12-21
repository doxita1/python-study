/*
 * A6 — Unidbg 工业级黑盒执行教学模板（对照安卓逆向第 22–24 讲：Unidbg 补环境与 SpringBoot 服务化）
 *
 * 注意：本文件为可直接参考的 Java/Unidbg 工程骨架模板（需在外部 Maven/Unidbg 工程中配合目标 APK/SO 编译），
 *       不要求本仓库安装 JDK/Unidbg 即可阅读；配套的 `mock_server_and_client.py` 会在本地完整模拟
 *       Unidbg HTTP 签名微服务 + 加密 App API 的全链路闭环！
 */

package com.demo.unidbg.service;

import com.github.unidbg.AndroidEmulator;
import com.github.unidbg.linux.android.AndroidEmulatorBuilder;
import com.github.unidbg.linux.android.AndroidResolver;
import com.github.unidbg.linux.android.dvm.AbstractJni;
import com.github.unidbg.linux.android.dvm.BaseVM;
import com.github.unidbg.linux.android.dvm.DalvikModule;
import com.github.unidbg.linux.android.dvm.DvmClass;
import com.github.unidbg.linux.android.dvm.DvmObject;
import com.github.unidbg.linux.android.dvm.StringObject;
import com.github.unidbg.linux.android.dvm.VM;
import com.github.unidbg.linux.android.dvm.VarArg;
import com.github.unidbg.memory.Memory;

import java.io.File;

public class SignUnidbgRunner extends AbstractJni {

    private final AndroidEmulator emulator;
    private final VM vm;
    private final DvmClass signerClass;

    public SignUnidbgRunner(File apkFile, File soFile) {
        // 1. 构建 64 位 ARM64 模拟器（若目标只有 armeabi-v7a 则改为 for32Bit）
        this.emulator = AndroidEmulatorBuilder.for64Bit()
                .setProcessName("com.demo.app")
                .build();

        Memory memory = emulator.getMemory();
        memory.setLibraryResolver(new AndroidResolver(23));

        // 2. 初始化 Dalvik VM 并挂载当前类作为 AbstractJni 补环境回调处理器
        this.vm = emulator.createDalvikVM(apkFile);
        this.vm.setJni(this);
        this.vm.setVerbose(false);

        // 3. 加载目标 SO 并触发 JNI_OnLoad（动态注册 RegisterNatives 会在此刻完成）
        DalvikModule dm = vm.loadLibrary(soFile, true);
        dm.callJNI_OnLoad(emulator);

        // 4. 解析目标 Java 签名类（与 RegisterNatives 中 FindClass 的路径完全一致）
        this.signerClass = vm.resolveClass("com/demo/app/NativeSigner");
    }

    /**
     * 对外提供给 SpringBoot Controller (`POST /unidbg/sign`) 调用的签名方法。
     * 生产环境建议通过固定大小的对象池（如 BlockingQueue<SignUnidbgRunner>）保证线程安全。
     */
    public synchronized String computeSign(String path, int page, long ts, String deviceId) {
        String payload = "device=" + deviceId + "&page=" + page + "&path=" + path;
        DvmObject<?> ret = signerClass.callStaticJniMethodObject(
                emulator,
                "nativeSign(Ljava/lang/String;J)Ljava/lang/String;",
                new StringObject(vm, payload),
                ts
        );
        return String.valueOf(ret.getValue());
    }

    // ==================== AbstractJni 按需补环境示例 ====================
    // 当 Unidbg 报错 `UnsupportedOperationException: android/content/Context->getPackageName()...`
    // 时，按报错签名精准补齐下面对应方法即可：

    @Override
    public DvmObject<?> callObjectMethodV(BaseVM vm, DvmObject<?> dvmObject, String signature, VarArg varArg) {
        switch (signature) {
            case "android/content/Context->getPackageName()Ljava/lang/String;":
                return new StringObject(vm, "com.demo.app");
            default:
                return super.callObjectMethodV(vm, dvmObject, signature, varArg);
        }
    }

    @Override
    public long callStaticLongMethodV(BaseVM vm, DvmClass dvmClass, String signature, VarArg varArg) {
        switch (signature) {
            case "java/lang/System->currentTimeMillis()J":
                return System.currentTimeMillis();
            default:
                return super.callStaticLongMethodV(vm, dvmClass, signature, varArg);
        }
    }

    public void close() throws Exception {
        emulator.close();
    }
}
