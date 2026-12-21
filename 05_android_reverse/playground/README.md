# 零真机 100% 离线安卓 & iOS 逆向仿真演练工作台（8 关版 · `05_android_reverse/playground`）

> 学安卓逆向第 1 天还没买 Root 手机、不敢随便动真机？
> 本目录提供一套 **100% 本地离线、零外部 CDN、零手机硬件依赖** 的可视化安卓/iOS 逆向仿真工作台！在浏览器里亲手点击体验 **8 大核心移动逆向场景**（从 APK 体检、Smali/Frida/ARM64/Unidbg/双端 RPC 到 Flutter+gRPC 与 iOS Swift CryptoKit），先对比“踩坑 400/403”，再一键验证“正确通关 200”！

---

## 一、1 行命令启动仿真工作台

```powershell
# 启动本地安卓逆向仿真工作台（默认监听 http://127.0.0.1:8766，与 02_js_reverse 8765 互不冲突）
.venv/Scripts/python.exe 05_android_reverse/playground/android_sim_server.py
```

启动后在 Chrome 打开 **`http://127.0.0.1:8766`** 即可开始 8 关交互演练！（终端按 `Ctrl+C` 随时关闭）

> 也可以先跑一键全自动自测（校验静态资源 200、0 外链 CDN、8 关错误触发 400/403 与合法通关 200）：
> ```powershell
> .venv/Scripts/python.exe 05_android_reverse/playground/android_sim_server.py --self-test
> ```

---

## 二、8 关零真机交互仿真清单（Drills 1–8）

| 关卡 | 后端仿真接口 | 演练的核心移动逆向技能 |
| :---: | :--- | :--- |
| **Drill 1** | `GET /api/drill1/apk-triage` + `/verify-sign` | **APK/DEX/ELF64 30 秒体检 + JADX MD5 验签**：真实调用 `toolkit.apk_inspector` 解析合成 APK，对比未签名 `403` 与 MD5 通关 `200` |
| **Drill 2** | `POST /api/drill2/smali-step` | **Smali 寄存器单步仿真 + 有符号 `byte[]` 陷阱**：输入中文逐字节查看 `p0`/`v0`/`v1` 状态，直观看到 UTF-8 字节 `>= 0x80` 在 Java 为负数 |
| **Drill 3** | `POST /api/drill3/algo-helper` | **Frida「算法助手」日志 + `Base64.NO_WRAP`**：对比 `Base64.DEFAULT (\n)` 报 `400` 与 `NO_WRAP` 打印完整 Key/IV/调用栈通关 `200` |
| **Drill 4** | `POST /api/drill4/native-so` | **ARM64 Native SO 寄存器与 Hexdump**：观察 `JNI_OnLoad`/`RegisterNatives` 偏移、`x0..x3` 寄存器，对比大端序 `>I` `403` vs 小端序 `<I` `200` |
| **Drill 5** | `POST /api/drill5/unidbg-patch` | **Unidbg `AbstractJni` 逐个消错补环境**：观察真实 `UnsupportedOperationException` 堆栈，依次勾选补齐 3 个 JNI 回调解锁 `X-Unidbg-Sign` |
| **Drill 6** | `POST /rpc/sign` + `GET /api/drill6/rpc-console` | **Android & iOS Frida RPC 双端控制台**：主动调用本地 RPC 签名，直观验证 Android OkHttp Hex 与 iOS `CCHmac` Base64 底层摘要 100% 相同 |
| **Drill 7** | `POST /api/drill7/flutter-grpc` | **Flutter `jsonEncode` 紧凑 UTF-8 + Mobile gRPC 5 字节帧头**：对比 Python 默认 `\uXXXX` `403`、未剥离 `[flags 1B + len 4B]` 头 `403` 与精确通关 `200` |
| **Drill 8** | `POST /api/drill8/swift-keychain` | **iOS Swift CryptoKit `SealedBox.combined` 切片器**：对比错序切片 `403`、篡改 1 bit AuthTag `403` 与严格 `nonce12 \|\| ct \|\| tag16` 解密 `200` |

---

## 三、配套详解文档与实时 AI 陪练提示词

- Drills 1–6 实操详解与 Flutter / gRPC / MultiDex / Swift 专题：[`../docs/07_离线安卓逆向仿真工作台与Flutter_gRPC_MultiDex_Swift专题.md`](../docs/07_离线安卓逆向仿真工作台与Flutter_gRPC_MultiDex_Swift专题.md)
- Drills 7–8 进阶演练、抓包体检 (`mobile_capture_triage.py`) 与 RN/Unity/30 关总览：[`../docs/08_跨平台RN与Unity结构认知与App抓包体检及30关毕业总览.md`](../docs/08_跨平台RN与Unity结构认知与App抓包体检及30关毕业总览.md)
- 边点仿真台边让 AI 当实时零真机陪练教练：[`../../03_prompts/18_安卓与iOS进阶专题_Flutter_MultiDex_Swift与仿真台提示词.md`](../../03_prompts/18_安卓与iOS进阶专题_Flutter_MultiDex_Swift与仿真台提示词.md)（模板 M1）与 [`../../03_prompts/19_安卓与iOS全栈30关毕业提示词总典_抓包体检与跨平台与SDK.md`](../../03_prompts/19_安卓与iOS全栈30关毕业提示词总典_抓包体检与跨平台与SDK.md)（模板 G6）
- 返回模块总主页：[`../README.md`](../README.md)
