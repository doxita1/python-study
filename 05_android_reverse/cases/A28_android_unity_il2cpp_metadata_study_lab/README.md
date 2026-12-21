# A28 · 跨平台认知：`Unity IL2CPP` (`global-metadata.dat` `0xFAB11BAF`) 结构认知与公开榜单协议实战

> **严格合规边界声明**：本关仅用于学习 **Unity IL2CPP 跨平台安装包结构识别**（为什么在 JADX 里看不到业务逻辑）、只读解析公开的 `global-metadata.dat` 文件头魔数（`0xFAB11BAF`），以及采集**公开只读排行榜二进制接口**。**绝对禁止用于游戏外挂、内存修改、DRM 破解或任何反作弊对抗！**

---

## 1. 为什么 Unity App 在 JADX 里几乎找不到业务代码？

现代 Unity Android 应用普遍开启 **IL2CPP（Intermediate Language To C++）**：原本的 C# 代码会被提前编译进原生动态库，并在安装包里留下两个极具辨识度的指纹：

| 文件路径 | 作用 | 30 秒识别特征 |
| :--- | :--- | :--- |
| `lib/arm64-v8a/libil2cpp.so` | 编译后的原生机器码 | 被 [apk_inspector.py](../../toolkit/apk_inspector.py) 自动识别为 **`Unity`** |
| `assets/bin/Data/Managed/Metadata/global-metadata.dat` | 存放类名、方法名与字符串字面量元数据 | 小端序前 4 字节魔数固定为 **`0xFAB11BAF`**（十六进制 `af 1b b1 fa`），紧跟 4 字节小端版本号（如 `v29`） |

> **接单决策提醒**：一旦 [apk_inspector.py](../../toolkit/apk_inspector.py) 检出 `Unity`，如果客户只需要公开排行榜/公告/社区数据，**优先查看官方公开 Web/API 或轻量公开二进制榜单接口**，切勿触碰客户端游戏逻辑或任何受保护安全边界！

---

## 2. 本关文件结构

- [metadata_header_parser.py](metadata_header_parser.py)：零额外依赖纯 Python `global-metadata.dat` 前 24 字节文件头只读解析器（校验 `0xFAB11BAF` 魔数与版本号，含独立自测）
- [mock_server_and_client.py](mock_server_and_client.py)：临时构造含 `libil2cpp.so` 与 `global-metadata.dat` 的教学 APK 验证体检与魔数解析，再通过大端二进制帧 + `HMAC-SHA256` 拉取 2 页公开只读排行榜（验证无签名与 1-bit 篡改返回 `HTTP 403`，合法拉取返回 `HTTP 200` 共 6 条公开榜单数据）

---

## 3. 一键运行与预期输出

```powershell
# 1. 独立自测 global-metadata.dat 文件头解析器
.\.venv\Scripts\python.exe 05_android_reverse/cases/A28_android_unity_il2cpp_metadata_study_lab/metadata_header_parser.py

# 2. 运行本关 Unity 结构认知 + 公开榜单二进制协议实验
.\.venv\Scripts\python.exe 05_android_reverse/cases/A28_android_unity_il2cpp_metadata_study_lab/mock_server_and_client.py

# 3. 通过安卓总调度器运行本关
.\.venv\Scripts\python.exe 05_android_reverse/tools/run_all_android_cases.py --only A28
```

预期核心输出（摘要）：

```text
[A28 Unity IL2CPP Metadata Structure & Public Binary Leaderboard Lab] PASS
  1. APK & Metadata triage: frameworks=['Unity (IL2CPP)'] | sanity=0xFAB11BAF | version=29
  2. Traps: unsigned -> HTTP 403 (invalid_leaderboard_sign); 1-bit frame tamper -> HTTP 403
  3. Page 1 public leaderboard: HTTP 200 | entries=3 | top='华东算法研究队'
  4. Page 2 public leaderboard: HTTP 200 | entries=3 | top='二进制帧结构解析队'
```

---

## 4. 上下关衔接与延伸阅读

- 上一关：[A27 · React Native (`index.android.bundle` / Hermes) 双签实战](../A27_android_react_native_hermes_and_jsbundle_lab/README.md)
- 下一关：[A29 · OkHttp CookieJar + Authenticator (JWT 自动续签 + Nonce 防重放 + 时钟校准)](../A29_android_retrofit_okhttp_cookie_and_refresh_lab/README.md)
- 专题文档：[08 · 跨平台 RN 与 Unity 结构认知、App 抓包体检及 30 关毕业总览](../../docs/08_跨平台RN与Unity结构认知与App抓包体检及30关毕业总览.md)
- 配套 AI 提示词：[19 · 安卓与 iOS 全栈 30 关毕业提示词总典（模板 G3）](../../../03_prompts/19_安卓与iOS全栈30关毕业提示词总典_抓包体检与跨平台与SDK.md)
