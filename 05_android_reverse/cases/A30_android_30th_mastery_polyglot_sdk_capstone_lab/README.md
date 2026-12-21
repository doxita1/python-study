# A30 · 第 30 关大满贯收官：多 App 插件化逆向 SDK（`AppSignerRegistry`）+ 三联体检 + `01_crawler_starter` 商业 Excel 交付

> **30 关里程碑总压轴（对应 30 讲安卓逆向全套课程圆满收官！）**
> 当你接单做到第 5 个、第 10 个 App 时，不能再每个项目复制粘贴一堆 `if app == ...` 意大利面条代码！本关用 **插件注册表模式（`AppSignerRegistry`）** 统一封装国密 App、现代 Kotlin AES-GCM App 与 iOS Frida RPC App，配合 APK/AXML/DEX 三联静态体检与 `01_crawler_starter` 一键产出美化 Excel 四件套！

---

## 1. 全栈 4 阶段工程化交付架构

```text
  Stage 1 · APK + AXML + DEX 三联静态体检 (apk_inspector + axml_manifest_reader + dex_and_elf_inspector)
            └─ 在临时目录 1 秒验明包名、权限、DEX 类表与 ARM64 SO 特征
                   │
                   ▼
  Stage 2 · 多 App 统一路由与隔离验收 (无签名 -> 403 | 跨 App 错配 -> 403)
                   │
                   ▼
  Stage 3 · AppSignerRegistry.session() 统一 4 行循环驱动 3 套异构 App 插件
            ├─ gov_guomi  : 纯 Python 国密 SM3 签名 + SM4-CBC (Base64.NO_WRAP)
            ├─ kotlin_gcm : 纯 Python Gson 省略 null + AES-256-GCM (ct||tag16 + AAD)
            └─ ios_rpc    : LocalMockRpcBridge 模拟 iPhone CCHmac RPC + AES-128-CBC (退出自动回收)
                   │
                   ▼
  Stage 4 · 01_crawler_starter 清洗去重导出美化 Excel (.xlsx / .csv / .json / 质量报告，openpyxl 9×6 实测)
```

---

## 2. 本案例文件清单

- [`app_signer_registry.py`](./app_signer_registry.py)：可复用的 `@AppSignerRegistry.register(...)` 多 App 签名插件注册表与上下文生命周期管理器（含独立自测）。
- [`mock_server_and_client.py`](./mock_server_and_client.py)：完整串联三联体检、三 App 统一调度与 `01_crawler_starter` 商业四件套导出，支持可选 `--save-dir`。

---

## 3. 一键运行验证（Windows PowerShell）

```powershell
# 1. 单独验证 AppSignerRegistry 三插件注册与 RPC 生命周期自动回收
.\.venv\Scripts\python.exe 05_android_reverse/cases/A30_android_30th_mastery_polyglot_sdk_capstone_lab/app_signer_registry.py

# 2. 运行第 30 关大满贯全链路（临时目录自动清理零残留）
.\.venv\Scripts\python.exe 05_android_reverse/cases/A30_android_30th_mastery_polyglot_sdk_capstone_lab/mock_server_and_client.py

# 3. 可选：将真实生成的 9×6 美化 Excel 交付包保存到系统临时目录亲自查看
.\.venv\Scripts\python.exe 05_android_reverse/cases/A30_android_30th_mastery_polyglot_sdk_capstone_lab/mock_server_and_client.py --save-dir "$env:TEMP\a30_mastery_delivery"

# 4. 一键跑通全套 30 个安卓/iOS 实战案例 (A1–A30)
.\.venv\Scripts\python.exe 05_android_reverse/tools/run_all_android_cases.py
```

---

## 4. 30 关毕业总览与配套导航

- 30 关毕业指南：[08 · 跨平台 RN 与 Unity 结构认知、App 抓包体检及 30 关毕业总览](../../docs/08_跨平台RN与Unity结构认知与App抓包体检及30关毕业总览.md)
- 全套速查总表：[06 · 安卓与 iOS 逆向 20 天打卡表与全套 30 案例速查总表](../../docs/06_安卓与iOS逆向20天打卡表与全套20案例速查总表.md)
- 25 关交互闯关：[challenges/README.md（`AC01`–`AC25`）](../../challenges/README.md)
- 8 关离线仿真台：[playground/README.md（零手机 8 关交互仿真）](../../playground/README.md)
- AI 毕业总典：[19 · 安卓与 iOS 全栈 30 关毕业提示词总典](../../../03_prompts/19_安卓与iOS全栈30关毕业提示词总典_抓包体检与跨平台与SDK.md)
- 商业交付脚手架：[01_crawler_starter/README.md](../../../01_crawler_starter/README.md)
