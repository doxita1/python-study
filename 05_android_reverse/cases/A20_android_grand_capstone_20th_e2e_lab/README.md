# A20 · 第 20 关安卓逆向毕业大满贯全栈压轴：从 APK 体检到 `01_crawler_starter` 商业 Excel 交付

> **里程碑定位**：本关是 `05_android_reverse/` **20 关完整课程体系（`A1`–`A20`）的毕业压轴总考**——一次串通 APK/AXML 静态体检、动态设备密钥协商、本地 RPC 签名服务、`AES-256-GCM` 加密游标翻页，以及直接调用 [`01_crawler_starter/`](../../../01_crawler_starter/README.md) 清洗去重导出美化 Excel 四件套！

---

## 1. 全栈 5 阶段商业交单流水线

```text
  Stage 1 · APK 30 秒静态体检 (toolkit/apk_inspector.py)
            └─ 在临时目录校验 DEX / ELF64 / 无强加固壳 / OkHttp3 特征
                   │
                   ▼
  Stage 2 · 动态设备初始化 (POST /api/device/init)
            └─ 协商本次会话专属 device_id + 32B AES-256-GCM Key + rpc_salt
                   │
                   ▼
  Stage 3 · RPC 签名网关 (toolkit/frida_rpc_bridge.py :: LocalMockRpcBridge)
            └─ 为每一页游标动态签发 X-Cap-Sign（解耦逆向与采集逻辑）
                   │
                   ▼
  Stage 4 · 4 页 AES-256-GCM 加密游标链 (START -> CUR_P2 -> CUR_P3 -> CUR_P4 -> END)
            └─ 绑定 AAD = device_id|cursor + 校验尾部 16B AuthTag（16 条脏数据 -> 12 条唯一）
                   │
                   ▼
  Stage 5 · 商业级清洗与四件套交付 (01_crawler_starter cleaners + DataExporter)
            └─ 清洗 HTML/价格/中文销量/日期 -> 导出 .xlsx/.csv/.json/质量报告 -> openpyxl 实测 12×6
```

---

## 2. 本案例文件清单

- [`CapstoneNativeStub.java`](./CapstoneNativeStub.java)：JADX 反编译风格核心加密类（展示 `nativeSign` 与 `AES/GCM/NoPadding` + `GCMParameterSpec` + `updateAAD`）。
- [`capstone_frida_rpc.js`](./capstone_frida_rpc.js)：严格合规的 Frida `GCMParameterSpec` 观察 + `rpc.exports` 主动调用脚本（已通过 `node --check`）。
- [`mock_server_and_client.py`](./mock_server_and_client.py)：零设备、零仓库残留的 5 阶段全栈毕业验收脚本，支持可选 `--save-dir` 保存真实美化 Excel 交付包。

---

## 3. 一键运行验证（Windows PowerShell）

```powershell
# 1. 校验 Frida RPC 脚本语法
node --check 05_android_reverse/cases/A20_android_grand_capstone_20th_e2e_lab/capstone_frida_rpc.js

# 2. 默认模式运行（临时目录全链路验收 + openpyxl 实测 12×6，退出自动清理零残留）
.\.venv\Scripts\python.exe 05_android_reverse/cases/A20_android_grand_capstone_20th_e2e_lab/mock_server_and_client.py

# 3. 可选：将真实生成的 12×6 美化 Excel 交付包保存到系统临时目录亲自查看
.\.venv\Scripts\python.exe 05_android_reverse/cases/A20_android_grand_capstone_20th_e2e_lab/mock_server_and_client.py --save-dir "$env:TEMP\a20_graduation_delivery"

# 4. 一键跑通全套 20 个安卓/iOS 实战案例
.\.venv\Scripts\python.exe 05_android_reverse/tools/run_all_android_cases.py
```

---

## 4. 毕业通关后的下一步

- 20 天打卡表 & 综合自测考卷：[06 · 安卓与 iOS 逆向 20 天打卡表与全套 20 案例速查总表](../../docs/06_安卓与iOS逆向20天打卡表与全套20案例速查总表.md)
- 15 关高频排雷场：[challenges/README.md（`AC01`–`AC15`）](../../challenges/README.md)
- 毕业交付与面试指南：[17 · 安卓逆向 Unidbg、Xposed 与毕业交付提示词指南（模板 U5 & U6）](../../../03_prompts/17_安卓逆向Unidbg与Xposed与毕业交付提示词指南.md)
- 安卓模块总入口：[05_android_reverse/README.md](../../README.md)
