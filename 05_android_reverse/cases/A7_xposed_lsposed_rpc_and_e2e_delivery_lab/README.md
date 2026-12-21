# A7 · 持久化 RPC + 商业交单闭环第 7 关（Xposed / LSPosed RPC + `01_crawler_starter` 清洗导出 Excel）

> **对应课程阶段**：安卓逆向第 25–29 讲（Xposed / LSPosed 模块开发与手机端持久化 RPC）
> **商业交付实战**：直接无缝复用本仓库 [`01_crawler_starter/`](../../../01_crawler_starter/) 的真实清洗器（`cleaners`）、断点去重（`JsonlCheckpointStorage`）与交付导出器（`DataExporter`），一键产出现成可交付客户的 `.xlsx` / `.csv` / `.json` / 质量报告！

---

## 1. Xposed / LSPosed RPC 与 Frida RPC 的本质区别

很多同学学会 Frida RPC 后，跑商业单子会遇到一个现实痛点：**USB 线松一下、电脑休眠一下或 `frida-server` 崩溃，整个采集就中断了**。

而 **Xposed / LSPosed 模块** 是直接装在手机 App 进程里的原生插件：

```text
  [手机端目标 App 进程]
    └─ XposedRpcEntry (IXposedHookLoadPackage)
         └─ 随 App 自动加载，内嵌本地 HTTP RPC 网关 (:18080)
                  │
                  │  adb forward tcp:18080 tcp:18080（或局域网转发）
                  ▼
  [PC 端 Python 商业爬虫 (本关 mock_server_and_client.py)]
    1) POST /xposed/sign  -> 获取动态签名头 (X-Xp-Sign / X-Xp-Ts / X-Xp-Nonce)
    2) GET  /api/app/products?page=1..3 -> 获取 AES-128-CBC 加密商品页
    3) 01_crawler_starter cleaners 清洗 HTML/脏价格/中文销量/日期 + JsonlCheckpointStorage 去重
    4) 01_crawler_starter DataExporter 导出美化 .xlsx + .csv + .json + 质量报告
```

| 对比维度 | Frida RPC (`A4`) | Xposed / LSPosed RPC (`A7`) | Unidbg 微服务 (`A6`) |
| :--- | :--- | :--- | :--- |
| **开发速度** | 最快（写几十行 JS） | 中等（写 Java 模块装到手机） | 中等（写 Java + 补 JNI 环境） |
| **长时间稳定性** | 易受 USB / 电脑休眠影响 | **极高**（随 App 自启动常驻） | **最高**（纯 Linux 服务器集群） |
| **是否需要实体手机** | 是 | 是（可局域网接群控手机） | **否** |

---

## 2. 本案例文件清单

- [`XposedRpcEntry.java`](./XposedRpcEntry.java)：标准 `IXposedHookLoadPackage` + `XposedHelpers.findAndHookMethod` + 内嵌本地 HTTP RPC 网关骨架模板。
- [`mock_server_and_client.py`](./mock_server_and_client.py)：
  - 本地同时拉起模拟 Xposed RPC 网关与加密商业 App API；
  - 真实调用 `01_crawler_starter/utils/cleaners.py` 与 `utils/storage.py` 清洗 8 条含脏标签/中文销量/跨页重复的数据为 6 条干净记录；
  - 导出 `.xlsx` / `.csv` / `.json` / 质量报告，并用 `openpyxl` 读回校验！默认写入系统临时目录自动清理（仓库零残留），加 `--save-dir` 可保留真实交付件查看。

---

## 3. 一键运行验证（Windows PowerShell）

```powershell
# 1. 默认模式：自动运行并在临时目录完成 openpyxl 真实 Excel 验收（仓库零残留）
.\.venv\Scripts\python.exe 05_android_reverse/cases/A7_xposed_lsposed_rpc_and_e2e_delivery_lab/mock_server_and_client.py

# 2. 可选：把真实交付件导出到指定目录亲自打开 Excel 查看（请放到仓库外或测试完删除）
.\.venv\Scripts\python.exe 05_android_reverse/cases/A7_xposed_lsposed_rpc_and_e2e_delivery_lab/mock_server_and_client.py --save-dir "$env:TEMP\a7_delivery_preview"

# 3. 通过安卓统一回归运行器验证
.\.venv\Scripts\python.exe 05_android_reverse/tools/run_all_android_cases.py --only A7
```

---

## 4. 延伸阅读与上下游衔接

- 上一关：[A6 · Unidbg 工业级黑盒执行与 HTTP 微服务](../A6_unidbg_emulation_http_service_lab/README.md)
- 下一关：[A8 · App 抓包协议分诊 + Protobuf & Android/iOS (`CCCrypt`) 双端互通](../A8_app_capture_tls_and_ios_bridge_lab/README.md)
- AI 提示词：[14 · 安卓逆向专项 AI 提示词库（模板 10 & 12）](../../../03_prompts/14_安卓逆向专项AI提示词库.md)
- 工程交付骨架：[01 · 商业爬虫接单脚手架 (`01_crawler_starter`)](../../../01_crawler_starter/README.md)
