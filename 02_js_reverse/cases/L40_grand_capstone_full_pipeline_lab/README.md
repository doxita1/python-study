# L40 终极毕业大满贯压轴项目：7 阶段全栈商业逆向与 Excel 交付流水线

> **难度**：★★★★★（40 关阶梯课程终极收官大满贯！）  
> **运行模式**：100% 本地自闭环（Vite ESM `.mjs` + `PersistentNodeWorker` + `AES-256-GCM` + `01_crawler_starter` + `openpyxl`，零外部网络、零残留进程、默认零仓库污染）  
> **核心技能**：把 L1–L39 学到的 7 大生产核心技术无缝拼装进一套 `< 2s` 跑完的商业级全栈采集交付引擎！  
> **前置阅读**：[全套实战案例索引与按需求速查矩阵（L1–L40）](../../docs/10_全套29个实战案例索引与按需求速查矩阵.md) · [新手逐行读代码精讲集](../../docs/12_新手逐行读代码精讲集_5段真实混淆签名源码拆解.md)

---

## 1. 7 阶段全栈架构蓝图（如何把 L1–L39 融会贯通？）

```mermaid
flowchart LR
    S1["Stage 1: 时钟自校准<br/>GET /api/server-time (+30s)<br/>(对应 L33 / C11)"] -->
    S2["Stage 2: 动态密钥初始化<br/>POST /api/bootstrap<br/>派生 32B AES-256 密钥<br/>(对应 L35 / C20)"] -->
    S3["Stage 3: Vite ESM 常驻管道<br/>PersistentNodeWorker +<br/>grand_bridge.js -> .mjs<br/>(对应 L18 / L32 / C18)"] -->
    S4["Stage 4: 签名+加密游标翻页<br/>POST /api/v4/records (4页)<br/>X-Ts + X-Grand-Sign + cursor<br/>(对应 L6 / L39 / C19)"] -->
    S5["Stage 5: AES-256-GCM 响应解密<br/>12B IV + AAD + 16B Tag<br/>(对应 L20 / L27 / C06)"] -->
    S6["Stage 6: 01_crawler_starter 交付<br/>cleaners清洗 + JSONL去重<br/>16条脏数据 -> 12条净数据<br/>(对应 L15)"] -->
    S7["Stage 7: openpyxl 自动化验货<br/>校验 Excel/CSV/JSON/质量报告<br/>零残留回收 Node PID"]
```

---

## 2. 本关 7 大环节与往期关卡对照表

| 阶段 | 实战技术点 | 本关代码实现 | 对应前置专精关 |
| --- | --- | --- | --- |
| **Stage 1** | 远端 `+30s` 严格时间窗（`±5s`）与 RTT 中点时钟校准 | `GET /api/server-time` + `401 clock_skew_exceeded` 负向对照 | [L33](../L33_time_window_clock_skew_lab/README.md) |
| **Stage 2** | 零硬编码动态会话种子与 32B 密钥派生 | `POST /api/bootstrap` -> `deriveSessionKeyHex()` | [L35](../L35_storage_stateful_key_lab/README.md) |
| **Stage 3** | 现代 Vite `.mjs` ES Module 与 CJS 异步桥接 + 单进程常驻管道 | [`vite_grand_signer.mjs`](./vite_grand_signer.mjs) + [`grand_bridge.js`](./grand_bridge.js) + [`PersistentNodeWorker`](../../toolkit/node_sign_server.py) | [L18](../L18_high_concurrency_sign_pool_lab/README.md) · [L32](../L32_vite_esm_bundle_lab/README.md) |
| **Stage 4** | HMAC-SHA256 鉴权 + AES 加密不透明游标 4 页翻页 | `POST /api/v4/records` + `403` 负向对照 | [L6](../L6_dynamic_header_hmac_lab/README.md) · [L39](../L39_encrypted_cursor_checkpoint_lab/README.md) |
| **Stage 5** | `AES-256-GCM`（12B IV + AAD + 尾部 16B AuthTag）响应解密 | `decryptGrandResponse()` | [L20](../L20_webcrypto_aes_gcm_promise_lab/README.md) · [L27](../L27_envelope_oaep_gcm_lab/README.md) |
| **Stage 6** | 真实商业清洗去重与 4 件套交付导出 | [`01_crawler_starter`](../../../01_crawler_starter/README.md) (`cleaners` + `JsonlCheckpointStorage` + `DataExporter`) | [L15](../L15_commercial_order_e2e_lab/README.md) |
| **Stage 7** | `openpyxl` 自动验货与常驻进程零泄漏回收 | `load_workbook()` 断言 12×6 + `not worker.is_alive()` | [`reverse_doctor.py`](../../tools/reverse_doctor.py) |

---

## 3. 一键运行与毕业交付体验

在仓库根目录执行：

```powershell
# 1) 独立自测现代 Vite ES Module 加密引擎
node 02_js_reverse/cases/L40_grand_capstone_full_pipeline_lab/vite_grand_signer.mjs

# 2) 独立自测 CJS -> ESM (await import) 桥接适配器
node 02_js_reverse/cases/L40_grand_capstone_full_pipeline_lab/grand_bridge.js

# 3) 一键跑通 7 阶段毕业大满贯（默认临时目录验收并自动清理，零仓库残留）
.venv\Scripts\python.exe 02_js_reverse/cases/L40_grand_capstone_full_pipeline_lab/mock_server_and_client.py

# 4) 想亲自打开生成的商业美化 Excel / CSV / 质量报告？加上 --save-dir 即可！
.venv\Scripts\python.exe 02_js_reverse/cases/L40_grand_capstone_full_pipeline_lab/mock_server_and_client.py --save-dir ./tmp_l40_delivery
```

---

## 4. 恭喜毕业！你的全套 JS 逆向军火库已全部解锁

- **40 个可运行实战关卡（`L1`–`L40`）**：随时用 `.venv\Scripts\python.exe 02_js_reverse/tools/run_all_cases.py --skip-network` 一键回归；
- **20 道真实排错互动闯关（`C01`–`C20`）**：前往 [互动闯关营](../../challenges/README.md) 反复打磨排错肌肉记忆；
- **智能学习检索助手**：用 `.venv\Scripts\python.exe 02_js_reverse/tools/study_tracker.py --topic 国密` 随时按关键词定位文档、案例与挑战题；
- **全套 AI 协作提示词体系**：结合 [AI 辅助代码精读与逐行反编译提示词指南](../../../03_prompts/08_AI辅助代码精读与逐行反编译提示词指南.md)（模板 T5 专治多步全栈串联架构）开启高效接单与工程实战！
