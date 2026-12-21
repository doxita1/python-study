# L15 实战案例：商业接单端到端闭环（JS 逆向 + `01_crawler_starter` + 清洗导出 Excel）

> **难度**：★★★★☆（从“会逆向”到“能接单交付”的最后一公里）  
> **运行模式**：100% 本地自闭环（Node.js 加签解密 + `01_crawler_starter` 真实框架 + `openpyxl` 实测导出 Excel，零网络依赖、默认零仓库残留）  
> **核心技能**：把逆向出来的 `sign.js` 无缝接进 `BaseOrderSpider` -> `HttpClient` 自动扛 429 限流 -> `cleaners` 清洗 HTML/脏价格/中文销量 -> `DataExporter` 一键输出美化 Excel + CSV + JSON + 质量报告  
> **前置阅读**：[商业爬虫接单骨架 `01_crawler_starter`](../../../01_crawler_starter/README.md) · [微信小程序、WebSocket 与商业接单避坑指南](../../docs/06_微信小程序WebSocket与商业接单避坑指南.md)

---

## 1. 为什么新手“能算出签名，却还是交不出合格的商业订单”？

很多同学学完加密算法后，写个 `for page in range(1, 4): print(resp.json())` 就结束了。但真实商业接单的客户**不要你的终端日志**，客户要的是：
1. **高颜值、不乱码的交付文件**：表头配色、冻结首行、自动列宽、长 ID 不变科学计数法的 `.xlsx`，以及带 UTF-8-SIG BOM 的 `.csv` 与 `.json`；
2. **干干净净的数据字段**：去掉 `<span class=H>` 高亮标签、把 `"¥ 1,299.50元"` 洗成纯数字 `1299.5`、把 `"1.5万+人付款"` 洗成可排序整数 `15000`、统一日期为 `YYYY-MM-DD`、剔除跨页重复项；
3. **跑得稳的工程架构**：遇到接口瞬时 `HTTP 429` 限流能自动指数退避重试，中途断网能靠 `JSONL` 断点续爬不丢数据，交付前还自带一份《数据质量自检报告》。

本关直接把 **`02_js_reverse` 的逆向能力** 与 **`01_crawler_starter` 的生产级工程骨架** 打通成一套完整模板！

---

## 2. 端到端数据流架构

```text
+--------------------+   NodeRunner   +--------------------+
| target_sign.js     | <------------> | EncryptedCommercial|
| 1. HMAC-SHA256加签  |                | OrderSpider        |
| 2. AES-128-CBC解密  |                | (继承BaseOrderSpider)
+--------------------+                +---------+----------+
                                                |
                   HttpClient (curl_cffi + 自动 429 重试)
                                                v
                                      +--------------------+
                                      | 本地加密商业靶场    |
                                      | - 无签名 -> 403    |
                                      | - P2首次 -> 429    |
                                      | - 正常 -> AES密文   |
                                      +---------+----------+
                                                | 解密得到脏数据
                                                v
               01_crawler_starter/utils/cleaners.py（去HTML/洗价格/转销量/规范日期）
                                                |
                                                v
               JsonlCheckpointStorage（MD5 指纹去重 + 实时 JSONL 防丢落盘）
                                                |
                                                v
               DataExporter.export（美化 Excel + UTF-8-SIG CSV + JSON + 质量报告）
```

---

## 3. 本关真实复用的 `01_crawler_starter` 模块清单

| 模块路径 | 复用的类 / 函数 | 在本关解决的实际商业问题 |
| --- | --- | --- |
| [`01_crawler_starter/spiders/base_template.py`](../../../01_crawler_starter/spiders/base_template.py) | `BaseOrderSpider` | 统一定义 `TASK_NAME`、`DEDUP_KEY`、`COLUMN_RENAME`、`TEXT_COLUMNS` |
| [`01_crawler_starter/utils/http_client.py`](../../../01_crawler_starter/utils/http_client.py) | `HttpClient` | Chrome TLS 指纹伪装 + 自动拦截第 2 页瞬时 `HTTP 429` 并重试成功 |
| [`01_crawler_starter/utils/cleaners.py`](../../../01_crawler_starter/utils/cleaners.py) | `strip_html_tags` / `extract_float` / `parse_chinese_sales` / `extract_date` / `clean_text` | 把 `<span class=H>`、`"¥ 1,299.50元"`、`"1.5万+人付款"`、`"2026年3月5日"` 一键洗成标准分析字段 |
| [`01_crawler_starter/utils/storage.py`](../../../01_crawler_starter/utils/storage.py) | `JsonlCheckpointStorage` & `DataExporter` | 跨页重复 `ORD-2026-003` / `ORD-2026-005` 自动去重，输出美化 Excel 与质量自检报告 |
| [`02_js_reverse/toolkit/node_runner.py`](../../toolkit/node_runner.py) | `NodeRunner` | 零乱码 UTF-8 JSON 桥接调用 [`target_sign.js`](./target_sign.js) |

---

## 4. 一键运行与交付物保存体验

在仓库根目录执行：

```powershell
# 1) 独立自测前端加签与 AES-128-CBC 解密模块
node 02_js_reverse/cases/L15_commercial_order_e2e_lab/target_sign.js

# 2) 默认闭环模式（自动写入系统临时目录并用 openpyxl 读回验收，不在仓库留任何临时文件）
.venv\Scripts\python.exe 02_js_reverse/cases/L15_commercial_order_e2e_lab/demo.py

# 3) 想亲眼打开生成的 Excel/CSV/质量报告？加上 --save-dir 指定你自己的目录即可！
.venv\Scripts\python.exe 02_js_reverse/cases/L15_commercial_order_e2e_lab/demo.py --save-dir ./tmp_l15_out
```

---

## 5. 本关文件说明与下关直达

- [`target_sign.js`](./target_sign.js)：模拟商业接口 `X-Sign`（HMAC-SHA256）请求加签 + `AES-128-CBC` 响应解密模块。
- [`demo.py`](./demo.py)：完整商业接单端到端演示脚本（本地靶场 + `BaseOrderSpider` 子类 + `openpyxl` 交付验收）。
- **下一关**：前往 [L16 Cookie 反爬分诊与前端 JS `document.cookie` 还原实战](../L16_cookie_triage_and_js_cookie_lab/README.md)，掌握 30 秒分清“免逆向 `HttpOnly`”与“JS 写 Cookie”的黄金技巧！
