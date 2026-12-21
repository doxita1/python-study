# L39 实战案例：加密不透明游标（`next_cursor`）+ 防跳页校验 + 断线续采 Checkpoint

> **难度**：★★★★☆（瀑布流 / 社媒 / B2B 平台高频分页与工程断点续采关）  
> **运行模式**：100% 本地自闭环（Node.js + Python `pycryptodome` + 临时目录 Checkpoint，零外部网络、零仓库残留）  
> **核心技能**：理解加密游标与传统 `?page=N` 的本质差异 -> 避开私自 `rstrip("=")` 与二次 URL 编码巨坑 -> 实现生产级断线续采 Checkpoint 零漏零重  
> **前置阅读**：[互动闯关 `challenge_19_cursor_tamper_and_dedup.py`](../../challenges/README.md) · [AI 辅助代码精读与逐行反编译提示词指南](../../../03_prompts/08_AI辅助代码精读与逐行反编译提示词指南.md)

---

## 1. 为什么很多新接口不再用 `?page=2`，改用一大串乱码 `cursor=K9a...==`？

传统 `?page=2` 很容易被并发跳页扫库，因此现代瀑布流（社媒、信息流、B2B 商机列表）普遍采用 **加密不透明游标（Encrypted Opaque Cursor）**：

```text
第 1 页请求 : GET /api/feed?cursor=&ts=...&sign=...
第 1 页响应 : { "items": [1..5], "has_more": true, "next_cursor": "aB3x...AES密文..." }
                                                                     │
                                              服务端内部打包了 {offset:5, last_id:"FEED-005", exp:...}
                                                                     ▼
第 2 页请求 : GET /api/feed?cursor=aB3x...&ts=...&sign=HMAC(next_cursor + ts)
```

### 新手处理不透明游标的 2 大致命坑

1. **千万别动 `next_cursor` 里的任何一个字符**（例如顺手 `.rstrip("=")` 或拼 URL 时不经过 `urllib.parse.urlencode` 把 `+` 变空格）——哪怕你重算了合法 `sign`，服务端解不开 AES 游标照样返回 **`HTTP 400 invalid_cursor`**！
2. **必须把 `next_cursor` 和已采 ID 一起存进 Checkpoint**：遇到网络抖动或程序重启时，直接读取上次落盘的 `checkpoint.json` 中的 `next_cursor` 接着往后拉，做到 **0 重复、0 漏采、不从头返工**！

---

## 2. 一键运行与预期输出

在仓库根目录执行：

```powershell
# 1) 独立运行 Node 版游标加解密与 HMAC 签名自测
node 02_js_reverse/cases/L39_encrypted_cursor_checkpoint_lab/cursor_signer.js

# 2) 运行本地 5 页 25 条瀑布流靶场（负向 403/400 -> Phase1 采 P1-P2 落断点 -> Phase2 续采 P3-P5 全量校验）
.venv\Scripts\python.exe 02_js_reverse/cases/L39_encrypted_cursor_checkpoint_lab/mock_server_and_client.py
```

---

## 3. 本关文件说明与终极压轴 L40

- [`cursor_signer.js`](./cursor_signer.js)：Node.js 加密游标构造/解析与 HMAC-SHA256 查询签名模块。
- [`mock_server_and_client.py`](./mock_server_and_client.py)：5 页 25 条瀑布流靶场，完整模拟 `P1-P2 中断落盘 -> P3-P5 断点续采` 与零漏零重验收。
- **终极压轴第 40 关**：前往 [L40 40 讲终极毕业大满贯压轴项目（7 阶段全栈商业逆向交付流水线）](../L40_grand_capstone_full_pipeline_lab/README.md)！
