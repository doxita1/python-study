# L55 实战案例：SourceMap (`.js.map` Base64-VLQ) 源码定位 + 网站 `v1 -> v2` 改版 15 秒 Diff 热修

> **难度**：★★★★☆（自由职业者长期维护爬虫最省命的“外科手术热修”绝技）  
> **运行模式**：100% 本地自闭环（零外部依赖，纯 Python Base64-VLQ 编解码 + 压缩 JS 改版 Diff 靶场）  
> **核心技能**：检查线上是否带 `//# sourceMappingURL=` 泄露 `.js.map` -> 理解 Source Map v3 Base64-VLQ 映射原理 -> 掌握目标站发版升级后用 `v1 vs v2` Diff 15 秒精准热修而不重写整套爬虫  
> **前置阅读**：[HAR 整站分析、SourceMap 与冷门加密排坑](../../docs/15_实战进阶补充_HAR整站分析与SourceMap与冷门加密排坑.md) · [AI 逆向 HAR 整站分析与改版热修提示词手册](../../../03_prompts/11_AI逆向HAR整站分析与改版热修提示词手册.md)

---

## 1. 维护客户爬虫的真实场景：昨晚好好的，今早突然全线 `HTTP 403`！

90% 的网站发版升级**并不会推翻整个加密架构**，而是只改了 2~3 个小常量（例如本关里 `SALT_V1_2025 -> SALT_V2_2026`、`X-Sig-V1 -> X-Sig-V2`、多拼一个 `&ver=2`）。

高手绝不会从零重新下断点，而是做 **2 个 15 秒极速动作**：
1. **先查有没有 SourceMap (`.js.map`)**：拉到目标 JS 末尾看有没有 `//# sourceMappingURL=xxx.js.map`（或在 Chrome DevTools Sources 左侧直接看到橙色/斜体 `webpack://` 或 `src/api/signer.ts` 原文件）。如果存在，`.js.map` 里的 Base64-VLQ `mappings` 与 `sourcesContent` 能把单行压缩代码精确映射回原始 TypeScript 源码与变量名！
2. **保存旧版快照，直接 `Diff(v1, v2)`**：每次交单时把当时抓到的核心加签 JS 保存一份 `v1` 快照；网站改版报错后，立刻抓新版 `v2` 与 `v1` 做字面量/结构化 Diff，15 秒就能圈出变动点并完成外科手术式热修！

---

## 2. Source Map v3 Base64-VLQ 映射一眼看懂

`.js.map` 文件里最神秘的那串 `"mappings": "oCAAM,UAAU..."` 其实是**增量 Base64-VLQ 编码**：
- 分号 `;` 分隔生成代码的行号；逗号 `,` 分隔同一行内的片段；
- 每个片段解码为 4~5 个相对增量整数：`[生成列增量, 源文件索引增量, 原文件行增量, 原文件列增量, 原变量名索引增量]`；
- 本关 [`sourcemap_vlq.py`](./sourcemap_vlq.py) 用不到 100 行纯 Python 完整实现了标准 Source Map v3 的编解码与坐标回溯！

---

## 3. 一键运行与预期输出

在仓库根目录执行：

```powershell
# 1) 独立运行 Base64-VLQ SourceMap 解码与 v1->v2 Diff 自测
.venv\Scripts\python.exe 02_js_reverse/cases/L55_sourcemap_and_minified_diff_lab/sourcemap_vlq.py

# 2) 运行模拟生产改版热修靶场（v2 吃 403 -> VLQ 源码回溯 -> Diff 自动提取新盐值/Header -> 热修恢复 HTTP 200）
.venv\Scripts\python.exe 02_js_reverse/cases/L55_sourcemap_and_minified_diff_lab/mock_server_and_client.py
```

---

## 4. 本关文件说明与全套 55 关联动

- [`site_v1_min.js`](./site_v1_min.js) & [`site_v2_min.js`](./site_v2_min.js)：模拟网站发版升级前后的两份单行压缩签名脚本。
- [`sourcemap_vlq.py`](./sourcemap_vlq.py)：纯 Python 标准 Base64-VLQ Source Map v3 编解码器与压缩 JS 结构化 Diff 工具。
- [`mock_server_and_client.py`](./mock_server_and_client.py)：本地闭环靶场，完整演示 `v2 403 报警 -> VLQ 定位 -> Diff 抽取变更 -> 双端校验热修恢复 HTTP 200`。
- **AI 热修联动**：把 `v1` 和 `v2` 片段直接粘贴给 [AI 逆向 HAR 整站分析与改版热修提示词手册](../../../03_prompts/11_AI逆向HAR整站分析与改版热修提示词手册.md) 的 **模板 R5**，配合 [`toolkit/har_analyzer.py`](../../toolkit/har_analyzer.py) 与 [全套 55 关实战索引](../../docs/10_全套29个实战案例索引与按需求速查矩阵.md) 轻松维护全线爬虫！
