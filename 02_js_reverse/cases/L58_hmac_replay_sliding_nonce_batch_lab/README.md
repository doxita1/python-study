# L58 · 批量嵌套 JSON 接口：递归深度排序规范化签名 + `Idempotency-Key` 幂等防重实战

> **适合谁**：给电商批量比价、ERP 批量查询、支付/订单网关写爬虫或自动化接口时，明明「算法一模一样、顶层字段也排过序」，一发**嵌套对象 / 对象数组 JSON** 就报 `403 invalid_sign`，或者网络重试导致服务端重复写入的同学。
> **核心技能**：搞清楚 **JS 与 Python 嵌套对象键顺序分歧** 的根因、写出 10 行跨语言 100% 字节级一致的 **递归规范化 JSON 序列化器**，并掌握企业级 **`Idempotency-Key` 幂等重试机制**。

---

## 1. 为什么「只排顶层键」在嵌套 JSON 里必然翻车？

当请求体包含数组里的嵌套对象（如 `filters: [{ range: { max: 500, min: 100 }, category: "数码配件" }]`）时，JS 与 Python 之间存在三大隐形差异：

| 隐形差异点 | 常见翻车现场 | 正确规范化规则 |
| :--- | :--- | :--- |
| **1. 只排了顶层键** | 前端写 `Object.keys(payload).sort()`，或者 Python 把顶层排完却用 `sort_keys=False` | 必须**递归深入每一层字典/对象**排序，包括数组元素内部的对象！ |
| **2. 数组顺序不能动** | 把数组里的元素也顺手 `.sort()` 了 | **对象按键排序，数组严格保留原顺序！** |
| **3. 空格 / Unicode / 数字键差异** | Python 默认 `json.dumps` 逗号冒号后带空格且 `ensure_ascii=True`（把中文转成 `\uXXXX`）；V8 JS 会把 `"2"`/`"10"` 按数值顺序前置 | Python 强制 `ensure_ascii=False, separators=(",", ":")`；JS 递归直拼规范 JSON 字符串，绕过 V8 数字键重排！ |

---

## 2. 10 行跨语言递归规范化序列化器（直接复用）

**Python 版（标准库，零依赖）：**

```python
def recursive_canonical_json(value) -> str:
    if isinstance(value, dict):
        items = [
            f"{json.dumps(k, ensure_ascii=False)}:{recursive_canonical_json(value[k])}"
            for k in sorted(value.keys())
        ]
        return "{" + ",".join(items) + "}"
    if isinstance(value, list):
        return "[" + ",".join(recursive_canonical_json(elem) for elem in value) + "]"
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))
```

**Node.js 版（零依赖，严格字典序）：**

```javascript
function recursiveCanonicalJson(value) {
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) {
    return "[" + value.map((item) => recursiveCanonicalJson(item)).join(",") + "]";
  }
  const keys = Object.keys(value).filter((k) => value[k] !== undefined).sort();
  return "{" + keys.map((k) => `${JSON.stringify(k)}:${recursiveCanonicalJson(value[k])}`).join(",") + "}";
}
```

---

## 3. 什么是 `Idempotency-Key` 幂等防重？

在批量查询任务创建、订单/支付类接口中，客户端会为每次业务动作生成唯一的 `Idempotency-Key`（例如 UUID 或批次号），并把它一起拼进 `HMAC-SHA256` 签名：

```text
X-Batch-Sign = HMAC-SHA256(secret, recursive_canonical_json + "|" + Idempotency-Key + "|" + X-Timestamp)
```

- **首次提交** `idem-batch-001`：服务端正常执行并写入结果（`write_count = 1`），响应头返回 `X-Idempotent-Replay: false`。
- **网络超时重试同一 `idem-batch-001`**：服务端直接命中幂等缓存返回上次结果（`write_count` 仍为 `1`，**零重复写入**），响应头返回 `X-Idempotent-Replay: true`。
- **新批次请求** 必须换用全新的 `Idempotency-Key`（如 `idem-batch-002`）。

---

## 4. 本关文件结构

- [canonical_batch_sign.js](canonical_batch_sign.js)：Node.js 递归规范化 JSON 序列化 + HMAC-SHA256 签名实现（含乱序嵌套对象自测与仅顶层排序反例）
- [mock_server_and_client.py](mock_server_and_client.py)：本地 `POST /api/batch/query` 幂等验签服务端与客户端联调，验证 Python == Node 100% 字节一致、仅顶层排序被拒 `HTTP 403`、同一 `Idempotency-Key` 重试返回 `X-Idempotent-Replay: true`（0 重复写入），并通过 [node_runner.py](../../toolkit/node_runner.py) 跑通 Batch 2

---

## 5. 一键运行与预期输出

```powershell
# 1. 单独验证 Node.js 递归规范化签名引擎
node 02_js_reverse/cases/L58_hmac_replay_sliding_nonce_batch_lab/canonical_batch_sign.js

# 2. 运行完整本地嵌套 JSON 签名 + Idempotency-Key 幂等实验
.\.venv\Scripts\python.exe 02_js_reverse/cases/L58_hmac_replay_sliding_nonce_batch_lab/mock_server_and_client.py

# 3. 通过总调度器运行本关
.\.venv\Scripts\python.exe 02_js_reverse/tools/run_all_cases.py --only L58
```

预期核心输出（摘要）：

```text
[L58 Recursive Canonical JSON HMAC + Idempotency-Key Lab] PASS
  1. Python == Node recursive canonical JSON & HMAC parity: 100% MATCH (len=352)
  2. Trap check (top-level-only sort): HTTP 403 (invalid_canonical_sign)
  3. Batch 1 (Python): HTTP 200 | replay=false | write_seq=1 | matched=3
  4. Batch 1 Retry (same Idempotency-Key): HTTP 200 | replay=true | server_writes=1 (0 duplicates)
  5. Batch 2 (NodeRunner, new key): HTTP 200 | replay=false | write_seq=2 | first='桌面收纳'
```

---

## 6. 上下关衔接与延伸阅读

- 上一关：[L57 · scrypt (N/r/p) 慢哈希客户端密钥派生 + AES-256-GCM 实战](../L57_scrypt_argon2_client_kdf_lab/README.md)
- 下一关：[L59 · SVG `<path>` 折线图坐标数值反算 + CSS Sprite 图标偏移映射实战](../L59_svg_path_and_css_sprite_data_lab/README.md)
- 同系列 HMAC 规范化签名：[L6 · 动态请求头 HMAC 签名](../L6_dynamic_header_hmac_lab/README.md) | [L41 · AWS SigV4 风格多段规范化签名](../L41_hmac_aws_sigv4_style_lab/README.md)
- 配套纠错靶场：[C30 · 嵌套 JSON 递归规范化排序修复挑战](../../challenges/challenge_30_nested_json_canonical_sort.py)
- 延伸进阶文档：[16 · 盲测解密与高阶专题：JWE / scrypt / SVG 数据 / 插件化架构](../../docs/16_盲测解密与高阶专题_JWE与scrypt与SVG数据与插件化架构.md)
- AI 辅助提示词：[12 · AI 逆向盲测解密与插件化多站交付提示词指南（模板 S3）](../../../03_prompts/12_AI逆向盲测解密与插件化多站交付提示词指南.md)
