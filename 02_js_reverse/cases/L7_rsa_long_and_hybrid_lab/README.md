# L7 实战案例：两步接口（动态拉公钥 + MD5 签名 + RSA `encryptLong` 分段加密）

> **难度**：★★★★☆（大型招投标 / 产权交易 / 生态公示类高频架构：五矿集团、观鸟记录同款！）  
> **运行环境**：100% 本地自闭环靶场（Python `pycryptodome` + Node `node-forge` 双端互通验证）  
> **核心技能**：追踪两步异步拉公钥 -> 理解 RSA 字节上限 (`key_bytes - 11`) -> 避开中文 UTF-8 切片坑 -> 手写 `encryptLong` 跨语言互通  
> **上一关**：[L6 动态请求头 + 双重 HMAC-SHA512 实战](../L6_dynamic_header_hmac_lab/README.md)

---

## 1. 为什么 RSA 加密稍微长一点的 JSON 就会报错？

很多小白拿到前端公钥后，兴冲冲写 `PKCS1_v1_5.new(pub_key).encrypt(json_bytes)`，结果立刻弹出：

```text
ValueError: Plaintext is too long.
```

**核心原理（记住这个小学算术公式！）**：  
RSA（PKCS#1 v1.5 填充模式）要求单次加密的明文字节数**严格不能超过**：

$$\text{单块最大字节数} = \frac{\text{密钥位数}}{8} - 11$$

| RSA 密钥长度 | 密文单块字节数 (`key_bytes`) | 明文单块最大字节数 (`key_bytes - 11`) |
| :--- | :---: | :---: |
| **1024-bit**（本案例与多数老招标站） | 128 bytes | **117 bytes** |
| **2048-bit**（现代主流站） | 256 bytes | **245 bytes** |

> **致命中文坑**：JS 里 `"新能源微电网".length` 是 `6`，但转成 UTF-8 字节是 **`18` 字节**（1 个汉字占 3 字节）！如果错误地按 JS 字符串长度 `slice(0, 117)` 切块，一旦遇到中文参数就会超过 117 字节导致加密崩溃！**正确做法永远是先转 UTF-8 `Buffer` / `bytes`，再按 117 字节切片！**

---

## 2. 两步接口与 `encryptLong` 流水线图解

```mermaid
flowchart LR
    A["第1步：POST /api/public-key<br/>动态获取本次会话 RSA 公钥"] --> B["第2步：拼入 timeStamp<br/>计算内部 MD5 sign"]
    B --> C["紧凑 JSON 转 UTF-8 字节流<br/>(例如 270 bytes)"]
    C --> D["按 117B 切分 3 块<br/>逐块 PKCS#1 v1.5 加密"]
    D --> E["拼接 3×128B 原始二进制块<br/>最后一次性 Base64"]
    E --> F["POST /api/tender/list<br/>{param: Base64密文}"]
```

> **新手易错点**：**千万不要把每块加密结果各自 Base64 再拼字符串！** 正确顺序是「所有 128 字节密文原始 bytes 拼成一个大 `bytes` -> 最后整体做一次 Base64」！

### 怎么在 F12 里追踪两步异步链？

当你在 `/api/tender/list` 上下 XHR 断点，发现 `publicKey` 已经是个现成变量、找不到它是哪来的，只需：
1. 在 Network 里向上翻一条请求，找 `/public-key`、`/getKey`、`/token` 等前置请求；
2. 或打开 DevTools 右侧 **Async Stack Traces**，顺着 `fetchPublicKey().then(...)` / `async-await` 回调往回追（详见 [前端发包与异步调试保姆级详解](../../docs/03_前端发包与异步调试保姆级详解.md)）。

---

## 3. 运行方式与预期输出

在仓库根目录执行：

```powershell
# 1) 独立运行 Node.js (node-forge) 分段 RSA 加解密自测
node 02_js_reverse/cases/L7_rsa_long_and_hybrid_lab/rsa_long.js

# 2) 独立运行 Python (pycryptodome) 单块报错 vs 分段成功自测
.venv\Scripts\python.exe 02_js_reverse/cases/L7_rsa_long_and_hybrid_lab/rsa_long.py

# 3) 启动本地双接口靶场（动态拉公钥 + Python/Node 跨语言加密请求 + 篡改MD5拦403）
.venv\Scripts\python.exe 02_js_reverse/cases/L7_rsa_long_and_hybrid_lab/mock_server_and_client.py
```

**预期输出示例**：

```text
[L7 两步动态公钥 + RSA encryptLong 招标靶场] 全链路验证 PASS
  第1步动态公钥: POST /api/public-key -> HTTP 200 (1024-bit PEM 实时下发)
  单块vs分段   : 单块直接加密=报错(超117B上限) | 分段 encryptLong=271B 切分 3 块
  跨语言互通   : Python(p1)->HTTP 200 | Node node-forge(p2)->HTTP 200 | 篡改MD5->HTTP 403 (inner md5 sign mismatch)
  采得招标记录 : 2 页共 6 条（总计 6 条），代表样本:
    1. [ZB-2026-0001] 矿区新能源微电网储能系统公开招标 | 内蒙古 | 680.0 万
    2. [ZB-2026-0004] 工业水处理在线监测传感器年度框架采购 | 江西 | 132.0 万
```

---

## 4. 本关文件说明

- [`rsa_long.js`](./rsa_long.js)：Node.js (`node-forge`) 按 UTF-8 字节分段 `encryptLong` / `decryptLong` 实现。
- [`rsa_long.py`](./rsa_long.py)：Python (`pycryptodome`) 对应实现 + 单块超长反面教材对照。
- [`mock_server_and_client.py`](./mock_server_and_client.py)：双接口本地靶场（动态密钥对生成 + Python/Node 双端实测 + 篡改 MD5 拦截）。
- 下一关：前往 [L8 政企高频国密 SM3 + SM2 + SM4 全链路实战](../L8_guomi_sm2_sm4_gov_lab/README.md)！
