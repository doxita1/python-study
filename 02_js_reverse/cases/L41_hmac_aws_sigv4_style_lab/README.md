# L41 实战案例：云厂商/大厂规范签名 —— `AWS SigV4 / 腾讯云 TC3-HMAC-SHA256` 多级派生密钥

> **难度**：★★★★☆（云厂商 OpenAPI / 大厂 B2B 网关 / 金融开放平台标准签名范式！）  
> **运行环境**：100% 本地自闭环靶场（Node 原生 `crypto` + 纯 Python，零额外依赖）  
> **核心技能**：4 步规范串拆解 -> 3 级派生签名密钥 (`kDate -> kService -> kSigning`) -> 避开换行符/UTC 日期/`%20` 空格编码 4 大陷阱  
> **配套阅读**：[浏览器 F12 实操演练指南与进阶协议专题](../../docs/13_浏览器F12实操演练指南与进阶协议专题.md) ｜ **上一关**：[L40 40 讲终极毕业大满贯压轴项目](../L40_grand_capstone_full_pipeline_lab/README.md)

---

## 1. 4 步一图看透 AWS SigV4 / 腾讯云 TC3 规范签名

```mermaid
flowchart LR
    A["Step 1: CanonicalRequest<br/>METHOD + URI + SortedQuery +<br/>CanonicalHeaders + SignedHeaders + SHA256(body)"] --> B["Step 2: StringToSign<br/>算法名 + ts + UTC Scope +<br/>SHA256(CanonicalRequest)"]
    C["Step 3: 3级派生密钥<br/>kDate -> kService -> kSigning"] --> D["Step 4: Signature<br/>HMAC_HEX(kSigning, StringToSign)"]
    B --> D
```

### 新手 4 大隐形翻车点（差 1 个换行符就全盘 403！）

| 陷阱 | 常见错误 | 正确写法 |
| :--- | :--- | :--- |
| **1. `CanonicalHeaders` 末尾换行** | 忘记最后一个 header 后面还要自带 `\n` | 每行 `k:v\n`，因此 `CanonicalHeaders` 与 `SignedHeaders` 之间会出现一个**空行（双 `\n`）**！ |
| **2. UTC 日期 vs 北京时间** | 用本地 `datetime.now()` 导致早 0:00–8:00 跨天差 1 天 | 必须用 **UTC 时间**（`timezone.utc` / JS `toISOString().slice(0,10)`）！ |
| **3. Query 空格编码** | Python `urlencode` 把空格编成 `+` | 必须用 `quote(..., safe="-_.!~*'()")` 把空格编成 `%20` 对齐 JS `encodeURIComponent`！ |
| **4. 派生密钥传 Hex 还是 Raw Bytes** | 把 `kDate.hexdigest()` 字符串喂给下一级 HMAC | `kDate`、`kService`、`kSigning` 必须是**原始 32 字节 `digest()`**！ |

---

## 2. 运行方式与预期输出

在仓库根目录执行：

```powershell
# 1) 独立运行 Node.js SigV4/TC3 签名脚本
node 02_js_reverse/cases/L41_hmac_aws_sigv4_style_lab/sigv4_signer.js

# 2) 独立运行 Python SigV4/TC3 签名脚本
.venv\Scripts\python.exe 02_js_reverse/cases/L41_hmac_aws_sigv4_style_lab/sigv4_signer.py

# 3) 运行本地云网关靶场（4步逐字节校验 + 篡改Body/漏签Header拦截403 + 双端200！）
.venv\Scripts\python.exe 02_js_reverse/cases/L41_hmac_aws_sigv4_style_lab/mock_server_and_client.py
```

**预期输出示例**：

```text
[L41 云厂商 AWS SigV4 / TC3 多级派生签名靶场] 全链路验证 PASS
  跨端4步对齐: CanonicalRequest / StringToSign / Authorization Python == Node PASS
  风控拦截   : 篡改Body -> HTTP 403 (signature_mismatch) | 漏签Header -> HTTP 403
  双页采集   : 纯Python(p1)->HTTP 200 | NodeRunner(p2)->HTTP 200 (共 6 台云资源)
    1. [CVM-0001] 华东数据采集调度节点-01 | cn-east-1 | 8 vCPU
    2. [CVM-0004] 华南日志审计分析节点-04 | cn-south-1 | 8 vCPU
```

---

## 3. 本关文件说明

- [`sigv4_signer.js`](./sigv4_signer.js)：Node.js 原生 4 步多级派生签名实现。
- [`sigv4_signer.py`](./sigv4_signer.py)：纯 Python 逐字节等价还原实现。
- [`mock_server_and_client.py`](./mock_server_and_client.py)：本地云资源网关靶场 + 篡改/漏签风控测试 + 双端实测。
- 下一关：前往 [L42 客户端 `ECDSA (P-256)` 签名与 `ASN.1 DER vs IEEE P1363` 转换实战](../L42_ecdsa_p256_client_sign_lab/README.md)！
