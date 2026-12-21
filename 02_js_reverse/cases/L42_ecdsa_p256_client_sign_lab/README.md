# L42 实战案例：客户端 `ECDSA (P-256)` 签名与 `ASN.1 DER vs IEEE P1363 (64B r||s)` 格式转换

> **难度**：★★★★★（高安全金融 / 存证 / 开放平台前端签名，90% 开发者都会在 DER 与 P1363 上栽跟头！）  
> **运行环境**：100% 本地自闭环（Node v24 原生 `crypto.subtle` + Python `cryptography` 零额外安装）  
> **核心技能**：理解 ECDSA 随机 `k` 非确定性 -> 彻底搞懂 **70–72B ASN.1 DER vs 固定 64B IEEE P1363** -> 掌握 `der_to_p1363` / `p1363_to_der` 互转公式  
> **上一关**：[L41 云厂商 AWS SigV4 / TC3 多级派生签名实战](../L41_hmac_aws_sigv4_style_lab/README.md)

---

## 1. 为什么 Python `cryptography` 算出的 ECDSA 签名发给后端总是报格式错误？

ECDSA 签名在数学上由两个 32 字节大整数 **`(r, s)`** 组成，但不同生态用了**两种完全不同的序列化格式**：

| 格式名称 | 代表生态 | 字节长度 | 结构说明 |
| :--- | :--- | :---: | :--- |
| **IEEE P1363 (`r \|\| s`)** | 浏览器 `crypto.subtle`、JWT ES256 | **严格固定 64 字节** | `r` 补齐 32B + `s` 补齐 32B 直接拼接 |
| **ASN.1 DER** | OpenSSL、Java、Python `cryptography` 默认 | **70~72 字节（变长！）** | `0x30 <len> 0x02 <r_len> <r> 0x02 <s_len> <s>`（最高位为 1 时多补 1 字节 `0x00`） |

### 4 行 Python 互转黄金代码

```python
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature, encode_dss_signature

def der_to_p1363(der_bytes: bytes) -> bytes:
    r, s = decode_dss_signature(der_bytes)
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")  # 恒为 64 字节！

def p1363_to_der(p1363_bytes: bytes) -> bytes:
    return encode_dss_signature(int.from_bytes(p1363_bytes[:32], "big"), int.from_bytes(p1363_bytes[32:], "big"))
```

> **重要提醒**：ECDSA 每次签名都会混入随机数 `k`，因此**不能用 `py_sig == js_sig` 字符串比对来验算！** 必须像本案例这样用**对端公钥互相验签**！

---

## 2. 运行方式与预期输出

在仓库根目录执行：

```powershell
# 1) 独立运行 Node.js Web Crypto ECDSA (64B P1363) 自测
node 02_js_reverse/cases/L42_ecdsa_p256_client_sign_lab/ecdsa_sign.js

# 2) 独立运行 Python DER <-> P1363 转换与验签自测
.venv\Scripts\python.exe 02_js_reverse/cases/L42_ecdsa_p256_client_sign_lab/ecdsa_sign.py

# 3) 运行本地靶场（错发DER报400 + 篡改报403 + Python/Node 双向互验与双页200！）
.venv\Scripts\python.exe 02_js_reverse/cases/L42_ecdsa_p256_client_sign_lab/mock_server_and_client.py
```

**预期输出示例**：

```text
[L42 客户端 ECDSA-P256 (DER vs IEEE P1363) 靶场] 全链路验证 PASS
  双向互验   : Node 验 Python(der_to_p1363) PASS | Python 验 Node(crypto.subtle) PASS
  格式与篡改 : 错发原始DER -> HTTP 400 (invalid_sig_format: expected 64B P1363, got 71B) | 篡改Body -> HTTP 403
  双页采集   : Python P1363(p1)->HTTP 200 | Node WebCrypto(p2)->HTTP 200 (共 6 条存证)
    1. [TX-2026-0001] 清结算电子凭证 #1 | ¥12500.0
    2. [TX-2026-0004] 跨境贸易结算单 #4 | ¥91400.0
```

---

## 3. 本关文件说明

- [`ecdsa_sign.js`](./ecdsa_sign.js)：浏览器同源 `crypto.subtle` ECDSA-P256-SHA256 (64B P1363) 签名与验签实现。
- [`ecdsa_sign.py`](./ecdsa_sign.py)：Python `cryptography` + `der_to_p1363` / `p1363_to_der` 互转工具。
- [`mock_server_and_client.py`](./mock_server_and_client.py)：本地存证靶场 + 格式错发 400 演示 + 双向互验实测。
- 下一关：前往 [L43 跨域组件逆向：`iframe` 嵌套 + `window.postMessage` 跨窗口通信实战](../L43_nested_iframe_postmessage_lab/README.md)！
