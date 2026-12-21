# L8 实战案例：政企高频国密 SM3 + SM2 (`04`+`C1C3C2`) + SM4-CBC 全链路实战

> **难度**：★★★★☆（政务 / 医保 / 农机补贴 / 公共资源平台招牌架构！）  
> **运行环境**：100% 本地自闭环靶场（Python `gmssl` + Node `sm-crypto` 双向互通 + 混合架构实战）  
> **核心技能**：辨认国密三件套 -> 避开 `04` 前缀与 `C1C3C2`/`C1C2C3` 头号大坑 -> 数字信封（SM2 传 SM4 密钥）-> 纯 Python 与 Node 混合选型  
> **上一关**：[L7 两步动态公钥 + RSA `encryptLong` 实战](../L7_rsa_long_and_hybrid_lab/README.md) ｜ **双语基础模板**：[05_guomi_sm2_sm3_sm4.py](../../algorithms/05_guomi_sm2_sm3_sm4.py)

---

## 1. 30 秒速懂：国密三件套 vs 国际三件套

接政务、医保、国企单时，经常看到 SM2 / SM3 / SM4，其实它们和国际算法是一一对应的“亲兄弟”：

| 国密算法 | 对应国际算法 | 一眼认出特征（魔数 / 长度） | 本案例用途 |
| :--- | :--- | :--- | :--- |
| **SM3** | SHA-256 | 输出 **64 位 Hex**；源码常见初始魔数 `0x7380166f` | `X-Sm3-Sign` 请求防篡改签名 |
| **SM4** | AES-128 | 密钥与 IV 固定 **16 字节**，密文长度是 16 字节整数倍 | `encData` 请求加密 + `encResp` 响应解密 |
| **SM2** | RSA / ECC | 公钥 **130 位 Hex**（`04` 开头）；密文比明文多 **96~97 字节** | `encKey` 加密一次性 SM4 会话密钥 |

### 为什么要搞“SM2 + SM4 数字信封”混合加密？

```mermaid
flowchart LR
    K["客户端现造一次性<br/>16B SM4 Key + IV"] --> E1["用服务端 SM2 公钥加密<br/>(04 + C1C3C2) -> encKey"]
    D["业务查询 JSON"] --> E2["用一次性 SM4-CBC 加密<br/>-> encData"]
    E1 --> S["拼接 {encData, encKey}<br/>计算 X-Sm3-Sign"]
    E2 --> S
    S --> SRV["政务服务端<br/>验SM3 -> SM2解Key -> SM4解请求"]
    SRV --> RESP["用同一把 SM4 Key 加密响应<br/>返回 encResp"]
```

- **原因很简单**：SM2 非对称加密慢、不适合加密大段业务 JSON；SM4 对称加密极快，但密钥不能明文传输——于是每次请求随机造一把 SM4 临时钥匙，用 SM2 把钥匙锁进信封 `encKey`，再用这把钥匙高速加解密整包业务数据！

---

## 2. 国密逆向 #1 踩坑王：`04` 前缀与 `C1C3C2` vs `C1C2C3`

95% 的新手在用 Python `gmssl` 对接前端 `sm-crypto`（或 Java BouncyCastle 后端）时都会卡死在以下 3 个坑：

| 踩坑序号 | 坑点说明 | 正确处理办法（本案例已封装好！） |
| :---: | :--- | :--- |
| **坑 1** | **`cipherMode` 顺序搞反**：国标新规范是 **`C1C3C2` (`mode=1`)**，老系统才是 `C1C2C3` (`mode=0`) | `gmssl`: `sm2.CryptSM2(..., mode=1)`<br/>`sm-crypto`: `sm2.doEncrypt(msg, pub, 1)` |
| **坑 2** | **`04` 未压缩点前缀打架**：`sm-crypto` 公钥常带 `04`（130 位 Hex），Java 后端常要求密文也带 `04`；而 `gmssl` 内部**既不带公钥 `04`，也不带密文 `04`** | 调 `gmssl` 前统一 `strip_04(...)`；发给 Java 后端前统一 `ensure_04(...)`！ |
| **坑 3** | **`sm-crypto` SM4 密钥格式**：要求传 **32 位十六进制 Hex 字符串**（表示 16 字节），直接传 `"1234567890abcdef"` 会直接报错或算错 | 务必先 `Buffer.from(asciiKey, "utf8").toString("hex")` 转为 32 位 Hex！ |

### 商业接单工程建议：纯 Python `gmssl` vs Python+Node 混合架构

- **标准国密接口**：直接用纯 Python [`guomi_crypto.py`](./guomi_crypto.py)，速度最快、零进程开销；
- **魔改国密 / 非标 SM2 签名（带自定义 UserID 或魔改 Z 值）**：直接采用本案例第 2 页演示的 **Python HTTP + `NodeRunner` 调用 `sm-crypto` / 抠出的前端 Webpack 国密模块**，省去 2 天踩 `gmssl` 边缘兼容坑！

---

## 3. 运行方式与预期输出

在仓库根目录执行：

```powershell
# 1) 独立运行 Node.js (sm-crypto) 国密三件套自测
node 02_js_reverse/cases/L8_guomi_sm2_sm4_gov_lab/guomi_crypto.js

# 2) 独立运行 Python (gmssl) 国密三件套自测
.venv\Scripts\python.exe 02_js_reverse/cases/L8_guomi_sm2_sm4_gov_lab/guomi_crypto.py

# 3) 启动政企国密靶场（SM3/SM4一致校验 + SM2双向互通 + 篡改拦403 + 纯Python与Node混合各抓一页！）
.venv\Scripts\python.exe 02_js_reverse/cases/L8_guomi_sm2_sm4_gov_lab/mock_server_and_client.py
```

**预期输出示例**：

```text
[L8 政企国密 SM3+SM2+SM4 混合信封靶场] 全链路验证 PASS
  跨语言校验 : SM3 & SM4-CBC 逐字节一致 PASS | SM2(04+C1C3C2) 双向互通解密 PASS
  防篡改测试 : 篡改 X-Sm3-Sign -> HTTP 403 (sm3 sign mismatch)
  双架构采集 : 纯Python gmssl(p1)->HTTP 200 | Python+Node sm-crypto(p2)->HTTP 200
  加密响应体 : encResp=8f4c... (SM4-CBC 密文 len=...)
  解密记录数 : 2 页共 6 条（总计 6 条公示记录），代表样本:
    1. [GOV-SM-2026-001] 履带式谷物联合收割机购置补贴 | 绵阳 | 补贴 24800 元
    2. [GOV-SM-2026-004] 高速插秧机公开公示补贴项目 | 南充 | 补贴 15200 元
```

---

## 4. 本关文件说明

- [`guomi_crypto.js`](./guomi_crypto.js)：Node.js (`sm-crypto`) 政企 SM3/SM2/SM4 信封加解密实现。
- [`guomi_crypto.py`](./guomi_crypto.py)：Python (`gmssl`) 100% 互通实现（封装 `ensure_04` / `strip_04` 防坑工具）。
- [`mock_server_and_client.py`](./mock_server_and_client.py)：本地政企靶场 + 跨语言双向互通验证 + 双架构端到端采集演示。
- 下一关：前往 [L9 OB 混淆 + 控制流平坦化多 Pass Babel AST 反混淆实战](../L9_ob_ast_deobfuscation_lab/README.md)！
