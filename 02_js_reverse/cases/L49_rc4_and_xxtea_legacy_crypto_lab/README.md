# L49 实战案例：非标轻量密码（`RC4` 流加密 & `XXTEA 0x9E3779B9` 分组加密双向还原）

> **难度**：★★★★☆（老旧站点 / H5 / 私有 SDK 高频非标算法识别与移植关）  
> **运行模式**：100% 本地自闭环（零第三方密码库依赖，纯 Python & Node 100% 逐字节互通）  
> **核心技能**：3 秒在 F12 Sources 源码中一眼认出 `RC4` 与 `XXTEA` 特征指纹 -> 攻克 Python 移植 `XXTEA` 时的 32 位无符号掩码陷阱 -> 实现跨语言双向互解  
> **前置阅读**：[非标算法与企业协议专题（RC4 / XXTEA / gRPC-Web / NDJSON）](../../docs/14_非标算法与企业协议专题_RC4与XXTEA与gRPC-Web与NDJSON.md) · [互动闯关 `challenge_23_xxtea_delta_and_u32.py`](../../challenges/README.md)

---

## 1. 如何在 F12 源码里 3 秒一眼认出 `RC4` 与 `XXTEA`？

当目标网站既没引入 `CryptoJS`，也没用 `crypto.subtle`，而是自己内联了 40 行神秘位运算函数时，先扫这 **2 组铁证指纹**：

| 非标算法 | 源码 3 秒铁证指纹 | 加密 / 解密特点 | Python 移植头号坑 |
| --- | --- | --- | --- |
| **`RC4`（流密码）** | 出现 **256 长度数组 `S[]`** + 两个 `for (i = 0; i < 256; i++)` 循环 + `S[i]` 与 `S[j]` 交换 + 末尾 `data[idx] ^ S[(S[i]+S[j]) & 255]` | **加密和解密完全是同一个函数**（对称异或流） | 混淆站常在 `KSA` 里改初始偏移或密钥拼接，先用明文 `"123456"` 测标准 RC4 基准！ |
| **`XXTEA`（微型分组）** | 一眼看到黄金分割魔数 **`0x9E3779B9`**（十进制 **`2654435769`** 或负数 `-1640531527`）+ 轮数公式 **`6 + Math.floor(52 / n)`** + `((z >>> 5 ^ y << 2) + (y >>> 3 ^ z << 4))` | 小端序 32 位整型数组打包，通常尾部追加原始字节长度 `includeLength=true` | **Python 整数无上限！** 每次 `<<` / `+` / `-` 必须显式 `& 0xFFFFFFFF`（对齐 JS 的 `>>> 0`） |

---

## 2. 一键运行与预期输出

在仓库根目录执行：

```powershell
# 1) 独立运行 Node 版 RC4 + XXTEA 自测
node 02_js_reverse/cases/L49_rc4_and_xxtea_legacy_crypto_lab/rc4_xxtea.js

# 2) 独立运行 Python 版 RC4 + XXTEA 自测
.venv\Scripts\python.exe 02_js_reverse/cases/L49_rc4_and_xxtea_legacy_crypto_lab/rc4_xxtea.py

# 3) 运行本地双通道互解靶场（Py加密->Node解密 RC4 + Node加密->Py解密 XXTEA）
.venv\Scripts\python.exe 02_js_reverse/cases/L49_rc4_and_xxtea_legacy_crypto_lab/mock_server_and_client.py
```

---

## 3. 本关文件说明与第 50 关黄金收官

- [`rc4_xxtea.js`](./rc4_xxtea.js)：纯 Node.js 标准 `RC4`（KSA+PRGA）与 `XXTEA`（`0x9E3779B9`）实现。
- [`rc4_xxtea.py`](./rc4_xxtea.py)：纯 Python 零依赖精确对等实现（每处 32 位运算严格 `& 0xFFFFFFFF`）。
- [`mock_server_and_client.py`](./mock_server_and_client.py)：本地双接口靶场，实证中文 UTF-8 跨语言逐字节一致与双向互解。
- **第 50 关黄金里程碑**：前往 [L50 第 50 关大满贯压轴综合实验室（多协议双通道 + `PersistentNodeWorker` + `crypto_identifier` + `diff_debugger` 全集成）](../L50_ultimate_polyglot_50th_milestone_lab/README.md)！
