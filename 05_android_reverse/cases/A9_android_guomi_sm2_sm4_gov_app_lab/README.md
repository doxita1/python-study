# A9 · 政务/民生 App 高频：Java 双国密（`SM3` + `SM2 04/C1C3C2` + `SM4-CBC`）实战

> **适合谁**：对接国内政务、社保、医保、水电燃气或银行类 Android App，一打开 JADX 就看到 BouncyCastle 的 `SM3Digest`、`SM2Engine`、`SM4/CBC/PKCS7Padding`，用 Python `gmssl` 死活解不开或服务端报密钥错误的同学！
> **核心技能**：一口气排清 Java 国密与 Python `gmssl` 对接的 **3 大头号深坑**：`04` 未压缩公钥/密文前缀、`C1C3C2 (mode=1)` vs `C1C2C3 (mode=0)` 顺序冲突，以及 `Base64.NO_WRAP` 换行符问题！

---

## 1. Java 国密（BouncyCastle）与 Python `gmssl` 的 3 大核心差异

| 坑点 | Java Android (BouncyCastle / Hutool) 默认 | Python `gmssl` 默认要求 | 正确对齐方法 |
| :--- | :--- | :--- | :--- |
| **1. 公钥 `04` 前缀** | **130 位 Hex**（`"04" + X + Y`） | **128 位 Hex**（不要 `"04"`！） | Python 侧切掉前 2 字符：`pub_hex[2:]` |
| **2. 密文 `04` 前缀** | 密文开头多带 1 字节 `0x04` | `gmssl.encrypt()` **不带 `0x04`** | 发给 Java 服务端前拼 `b"\x04" + ct`；收服务端密文先 `raw[1:]` |
| **3. `C1C3C2` vs `C1C2C3`** | 现行国密标准用 **`Mode.C1C3C2`** | `gmssl` 默认 **`mode=0` (`C1C2C3`)**！ | 初始化**必须显式传 `mode=1`**（`C1C3C2`）！ |

---

## 2. 本关文件结构

- [GuomiAppCrypto.java](GuomiAppCrypto.java)：模拟 JADX 反编译出的典型政务 App 双国密工具类（`SM3` 签名 + `SM2 C1C3C2` 包裹随机 16B `SM4` 会话密钥 + `SM4-CBC` `Base64.NO_WRAP`）
- [hook_guomi_java.js](hook_guomi_java.js)：严格只读观察型 Frida 国密 Hook 脚本（观测 `SM2Engine$Mode`、公钥 `04` 前缀与 `SM4` Cipher，通过 `node --check` 语法校验）
- [mock_server_and_client.py](mock_server_and_client.py)：本地提供 `/api/gov/pubkey` 与 `/api/gov/records`，现场验证 `C1C2C3` 报错 `HTTP 403`、`Base64.DEFAULT` 换行报错 `HTTP 400`、错 `SM3` 报错 `HTTP 403`，并用 `gmssl` 双向加解密拉通 2 页政务数据（`HTTP 200`，6 条记录）

---

## 3. 一键运行与预期输出

```powershell
# 1. 校验 Frida 国密观察脚本语法
node --check 05_android_reverse/cases/A9_android_guomi_sm2_sm4_gov_app_lab/hook_guomi_java.js

# 2. 运行本关双国密混合加解密攻防实验
.\.venv\Scripts\python.exe 05_android_reverse/cases/A9_android_guomi_sm2_sm4_gov_app_lab/mock_server_and_client.py

# 3. 通过安卓总调度器运行本关
.\.venv\Scripts\python.exe 05_android_reverse/tools/run_all_android_cases.py --only A9
```

预期核心输出（摘要）：

```text
[A9 Android Guomi SM3 + SM2 (04/C1C3C2) + SM4-CBC Lab] PASS
  1. Server SM2 pubkey fetched: len=130 (Java 04-prefixed -> stripped to 128 hex for gmssl)
  2. Trap checks: C1C2C3 mode=0 -> HTTP 403 (invalid_sm2_c1c3c2_key); Base64.DEFAULT -> HTTP 400 (base64_contains_newline); bad SM3 -> HTTP 403
  3. Page 1 encrypted round-trip: HTTP 200 | records=3 | first='政务 App 双国密 SM2+SM4 混合链路公告'
  4. Page 2 encrypted round-trip: HTTP 200 | records=3 | first='民生缴费接口国密改造验收通告'
```

---

## 4. 上下关衔接与延伸阅读

- 上一关：[A8 · App 协议抓包与 iOS CommonCrypto 对照实战](../A8_app_capture_tls_and_ios_bridge_lab/README.md)
- 下一关：[A10 · `assets/*.der` 二进制 X.509 公钥与 Java RSA `encryptLong` 分段加密](../A10_android_rsa_encrypt_long_and_keystore_lab/README.md)
- 跨语言差异诊断器：[java_byte_diff.py](../../toolkit/java_byte_diff.py)
- 配套纠错挑战：[AC10 · 国密 SM2 C1C3C2 与 04 前缀排坑](../../challenges/README.md)
- 配套 AI 多轮实战案例：[16 · 安卓逆向分场景 AI 多轮实战案例集（案例 3）](../../../03_prompts/16_安卓逆向分场景AI多轮实战案例集.md)
