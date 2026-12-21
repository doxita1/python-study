# A3 · Java `AES-CBC` 双向加解密与 Frida「算法助手」开发实战（对应课程第 15 讲）

> **适合谁**：遇到类名、方法名全被混淆成 `a.b.c()` 的商业 App，不想一行行翻 500 个类，想学会写一套通用的 **Frida 算法助手** 直接在底层 `Cipher` 守株待兔，同时彻底排掉 `Base64.NO_WRAP` 换行坑的同学！
> **核心技能**：掌握 `SecretKeySpec` / `IvParameterSpec` / `Cipher.doFinal` 通用算法观测思路、对齐 Java `"AES/CBC/PKCS5Padding"` 与 Python `PKCS7`，并排掉 Android `Base64.DEFAULT` 换行符深坑。

---

## 1. 什么是「算法助手」？为什么 10 秒能破混淆？

不管 App 业务代码怎么混淆（比如 `CryptoHelper` 被改名叫 `x0.a`），**只要它调用的是 Android/JDK 标准加密库**，就一定绕不开下面 4 个系统类：

1. `javax.crypto.spec.SecretKeySpec.$init` -> **直接暴露 AES/HMAC 原始密钥**
2. `javax.crypto.spec.IvParameterSpec.$init` -> **直接暴露 16 字节 IV**
3. `javax.crypto.Cipher.init` -> **暴露加密还是解密、具体模式（如 `AES/CBC/PKCS5Padding`）**
4. `javax.crypto.Cipher.doFinal` -> **直接暴露明文与密文 + 打印 Java 调用栈反查混淆后的业务类！**

### 两个新手必记的 Android AES 细节

- **细节 ①**：Java 里的 `"AES/CBC/PKCS5Padding"` 在 Python `pycryptodome` 里就是 **`pad(data, 16, style="pkcs7")`**（Java 只是沿用了历史命名）。
- **细节 ②**：Android `Base64.encodeToString(raw, Base64.DEFAULT)` 会每 76 个字符插入一个 `\n`！发 HTTP 请求或算 HMAC 时必须用 **`Base64.NO_WRAP`**（对应 Python 的 `base64.b64encode`，绝不能用 `base64.encodebytes`）。

---

## 2. 本关文件结构

- [CryptoHelper.java](CryptoHelper.java)：模拟 JADX 反编译出的 Android `AES/CBC/PKCS5Padding` + `Base64.NO_WRAP` 双向加解密工具类
- [algo_helper_hook.js](algo_helper_hook.js)：严格只读观察型 Frida「算法助手」模板（观测 `SecretKeySpec`、`IvParameterSpec`、`Cipher.init`、`Cipher.doFinal` + 调用栈，通过 `node --check` 语法校验）
- [mock_server_and_client.py](mock_server_and_client.py)：本地 AES-128-CBC 双向密文服务端 + Python 客户端，现场验证带 `\n` 的 `Base64.DEFAULT` 触发 `HTTP 400`、错密钥触发 `HTTP 403`，以及 `Base64.NO_WRAP` 双向加解密连拉 2 页 `HTTP 200`

---

## 3. 一键运行与预期输出

```powershell
# 1. 校验 Frida 算法助手脚本语法
node --check 05_android_reverse/cases/A3_java_aes_cbc_response_and_algo_helper_lab/algo_helper_hook.js

# 2. 运行本关完整本地加解密攻防实验
.\.venv\Scripts\python.exe 05_android_reverse/cases/A3_java_aes_cbc_response_and_algo_helper_lab/mock_server_and_client.py

# 3. 通过安卓总调度器运行本关
.\.venv\Scripts\python.exe 05_android_reverse/tools/run_all_android_cases.py --only A3
```

预期核心输出（摘要）：

```text
[A3 Java AES-CBC + Algo Helper & Base64.NO_WRAP Lab] PASS
  1. Trap 1 (Base64.DEFAULT newline): HTTP 400 (base64_contains_newline)
  2. Trap 2 (wrong AES key): HTTP 403 (decrypt_failed)
  3. Page 1 encrypted round-trip: HTTP 200 | items=3 | first='Frida 算法助手 Hook Cipher 全记录'
  4. Page 2 encrypted round-trip: HTTP 200 | items=3 | first='SecretKeySpec 动态抓取 Key 实战'
```

---

## 4. 上下关衔接与延伸阅读

- 上一关：[A2 · OkHttp3 拦截器 HMAC-SHA256 与 Frida 观测实战](../A2_java_hmac_okhttp_interceptor_lab/README.md)
- 下一关：[A4 · Frida RPC 主动调用与本地 HTTP 桥接实战](../A4_frida_rpc_active_invoke_lab/README.md)
- 配套排错挑战：[AC02 · Android Base64.NO_WRAP 换行陷阱](../../challenges/README.md)
- 配套 AI 提示词：[14 · 安卓逆向专项 AI 提示词库（模板 5）](../../../03_prompts/14_安卓逆向专项AI提示词库.md)
