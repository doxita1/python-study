# A2 · OkHttp3 拦截器 `HMAC-SHA256` 签名与 Frida 观测实战（对应课程第 10–14 讲）

> **适合谁**：抓包看到请求头里自动冒出 `X-Device-Ts`、`X-Body-Md5`、`X-App-Sign`，但业务代码里到处找不到在哪里加的，想掌握 **OkHttp3 `Interceptor` 定位 + 只读 Frida Hook 观测** 的同学。
> **核心技能**：理解安卓 80% 商业 App 通用的 `OkHttp3 Interceptor` 架构、学会用只读 Frida 脚本观测方法入参和 Java 调用栈，并用 Python 100% 还原带正文摘要的 `HMAC-SHA256` 签名。

---

## 1. 为什么真机上抓包能看到 `X-App-Sign`，业务代码里却找不到？

在安卓开发里，绝大多数网络请求都走 **OkHttp3**，开发者不会在每个接口里手动拼签名，而是写一个全局 **`Interceptor`（拦截器）** 挂在 `OkHttpClient.Builder().addInterceptor(new AuthInterceptor())` 上：

```text
业务层发起 POST /api/v2/orders/search
   │
   ▼
AuthInterceptor.intercept(chain)   <-- JADX 全局搜 "X-App-Sign" 或 "implements Interceptor" 秒定位！
   ├─ 1. 提取 Query 参数并按 Key 升序规范化（city=shanghai&sort=sales）
   ├─ 2. 计算请求体 MD5 -> X-Body-Md5
   ├─ 3. 计算 HMAC-SHA256(METHOD\nPATH\nQUERY\nTS\nBODY_MD5) -> X-App-Sign
   └─ 4. 自动写入 Header 发往服务端
```

---

## 2. 本关文件结构

- [AuthInterceptor.java](AuthInterceptor.java)：模拟 JADX 反编译出的标准 `OkHttp3` 签名拦截器源码
- [hook_okhttp_hmac.js](hook_okhttp_hmac.js)：严格只读观察型 Frida Java Hook 脚本（观测 `AuthInterceptor.computeSign` 与兜底 `javax.crypto.Mac.doFinal`，附带调用栈打印，通过 `node --check` 语法校验）
- [mock_server_and_client.py](mock_server_and_client.py)：本地随机端口服务端 + Python 还原客户端，依次验证无签名/篡改时间戳/篡改请求体返回 `HTTP 403`，正确签名连拉 2 页返回 `HTTP 200`

---

## 3. 一键运行与预期输出

```powershell
# 1. 校验 Frida JS 脚本语法
node --check 05_android_reverse/cases/A2_java_hmac_okhttp_interceptor_lab/hook_okhttp_hmac.js

# 2. 运行本关完整本地攻防实验
.\.venv\Scripts\python.exe 05_android_reverse/cases/A2_java_hmac_okhttp_interceptor_lab/mock_server_and_client.py

# 3. 通过安卓总调度器运行本关
.\.venv\Scripts\python.exe 05_android_reverse/tools/run_all_android_cases.py --only A2
```

预期核心输出（摘要）：

```text
[A2 OkHttp3 Interceptor HMAC-SHA256 Lab] PASS
  1. Unsigned check: HTTP 403 (missing_auth_headers)
  2. Tamper checks: altered ts -> HTTP 403 (invalid_hmac_sign); altered body -> HTTP 403 (invalid_body_md5_or_sign)
  3. Page 1 signed: HTTP 200 | orders=3 | first='OkHttp3 统一拦截器抓包实战'
  4. Page 2 signed: HTTP 200 | orders=3 | first='Query 字典序规范化对齐实战'
```

---

## 4. 上下关衔接与延伸阅读

- 上一关：[A1 · APK 静态体检与 JADX 静态还原](../A1_apk_triage_and_jadx_static_lab/README.md)
- 下一关：[A3 · AES-CBC 双向加解密与算法助手开发实战](../A3_java_aes_cbc_response_and_algo_helper_lab/README.md)
- 零基础阶梯教程：[02 · 小白零基础安卓逆向入门到实战阶梯教程](../../docs/02_小白零基础安卓逆向入门到实战阶梯教程.md)
- 配套 AI 提示词：[14 · 安卓逆向专项 AI 提示词库（模板 4 & 模板 6）](../../../03_prompts/14_安卓逆向专项AI提示词库.md)
