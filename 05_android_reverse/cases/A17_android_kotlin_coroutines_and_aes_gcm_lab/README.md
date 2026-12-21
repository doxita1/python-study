# A17 · 2026 现代 Kotlin App：协程状态机 (`invokeSuspend`) + `AES/GCM/NoPadding` 实战

> **适合谁**：反编译 2026 年的新款 Android App，发现全是 Kotlin 写的，点开方法看到一堆 `ContinuationImpl`、`this.label`、`switch (i)` 和 `AES/GCM/NoPadding` 就头晕，或者明明密钥是对的却老报 `MAC check failed` / 哈希不匹配的同学！
> **核心技能**：30 秒看懂 JADX 反编译后的 **Kotlin 协程状态机**，同时彻底掌握 **Java `AES/GCM/NoPadding` 末尾 16 字节 AuthTag 切分** 与 **Kotlin Gson 自动省略 `null` 字段** 两大现代高频坑！

---

## 1. 30 秒看懂 JADX 里的 Kotlin 协程代码

Kotlin 里的 `suspend fun fetchPage()` 编译成字节码后，会被拆成按 `switch (this.label)` 分步执行的状态机：

- **`case 0:`（网络请求发出之前）**：这里就是你找**请求参数组装、Gson 序列化、签名与加密**的地方！
- **`case 1:`（网络请求返回之后）**：这里就是你找**响应密文解密与 JSON 解析**的地方！
- 看到 `Intrinsics.checkNotNullParameter(arg, "keyword")` 直接当注释看——它其实**帮你免费还原了被混淆后的原始参数名**！

### 两个 2026 Kotlin App 必记坑点

| 坑点 | Android Kotlin / Java 行为 | Python 常见写错方式 | 正确对齐写法 |
| :--- | :--- | :--- | :--- |
| **1. `AES/GCM/NoPadding` 末尾 Tag** | `cipher.doFinal()` 返回 `ciphertext \|\| tag(16B)` 拼在一起 | 直接整段交给 `decrypt_and_verify` | 解密先切 `ct, tag = raw[:-16], raw[-16:]`；加密拼 `ct + tag`，且别忘 `cipher.update(aad)`！ |
| **2. Kotlin Gson 省略 `null`** | `new Gson().toJson(obj)` 默认跳过所有 `null` 字段 | Python `json.dumps` 保留 `"remark":null` | 序列化前过滤 `{k: v for k, v in d.items() if v is not None}`！ |

---

## 2. 本关文件结构

- [KotlinRepoDecompiled.java](KotlinRepoDecompiled.java)：模拟 JADX 反编译出的 Kotlin 协程状态机（`switch (this.label)` + `Gson` + `AES/GCM/NoPadding` + `GCMParameterSpec(128, iv12)`）
- [hook_kotlin_gcm.js](hook_kotlin_gcm.js)：严格只读观察型 Frida 脚本（观测 `GCMParameterSpec`、`Cipher.updateAAD`、`Cipher.doFinal` 与 `Gson.toJson`，通过 `node --check` 语法校验）
- [mock_server_and_client.py](mock_server_and_client.py)：本地 `POST /api/v3/kotlin/products` 服务端，现场验证篡改尾部 AuthTag / AAD 被拒 `HTTP 403`、保留 `"remark":null` 被拒 `HTTP 403`，以及过滤 `null` + AES-256-GCM 双向拉通 2 页（`HTTP 200`，6 条记录）

---

## 3. 一键运行与预期输出

```powershell
# 1. 校验 Frida Kotlin GCM 观察脚本语法
node --check 05_android_reverse/cases/A17_android_kotlin_coroutines_and_aes_gcm_lab/hook_kotlin_gcm.js

# 2. 运行本关 Kotlin 协程 + AES-256-GCM 攻防实验
.\.venv\Scripts\python.exe 05_android_reverse/cases/A17_android_kotlin_coroutines_and_aes_gcm_lab/mock_server_and_client.py

# 3. 通过安卓总调度器运行本关
.\.venv\Scripts\python.exe 05_android_reverse/tools/run_all_android_cases.py --only A17
```

预期核心输出（摘要）：

```text
[A17 Kotlin Coroutines (invokeSuspend) & AES-256-GCM Lab] PASS
  1. GCM traps: tampered AuthTag -> HTTP 403 (gcm_aad_or_tag_invalid); altered AAD -> HTTP 403
  2. Kotlin Gson null trap: keeping '"remark":null' -> HTTP 403 (kotlin_json_hash_mismatch)
  3. Page 1 AES-256-GCM round-trip: HTTP 200 | items=3 | first='Kotlin 协程 invokeSuspend 状态机读解'
  4. Page 2 AES-256-GCM round-trip: HTTP 200 | items=3 | first='GCMParameterSpec 128-bit Tag 与 AAD 绑定'
```

---

## 4. 上下关衔接与延伸阅读

- 上一关：[A16 · OkHttp Gzip + Protobuf 二进制双向还原实战](../A16_android_okhttp_gzip_and_protobuf_wire_lab/README.md)
- 下一关：[A18 · Native SO `android_dlopen_ext` + C 层 RC4 + 小端 CRC32 封包实战](../A18_android_jni_dynamic_so_rc4_and_crc32_lab/README.md)
- 通用观察脚本：[10_webview_and_gson_json_observer.js](../../toolkit/frida_scripts/10_webview_and_gson_json_observer.js)
- 配套纠错挑战：[AC11 · AES-GCM 尾部 Tag 与 AAD 排坑 & AC14 · Kotlin Gson `null` 过滤排坑](../../challenges/README.md)
- 配套 AI 提示词：[17 · 安卓逆向 Unidbg、Xposed 与毕业交付提示词指南（模板 U3）](../../../03_prompts/17_安卓逆向Unidbg与Xposed与毕业交付提示词指南.md)
