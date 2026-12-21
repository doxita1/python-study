# A8 · App 抓包协议分诊 + Protobuf 二进制包体 & Android / iOS (`CCCrypt`) 双端互通实战

> **对应课程阶段**：安卓逆向第 2、16 讲（App 抓包配置与 Protobuf 协议分析）+ 6 讲 iOS 逆向课程（ObjC Runtime & `CommonCrypto`）
> **严格合规边界**：本案例仅用于授权调试与自有/教学接口的协议分诊与编解码学习，**绝不提供**针对任何商业 App 的证书绕过、DRM 破解、反外挂对抗或未授权数据抓取代码。

---

## 1. 抓包第一眼怎么分诊移动端响应？（JSON vs 二进制密文 vs Protobuf）

在 Charles / Reqable 中抓取授权测试 App 的接口时，观察 **Content-Type** 与 **Hex View（前 4 字节）** 就能在 10 秒内判断下一步路线：

| 抓包特征 | 典型协议形态 | 下一步推荐动作 |
| :--- | :--- | :--- |
| `application/json` 且字段明文可读 | 普通 REST API | 检查请求头签名参数（对应 `A1` / `A2`） |
| 文本为 Base64 且长度是 16 字节整数倍 | AES / SM4 分组加密 JSON | 用算法助手（`A3`）或 `cipher_trial.py` 定位模式与 Key/IV |
| `application/x-protobuf` 或 Hex 里夹杂明文 UTF-8 字段 | **未加密 Protobuf** | 按 `tag = (field_no << 3) \| wire_type` 直接解包 |
| 纯随机高熵二进制且长度是 `16 * k` 字节 | **AES-CBC 加密 Protobuf（本关 A8）** | 先定位对称加密 Key/IV，解密后再按 Protobuf Wire Format 解包 |

### 授权测试环境下的 Android 7+ 抓包配置须知

- Android 7.0（API 24）起，系统默认只信任**系统根证书区**而不再自动信任用户手动安装的代理证书；
- 合法调试自有 App 时，官方推荐在 `res/xml/network_security_config.xml` 的 `<debug-overrides>` 中显式配置 `<certificates src="user" />`，这是最规范、最稳妥的调试方式。

---

## 2. Android `Cipher` 与 iOS `CommonCrypto` (`CCCrypt`) 密码学对照表

很多商业 App 同时有安卓端和 iOS 端，后端用的是**同一套校验逻辑**——只要你在任一端确认了算法参数，Python 还原代码就能**两端通用**：

| 密码学要素 | Android (`javax.crypto.Cipher`) | iOS (`libcommonCrypto.dylib` `CCCrypt`) | Python (`pycryptodome`) |
| :--- | :--- | :--- | :--- |
| **加密算法** | `"AES/CBC/PKCS5Padding"` | `kCCAlgorithmAES128` (`0`) | `AES.new(key, AES.MODE_CBC, iv=iv)` |
| **分组填充** | `PKCS5Padding`（AES 16B 下等价 PKCS7） | `kCCOptionPKCS7Padding` (`1`) | `Crypto.Util.Padding.pad(raw, 16)` |
| **加/解密方向** | `Cipher.ENCRYPT_MODE` / `DECRYPT_MODE` | `kCCEncrypt` (`0`) / `kCCDecrypt` (`1`) | `.encrypt()` / `.decrypt()` |
| **Frida 只读观察点** | `javax.crypto.Cipher.doFinal` | `libcommonCrypto.dylib!CCCrypt`（见 [`ios_cccrypt_observer.js`](./ios_cccrypt_observer.js)） | 统一对齐 `bytes` 字节流 |

---

## 3. 本案例文件清单

- [`ios_cccrypt_observer.js`](./ios_cccrypt_observer.js)：严格只读观察型 Frida iOS 脚本（观测 `CCCrypt` 与 `NSURLSession` 参数及 `hexdump`，已通过 `node --check`）。
- [`mock_server_and_client.py`](./mock_server_and_client.py)：纯 Python 零依赖 Protobuf Wire 编解码 + AES-128-CBC + HMAC-SHA256 本地双端服务端与客户端，验证 Android/iOS 密文 100% 逐字节等价、无签名/损坏密文 `403` 拦截及双端 `200` 完整解包。

---

## 4. 一键运行验证（Windows PowerShell）

```powershell
# 1. 校验 Frida iOS 观察脚本语法
node --check 05_android_reverse/cases/A8_app_capture_tls_and_ios_bridge_lab/ios_cccrypt_observer.js

# 2. 运行 A8 完整本地验证（Protobuf + Android/iOS AES-CBC 双端互通）
.\.venv\Scripts\python.exe 05_android_reverse/cases/A8_app_capture_tls_and_ios_bridge_lab/mock_server_and_client.py

# 3. 通过安卓统一回归运行器验证
.\.venv\Scripts\python.exe 05_android_reverse/tools/run_all_android_cases.py --only A8
```

---

## 5. 延伸阅读与上下游衔接

- 配套课程全景：[01 · 30 讲安卓与 6 讲 iOS 课程全景与资料索引](../../docs/01_30讲安卓与6讲iOS课程全景与资料索引.md)
- 配套 Frida 模板：[toolkit/frida_scripts/06_ios_objc_hook_template.js](../../toolkit/frida_scripts/06_ios_objc_hook_template.js)
- AI 提示词：[14 · 安卓逆向专项 AI 提示词库（模板 12）](../../../03_prompts/14_安卓逆向专项AI提示词库.md)
- 交互式闯关场：[challenges/README.md（AC01–AC05 安卓高频排雷闯关）](../../challenges/README.md)
- 上一关：[A7 · Xposed / LSPosed 持久化 RPC + 商业交单闭环](../A7_xposed_lsposed_rpc_and_e2e_delivery_lab/README.md)
