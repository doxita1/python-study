# A15 · 找不到硬编码密钥？App `SharedPreferences` + 动态 `/api/device/register` 初始化密钥链实战

> **适合谁**：翻遍 JADX 反编译代码都搜不到写死的 16 字节 AES 密钥，只看到 `prefs.getString("enc_seed", "")`，不知道密钥到底从哪来的同学！
> **核心技能**：学会用「**`getString` 反查 `putString` -> 定位前置 `/device/register` 接口 -> 在 Python 中先注册拿动态种子再派生密钥**」的完整有状态逆向链路！

---

## 1. 为什么现代 App 越来越少把 AES 密钥写死在代码里？

因为写死在 DEX 里的静态密钥一次曝光就全员失效，所以现代商业 App 普遍采用 **「两步动态密钥链」**：

```mermaid
sequenceDiagram
    autonumber
    participant App as Android App / Python 爬虫
    participant Prefs as SharedPreferences<br/>(app_sec_prefs.xml)
    participant API as 后端服务端

    App->>API: POST /api/device/register {app_version, abi}
    API-->>App: 下发动态 device_id + enc_seed
    App->>Prefs: putString("device_id", ...) & putString("enc_seed", ...)
    Note over App: 后续每次业务请求：<br/>aesKey = SHA256(deviceId + ":" + encSeed + ":" + pepper)[:16]<br/>sign = HMAC-SHA256(encSeed, deviceId|ts|page|sha256(cipher))
    App->>API: POST /api/v1/member/feed（携带 X-Device-Id + X-Device-Sign + AES 密文）
    API-->>App: HTTP 200 返回同一动态会话密钥加密的业务数据
```

---

## 2. 本关文件结构

- [DeviceSessionStore.java](DeviceSessionStore.java)：模拟 JADX 反编译出的 `SharedPreferences` 存取 + 动态密钥派生工具类
- [hook_sharedprefs.js](hook_sharedprefs.js)：严格只读观察型 Frida `SharedPreferencesImpl` Hook 脚本（观测 `getString` / `putString` 并自动脱敏长度预览，通过 `node --check` 语法校验）
- [mock_server_and_client.py](mock_server_and_client.py)：本地提供 `/api/device/register` 与 `/api/v1/member/feed`，验证跳过注册被拒 `HTTP 403`、篡改签名被拒 `HTTP 403`，以及先注册拿动态种子后连拉 3 页加密数据（`HTTP 200`，9 条记录）

---

## 3. 一键运行与预期输出

```powershell
# 1. 校验 Frida SharedPreferences 观察脚本语法
node --check 05_android_reverse/cases/A15_android_sharedprefs_and_device_token_lab/hook_sharedprefs.js

# 2. 运行本关动态初始化密钥链实验
.\.venv\Scripts\python.exe 05_android_reverse/cases/A15_android_sharedprefs_and_device_token_lab/mock_server_and_client.py

# 3. 通过安卓总调度器运行本关
.\.venv\Scripts\python.exe 05_android_reverse/tools/run_all_android_cases.py --only A15
```

预期核心输出（摘要）：

```text
[A15 SharedPreferences & Dynamic /device/register Key Chain Lab] PASS
  1. Dynamic register: HTTP 200 | device_id_len=20 | derived_aes_key=16B
  2. Trap checks: skip register -> HTTP 403 (device_not_registered); tampered sign -> HTTP 403 (invalid_device_sign)
  3. Stateful encrypted crawl (3 pages): P1:200(3) | P2:200(3) | P3:200(3) | total_records=9
```

---

## 4. 上下关衔接与延伸阅读

- 上一关：[A14 · iOS Objective-C `VCSPUtil` 与 Frida RPC 实战](../A14_ios_frida_objc_rpc_and_swift_sign_lab/README.md)
- 下一关：[A16 · OkHttp `Content-Encoding: gzip` + Protobuf 二进制双向还原实战](../A16_android_okhttp_gzip_and_protobuf_wire_lab/README.md)
- 通用观察脚本：[09_sharedpreferences_and_sqlite_observer.js](../../toolkit/frida_scripts/09_sharedpreferences_and_sqlite_observer.js)
- 配套 AI 提示词：[17 · 安卓逆向 Unidbg、Xposed 与毕业交付提示词指南（模板 U4）](../../../03_prompts/17_安卓逆向Unidbg与Xposed与毕业交付提示词指南.md)
