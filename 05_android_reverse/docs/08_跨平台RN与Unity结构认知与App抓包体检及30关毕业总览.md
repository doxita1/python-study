# 跨平台 RN/Unity 结构认知、App 抓包体检与 30 关毕业总览

> 恭喜来到 **`05_android_reverse/` 30 关全栈大满贯（`A1`–`A30`，与 30 讲课程 1:1 呼应）+ 25 道排错挑战（`AC01`–`AC25`）+ 8 关离线仿真工作台 + 8 大纯 Python 工具** 的毕业收官手册！
> 本文涵盖三大部分：用 [`../toolkit/mobile_capture_triage.py`](../toolkit/mobile_capture_triage.py) **10 秒搞定 Charles/Reqable 抓包体检与设备标识全脱敏**、升级版 **8 关仿真工作台 Drills 7–8 实操指引**，以及 **React Native / Unity IL2CPP 认知（严守合规）/ OkHttp 弹性续签 / 多 App 插件化 SDK** 四大收官专题（对照 [`A27`](../cases/A27_android_react_native_hermes_and_jsbundle_lab/README.md)–[`A30`](../cases/A30_android_30th_mastery_polyglot_sdk_capstone_lab/README.md)）。

---

## 第一部分：用 `mobile_capture_triage.py` 10 秒完成 App 抓包体检与脱敏

手机抓完 Charles / Reqable 包准备喂给 AI 前，小白最容易犯两个错：① 把几十条图片、埋点、统计请求全糊进对话框，浪费上下文；② 忘了删请求头里的真实 **`IMEI`、`OAID`、`IDFA`、`Android-Id`、`Cookie`、`Authorization`、`X-Device-Token`** 造成隐私/账号泄露！

现在直接交给 [`../toolkit/mobile_capture_triage.py`](../toolkit/mobile_capture_triage.py) 一键自动化体检、过滤与全脱敏：

```powershell
# 1. 运行内置自测（校验 cURL + 8 条 Charles/Reqable HAR 自动过滤与 0 凭证泄露）
.venv\Scripts\python.exe 05_android_reverse\toolkit\mobile_capture_triage.py --self-test

# 2. 直接体检 Charles / Reqable 导出的 .har 文件，一键生成脱敏后的 AI 交接卡
.venv\Scripts\python.exe 05_android_reverse\toolkit\mobile_capture_triage.py --har app_session.har

# 3. 体检单条 Copy as cURL 或文本请求，附加 --json 供自动化脚本消费
.venv\Scripts\python.exe 05_android_reverse\toolkit\mobile_capture_triage.py --file req_sample.txt --json
```

- **4 项自动化能力**：
  1. **秒辨客户端技术栈**：根据 `User-Agent` 与请求头自动标注 `okhttp/4.x`、`Dalvik/`、`CFNetwork/`/`Darwin`（iOS）、`Dart/`（Flutter）、`ReactNative`；
  2. **自动滤噪与协议标红**：自动剔除图片/静态 CDN 噪音，标出 `application/x-protobuf`、`application/grpc-web`、`Content-Encoding: gzip` 及动态签名头（`X-App-Sign` / `X-Device-Sign` / `X-Sm3-Sign` / `X-Grpc-App-Sign`）；
  3. **100% 强制脱敏**：自动将 `Cookie` / `Set-Cookie` / `Authorization` / `Token` / `X-Device-Token` / `IMEI` / `OAID` / `Android-Id` / `IDFA` / `password` 全部遮蔽；
  4. **一键生成 AI 交接卡**：直接输出对应本仓库 `cases/A*` 案例与 [`../../03_prompts/19_安卓与iOS全栈30关毕业提示词总典_抓包体检与跨平台与SDK.md`](../../03_prompts/19_安卓与iOS全栈30关毕业提示词总典_抓包体检与跨平台与SDK.md) **模板 G1** 的衔接指令！

---

## 第二部分：8 关离线安卓仿真工作台新增 Drills 7–8 实操指引

[`../playground/android_sim_server.py`](../playground/android_sim_server.py)（100% 离线、0 外网 CDN，浏览器打开 `http://127.0.0.1:8766`）现已从 6 关升级至 **8 关完整交互仿真**（Drills 1–6 详见 [`07_离线安卓逆向仿真工作台...`](./07_离线安卓逆向仿真工作台与Flutter_gRPC_MultiDex_Swift专题.md)）：

| 新增关卡 | 交互主题 | 本地仿真接口 | 零真机核心体验 | 配套实战 |
| :---: | :--- | :--- | :--- | :--- |
| **Drill 7** | **Flutter `jsonEncode` + Mobile gRPC 5 字节帧头** | `/api/drill7/flutter-grpc` | 对比 Python `\uXXXX` 转义 (`403`) vs Dart 紧凑 UTF-8 JSON (`200`)，并交互式拆解 `[flags(1B) + len(4B >I)]` gRPC 帧头 | [`A21`](../cases/A21_android_flutter_dart_and_native_http_lab/README.md) · [`A22`](../cases/A22_android_grpc_and_http2_mobile_api_lab/README.md) |
| **Drill 8** | **iOS Swift `CryptoKit` `SealedBox.combined` 切片台** | `/api/drill8/swift-keychain` | 交互式演示 `nonce(12B) \|\| ct \|\| tag(16B)` 字节切片与 AuthTag 校验（错切片/改 Tag 立即 `403`，正确切片 `200`） | [`A26`](../cases/A26_ios_swift_crypto_and_ecdh_keychain_lab/README.md) · `AC19` |

```powershell
# 一键自检全部 8/8 关仿真工作台（含 0 外部 CDN 校验）
.venv\Scripts\python.exe 05_android_reverse\playground\android_sim_server.py --self-test
```

---

## 第三部分：4 大收官实战专题精讲（对照 `A27`–`A30` & `AC21`–`AC25`）

### 专题 1：React Native (`index.android.bundle` / Hermes 魔数 `c6 1f bc 03`) 双签还原（[`A27`](../cases/A27_android_react_native_hermes_and_jsbundle_lab/README.md) & `AC21`）

用 [`../toolkit/apk_inspector.py`](../toolkit/apk_inspector.py) 看到 `libreactnativejni.so` 与 `assets/index.android.bundle` 时，即可确认目标是 **React Native 跨平台 App**：
- **明文 Bundle vs Hermes 字节码（HBC）秒辨**：查看 `assets/index.android.bundle` 前 8 字节——如果开头是 `var __BUNDLE_START_TIME__` 说明是可读/压缩 JS；如果前 4 字节是 **`c6 1f bc 03`**（完整 8 字节魔数 `c6 1f bc 03 c1 03 19 1f`），则说明已编译为 **Hermes 二进制字节码**（配合 `libhermes.so` 执行）。
- **跨端双签链路**：RN App 往往先在 JS 层用 `encodeURIComponent` 拼参数算 Layer 1 签名，再通过 `@ReactMethod` 桥接调用 Java NativeModule（`RnSignModule`）叠算 Layer 2！
- **⚠️ 编码排坑（对应 `AC21`）**：JS `encodeURIComponent("手机 Pro")` 把空格编成 **`%20`**，而 Python `urllib.parse.urlencode` 默认把空格编成 **`+`** —— 在 Python 必须传 **`quote_via=urllib.parse.quote`** 才能 100% 对齐！

---

### 专题 2：Unity IL2CPP (`global-metadata.dat` 魔数 `0xFAB11BAF`) 结构认知与合规红线（[`A28`](../cases/A28_android_unity_il2cpp_metadata_study_lab/README.md)）

> **⛔ 绝对合规红线警示**：本专题**严格限定于 APK 二进制结构识别与合法公开接口（如公开榜单/公告数据）协议教学**！**严禁用于任何游戏外挂、内存篡改、跳过内购、商业反外挂对抗或 DRM 破解！**

当 `apk_inspector.py` 检出 `lib/arm64-v8a/libil2cpp.so` 且存在 `assets/bin/Data/Managed/Metadata/global-metadata.dat` 时，表明该 App 采用 Unity IL2CPP 编译架构。标准 `global-metadata.dat` 头部前 8 字节包含固定小端魔数 **`0xFAB11BAF`** 与版本号：

```python
import struct

def parse_il2cpp_metadata_header(header_bytes: bytes) -> tuple[int, int]:
    """只读校验 Unity global-metadata.dat 魔数 (0xFAB11BAF) 与版本号"""
    if len(header_bytes) < 8:
        raise ValueError("Metadata header too short")
    sanity, version = struct.unpack("<II", header_bytes[:8])
    if sanity != 0xFAB11BAF:
        raise ValueError(f"Unexpected metadata magic: 0x{sanity:08X}")
    return sanity, version
```

商业接单中遇到商业手游反外挂保护或付费 DRM 内容时，**立即亮红灯止损**；仅在甲方合法授权的公开榜单/资讯接口场景下，直接聚焦网络层的标准二进制帧协议（如 `struct` 大端封包 + HMAC）即可。

---

### 专题 3：`OkHttp CookieJar` + `Authenticator` 弹性认证架构（[`A29`](../cases/A29_android_retrofit_okhttp_cookie_and_refresh_lab/README.md) & `AC22`）

真实商业 App 爬虫跑几百页最常见的三大“跑着跑着突然全挂”故障，[`A29`](../cases/A29_android_retrofit_okhttp_cookie_and_refresh_lab/README.md) 一次给出完整工程解法：

| 生产故障现象 | 背后机制 | 弹性采集标准解法 |
| :--- | :--- | :--- |
| 开局就报 `HTTP 401 clock_skew` | 本机/服务器时钟与目标接口偏差超过时间窗（如 `+35s`） | 开工前先调 `/api/mobile/time` 用 RTT 中值算出 `offset_ms` 自动校准 |
| 超时重试立刻吃 `HTTP 409 replay_detected` | 沿用了上一次失败请求的旧 `X-Nonce` | **每次重试必须生成全新 `X-Nonce` 并重算签名**（对应 `AC22`） |
| 采完前 2 页后突然开始 `HTTP 401 token_expired` | 短生命周期 JWT 到期 | 复刻 `OkHttp Authenticator`：捕获 `401` → 持 `refresh_token` + `CookieJar` 调 `/api/auth/refresh` 静默换新票 → 自动无感重试当前页！ |

---

### 专题 4：第 30 关大满贯——多 App 插件化签名 SDK（`AppSignerRegistry`）与 25 关挑战收官（[`A30`](../cases/A30_android_30th_mastery_polyglot_sdk_capstone_lab/README.md)）

当你长期维护多个不同客户的 App 采集项目时，把所有加密代码散落在十几个独立脚本里会变成运维噩梦。[`A30_android_30th_mastery_polyglot_sdk_capstone_lab`](../cases/A30_android_30th_mastery_polyglot_sdk_capstone_lab/README.md) 提供了可直接复用的**多 App 统一插件化 SDK 架构**：

```text
统一业务调度与交付层（先 APK/AXML 体检 ──▶ 统一调用签名 ──▶ 01_crawler_starter 清洗导出 Excel）
   │
   ▼  AppSignerRegistry.create(app_id)
   ├─ @register("gov_guomi")  ──▶ 纯 Python：SM3 + SM4-CBC (Base64.NO_WRAP)
   ├─ @register("kotlin_gcm") ──▶ 纯 Python：Kotlin 省 null JSON + AES-256-GCM (ct||tag16 + AAD)
   └─ @register("ios_rpc")    ──▶ LocalMockRpcBridge：iOS CCHmac 签名 RPC 统一适配
```

**顺手拿下最后 5 道高频真 Bug 挑战（`AC21`–`AC25`，见 [`../challenges/README.md`](../challenges/README.md)）**：
- `AC21`：RN `encodeURIComponent` (`%20`) vs Python `urlencode` (`+`)；
- `AC22`：`+35s` 时钟漂移 + 重试复用 `X-Nonce` (`HTTP 409`)；
- `AC23`：二进制 AXML 含 `0x0100` UTF-8 标志位却误按 UTF-16LE 解码；
- `AC24`：Java `SecretKeySpec(hexKey.getBytes("UTF-8"))`（32B ASCII）vs `bytes.fromhex(hexKey)`（16B 原始字节）密钥长度陷阱；
- `AC25`：iOS `NSData` 大写十六进制 (`%02X`) 与无 `=` 填充的 URL-safe Base64！

---

## 第四部分：30 关安卓 / iOS 大满贯直达导航

- App 抓包 10 秒体检与脱敏神器：[`../toolkit/mobile_capture_triage.py`](../toolkit/mobile_capture_triage.py)
- 8 关零真机离线仿真工作台：[`../playground/README.md`](../playground/README.md) · [`../playground/android_sim_server.py`](../playground/android_sim_server.py)
- Android Wave 5 四大收官实战靶场：[`A27`](../cases/A27_android_react_native_hermes_and_jsbundle_lab/README.md) · [`A28`](../cases/A28_android_unity_il2cpp_metadata_study_lab/README.md) · [`A29`](../cases/A29_android_retrofit_okhttp_cookie_and_refresh_lab/README.md) · [`A30`](../cases/A30_android_30th_mastery_polyglot_sdk_capstone_lab/README.md)
- 25 关交互式排错挑战场（`AC01`–`AC25`）：[`../challenges/README.md`](../challenges/README.md)
- 30 关毕业提示词总典（模板 G1–G6 + 全仓 20 册提示词全景图）：[`../../03_prompts/19_安卓与iOS全栈30关毕业提示词总典_抓包体检与跨平台与SDK.md`](../../03_prompts/19_安卓与iOS全栈30关毕业提示词总典_抓包体检与跨平台与SDK.md)
- 回到 20 天打卡表与 **全套 30 案例 + 25 挑战 + 8 关仿真台** 终极速查总表：[`06_安卓与iOS逆向20天打卡表与全套20案例速查总表.md`](./06_安卓与iOS逆向20天打卡表与全套20案例速查总表.md)
