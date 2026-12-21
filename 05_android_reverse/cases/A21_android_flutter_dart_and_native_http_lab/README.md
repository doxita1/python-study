# A21 · 跨平台高频：Flutter (`libflutter.so` / `libapp.so`) 抓包认知 + Dart `Dio` 签名实战

> **适合谁**：遇到一个 App 拖进 JADX 发现 `classes.dex` 里空空如也、只在 `lib/arm64-v8a/` 里躺着 `libflutter.so` 和 `libapp.so`，而且挂上 Charles 系统代理后一条请求都抓不到的同学！
> **核心技能**：用 [apk_inspector.py](../../toolkit/apk_inspector.py) 30 秒识别 Flutter 架构、理解 Dart `HttpClient` 为什么默认不走系统代理，以及避开 Python `json.dumps` 默认 `\uXXXX` 转义与 Dart `jsonEncode` 签名不匹配的头号坑！

---

## 1. 为什么 Flutter App 挂了系统代理却看不到包？（合规抓包认知）

- 原生 Android App 走系统网络栈（OkHttp / `HttpURLConnection`），会自动读取 Wi-Fi 设置里的 HTTP 代理。
- **Flutter 自带 Dart 引擎（`libflutter.so`）与 BoringSSL**：它的 `HttpClient.findProxy` 默认直接返回 `"DIRECT"`（直连），**完全忽略 Android 系统 Wi-Fi HTTP 代理设置！**
- **合规分析与自测排障思路**：
  1. 先用 [apk_inspector.py](../../toolkit/apk_inspector.py) 确认是否存在 `libflutter.so` / `libapp.so`。
  2. 对自己拥有测试权限的 Flutter 工程或合规测试环境，可通过 **VPN 层流量转发工具（如 Reqable 增强模式 / Postern / 路由器透明代理）** 观察网络流量，或在自有测试包中配置 `findProxy` 指向本地代理；**严禁针对未授权商业 App 实施 SSL-Pinning 强破或违规抓包！**

### Dart `jsonEncode` vs Python `json.dumps` 签名大坑

| 写法 | 对 `{"page": 1, "keyword": "手机"}` 的输出 | 能否通过 Dart 签名校验？ |
| :--- | :--- | :---: |
| Python 默认 `json.dumps(obj)` | `{"page": 1, "keyword": "\u624b\u673a"}`（带空格 + 转义中文！） | **失败（`HTTP 403`）** |
| **正确对齐 Dart `jsonEncode`** | `{"page":1,"keyword":"手机"}`（`ensure_ascii=False, separators=(",", ":")`） | **100% 匹配（`HTTP 200`）** |

---

## 2. 本关文件结构

- [dio_sign_interceptor.dart](dio_sign_interceptor.dart)：真实风格 Flutter Dart `Dio` `Interceptor`（演示 `jsonEncode` + `HMAC-SHA256`）
- [mock_server_and_client.py](mock_server_and_client.py)：临时构造含 `libflutter.so`/`libapp.so` 的 APK 并验证 [apk_inspector.py](../../toolkit/apk_inspector.py) 检出 `Flutter`；随后验证 Python 默认 `json.dumps` 触发 `HTTP 403`，并用紧凑 UTF-8 对齐拉通并解密 2 页数据（`HTTP 200`，6 条商品）

---

## 3. 一键运行与预期输出

```powershell
# 1. 运行本关 Flutter 体检 + Dart Dio 签名实验
.\.venv\Scripts\python.exe 05_android_reverse/cases/A21_android_flutter_dart_and_native_http_lab/mock_server_and_client.py

# 2. 通过安卓总调度器运行本关
.\.venv\Scripts\python.exe 05_android_reverse/tools/run_all_android_cases.py --only A21
```

预期核心输出（摘要）：

```text
[A21 Flutter (libflutter.so) & Dart Dio Canonical JSON Lab] PASS
  1. APK triage: frameworks=['Flutter'] | so_count=2
  2. Traps: unsigned -> HTTP 403 (missing_flutter_sig); Python default json.dumps -> HTTP 403 (flutter_json_sig_mismatch)
  3. Page 1 (Dart compact UTF-8 JSON): HTTP 200 | items=3 | first='Flutter libflutter.so 跨平台特征体检'
  4. Page 2 (Dart compact UTF-8 JSON): HTTP 200 | items=3 | first='libapp.so AOT 快照字符串分析思路'
```

---

## 4. 上下关衔接与延伸阅读

- 上一关：[A20 · 第 20 关安卓逆向毕业大满贯全栈压轴](../A20_android_grand_capstone_20th_e2e_lab/README.md)
- 下一关：[A22 · 移动端 gRPC 5 字节帧头 + Protobuf + `0x80` Trailer 实战](../A22_android_grpc_and_http2_mobile_api_lab/README.md)
- 配套纠错挑战：[AC16 · Flutter Dio 紧凑 UTF-8 JSON 签名坑](../../challenges/README.md)
- 专题文档：[07 · 离线安卓仿真工作台与 Flutter / gRPC / MultiDex / Swift 专题](../../docs/07_离线安卓逆向仿真工作台与Flutter_gRPC_MultiDex_Swift专题.md)
- 配套 AI 提示词：[18 · 安卓与 iOS 进阶专题提示词（模板 M2）](../../../03_prompts/18_安卓与iOS进阶专题_Flutter_MultiDex_Swift与仿真台提示词.md)
