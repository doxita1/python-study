# L47 实战案例：浏览器指纹哈希机理认知与只读 `Proxy` 观测实验

> **难度**：★★★☆☆（纯原理认知实验 —— 看懂浏览器指纹怎么算，牢记商业合规红线！）  
> **合规定位**：本案例严格在本地隔离 `vm` 沙箱与本地服务端中讲解**指纹生成机理与合法会话一致性**，**严禁用于绕过任何商业风控、WAF 或验证码**！  
> **运行环境**：100% 本地自闭环（Node 原生 `vm` + `Proxy` + Python，零外部依赖）  
> **上一关**：[L46 Chunked 加密 NDJSON 流式响应实战](../L46_hmac_body_stream_chunked_lab/README.md)

---

## 1. 网站是如何算出一个“浏览器会话指纹”的？

很多现代应用会在初始化会话时，采集一组稳定的客户端环境特征并拼起来做 `SHA-256` 哈希（用来检测会话中途是否被劫持或环境异常漂移）：

- **图形渲染**：`canvas.toDataURL()`、`WebGL` 渲染器标识
- **屏幕与系统**：`screen.width`、`screen.height`、`screen.colorDepth`
- **语言与时区**：`navigator.language`、`Intl.DateTimeFormat().resolvedOptions().timeZone`

本案例在隔离 `vm` 中给这些对象包上一层只读 `Proxy`（与 [L10](../L10_proxy_env_patch_lab/README.md) 及 [env_proxy_template.js](../../toolkit/env_proxy_template.js) 一脉相承），一运行就能精准打印脚本究竟读了哪几个字段！

---

## 2. 严格合规红黄绿灯边界表（接单必看！）

| 场景类别 | 合规判定 | 正确做法 |
| :--- | :---: | :--- |
| 原理学习、本地教学沙箱、排查自有前端/合法授权会话为何意外掉线 | **绿灯** | 用只读 `Proxy` 观察读取项，保持同一会话内请求头与时区参数一致 |
| 商业 WAF（瑞数/Akamai/Cloudflare/霸下）强对抗、伪造设备指纹绕过人机校验或验证码 | **红灯禁区** | **立刻止损拒单！** 绝不做验证码破解或商业 WAF 绕过 |

---

## 3. 运行方式与预期输出

在仓库根目录执行：

```powershell
# 1) 独立运行隔离 vm 只读 Proxy 观测脚本
node 02_js_reverse/cases/L47_browser_fingerprint_canvas_audio_study_lab/fingerprint_study.js

# 2) 运行本地会话指纹一致性教学靶场
.venv\Scripts\python.exe 02_js_reverse/cases/L47_browser_fingerprint_canvas_audio_study_lab/mock_server_and_client.py
```

**预期输出示例**：

```text
[L47 浏览器指纹机理与会话一致性教学靶场] 验证 PASS（纯原理认知）
  Proxy 观测 : 捕获 7 项读取 -> canvas.toDataURL, webgl.getParameter, screen.width, ...
  双端一致性 : Python == Node vm fp_hash (...) PASS
  一致性校验 : 指纹漂移(切时区) -> HTTP 403 (session_fp_mismatch) | 会话一致 -> HTTP 200 (3 条)
```

---

## 4. 本关文件说明

- [`fingerprint_study.js`](./fingerprint_study.js)：隔离 `vm` + 只读 `Proxy` 指纹属性观测教学脚本。
- [`mock_server_and_client.py`](./mock_server_and_client.py)：本地注册/查询会话一致性校验靶场。
- 下一关：前往 [L48 现代企业后台高频：`gRPC-Web (application/grpc-web-text)` 5 字节帧头 + Protobuf 实战](../L48_grpc_web_text_frame_lab/README.md)！
