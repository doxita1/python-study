# A23 · Native SO 魔改经典：自定义 Base64 码表 + 魔改 MD5 初始魔数 (`0x13579bdf`) 混合降维实战

> **适合谁**：在 IDA Pro 里看到明显是 MD5 + Base64 的结构，却发现用 Python 标准 `hashlib.md5` 和 `base64.b64encode` 算出来怎么都对不上，怀疑 Native SO 偷偷改了魔数或换了码表的同学！
> **核心技能**：学会在 IDA `.rodata` 里秒认 **64 字符自定义 Base64 码表** 与 **MD5 4 大初始魔数**，并用 **「黑盒 RPC/Unidbg 先出样本 -> 纯 Python 逐字节对拍还原」** 的混合降维策略高效拿下魔改 SO！

---

## 1. 一眼识破 SO 里的两类经典“轻量魔改”

| 魔改类型 | 标准特征（正常） | 本关魔改特征（`custom_so_pseudo.c`） | Python 一秒对齐手法 |
| :--- | :--- | :--- | :--- |
| **1. 自定义 Base64 码表** | `ABCD...xyz0123456789+/` | `.rodata` 藏了乱序 64 字符表 `ZYXW...9876543210-_` | **`str.maketrans(STD_B64, CUSTOM_B64)`** 一行映射！ |
| **2. 魔改 MD5 魔数** | `A=0x67452301`, `B=0xEFCDAB89`, `C=0x98BADCFE`, `D=0x10325476` | 仅将 **`A` 改为 `0x13579BDF`**（其余 3 个与 64 轮全标准！） | 45 行纯 Python RFC-1321 MD5 替换 `init_a=0x13579BDF`！ |

### 工程老手最爱的「混合降维」套路

遇到拿不准有没有多处魔改的大型 `.so`，不要闷头手算半天：
1. **先黑盒跑通**：用 Frida RPC / Unidbg（本关用 [frida_rpc_bridge.py](../../toolkit/frida_rpc_bridge.py) 的 `LocalMockRpcBridge` 模拟）立刻拿到真实签名结果，先验证业务接口通不通！
2. **再白盒对拍**：把纯 Python 还原版与黑盒 RPC 输出做 100% 字符比对，确认零误差后彻底摘掉手机/模拟器依赖，切到高并发纯 Python！

---

## 2. 本关文件结构

- [custom_so_pseudo.c](custom_so_pseudo.c)：模拟 IDA Pro 反编译出的 `libcustom_sign.so` 伪 C 代码（展示 `.rodata` 自定义码表与 `0x13579BDF` 魔改魔数）
- [hook_custom_so.js](hook_custom_so.js)：严格只读观察型 Frida Native SO 脚本（`Interceptor.attach` 打印入参与输出自定义 Base64 令牌，通过 `node --check` 语法校验）
- [mock_server_and_client.py](mock_server_and_client.py)：验证纯 Python RFC-1321 MD5 标准一致性、复现标准 Base64/MD5 均触发 `HTTP 403`、证明纯 Python 还原 == `LocalMockRpcBridge` 100% 字符相等，并分别跑通 Page 1（纯 Python）与 Page 2（黑盒 RPC）返回 `HTTP 200`

---

## 3. 一键运行与预期输出

```powershell
# 1. 校验 Frida Native SO 观察脚本语法
node --check 05_android_reverse/cases/A23_android_jni_whitebox_and_custom_base64_so_lab/hook_custom_so.js

# 2. 运行本关魔改 SO 混合降维攻防实验
.\.venv\Scripts\python.exe 05_android_reverse/cases/A23_android_jni_whitebox_and_custom_base64_so_lab/mock_server_and_client.py

# 3. 通过安卓总调度器运行本关
.\.venv\Scripts\python.exe 05_android_reverse/tools/run_all_android_cases.py --only A23
```

预期核心输出（摘要）：

```text
[A23 Native SO Custom Base64 & Tweaked MD5 (0x13579bdf) Lab] PASS
  1. Standard RFC-1321 MD5 sanity == hashlib.md5: OK | Pure Python == Black-box RPC parity: 100% MATCH
  2. Traps: std b64+md5 -> HTTP 403 (custom_so_mismatch); custom b64 + std md5 -> HTTP 403
  3. Page 1 (Pure Python restored): HTTP 200 | items=3 | first='IDA .rodata 自定义 Base64 码表识别'
  4. Page 2 (LocalMockRpcBridge): HTTP 200 | items=3 | first='黑盒 RPC / Unidbg 快速出数降维策略'
```

---

## 4. 上下关衔接与延伸阅读

- 上一关：[A22 · 移动端 gRPC 5 字节帧头 + Protobuf + `0x80` Trailer 实战](../A22_android_grpc_and_http2_mobile_api_lab/README.md)
- 下一关：[A24 · OkHttp WebSocket 建链签名与二进制 Protobuf 实时流实战](../A24_android_websocket_live_danmaku_app_lab/README.md)
- 配套纠错挑战：[AC18 · Native SO 自定义 Base64 码表映射排坑](../../challenges/README.md)
- 专题文档：[07 · 离线安卓仿真工作台与 Flutter / gRPC / MultiDex / Swift 专题](../../docs/07_离线安卓逆向仿真工作台与Flutter_gRPC_MultiDex_Swift专题.md)
- 配套 AI 提示词：[18 · 安卓与 iOS 进阶专题提示词（模板 M5）](../../../03_prompts/18_安卓与iOS进阶专题_Flutter_MultiDex_Swift与仿真台提示词.md)
