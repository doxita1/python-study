# A11 · JADX 报 `Method dump skipped` 怎么办？纯 Smali 汇编与 `packed-switch` + Java 有符号 `byte[]` 实战

> **适合谁**：在 JADX 里好不容易搜到了签名方法，结果方法体只显示 `/* JADX WARN: Method dump skipped */`，不得不硬着头皮切到 **Smali 视图** 却被满屏 `v0`、`p0`、`packed-switch`、`aget-byte` 吓退的零基础同学！
> **核心技能**：10 分钟手把手学会用「**寄存器状态表**」把 65 行带 `packed-switch` 混淆分支的真实 Smali 翻译成 Python，并彻底识破 **“纯英文巧合通过、中文一测就挂”** 的 Java 有符号 `byte[]` 陷阱！

---

## 1. 手把手逐行追踪 [ObfSign.smali](ObfSign.smali) 寄存器状态表

方法头声明：`.method public static sign(Ljava/lang/String;I)Ljava/lang/String;`
因为是 **`static` 静态方法（没有 `this`）**，所以 `p0 = payload (String)`，`p1 = channelMode (int)`，局部变量有 6 个（`.locals 6` -> `v0..v5`）：

| Smali 指令片段 | 寄存器变化 | 大白话等价 Java / Python 逻辑 |
| :--- | :--- | :--- |
| `packed-switch p1, :pswitch_data_0` | 根据 `p1` 跳转到 `:pswitch_0 / 1 / 2` | `salt = {0: "CH0_ANDROID_2026", 1: "CH1_FINANCE_2026", 2: "CH2_LOGISTICS_2026"}.get(p1, "CH_DEF_2026")` -> 存入 `v0` |
| `new-instance v1, StringBuilder` + `append` | `v1 = p0 + "\|" + v0` | 拼接原始字符串 `joined = f"{payload}\|{salt}"` |
| `sget-object v2, UTF_8` + `invoke-virtual getBytes` | `v2 = v1.getBytes(UTF_8)`（`[B`） | 得到 UTF-8 字节数组 `raw = joined.encode("utf-8")` |
| `const/16 v3, 0x5a3c` / `const/4 v4, 0x0` / `array-length v5, v2` | `v3 = 0x5A3C`, `v4 = 0`, `v5 = len(v2)` | 初始化 32 位累加器 `acc = 0x5A3C` 与循环变量 `i = 0` |
| `if-ge v4, v5, :loop_end` | 若 `i >= len` 跳出循环 | `for i in range(len(raw)):` |
| **`aget-byte v0, v2, v4`** | **`v0` 装载有符号字节 `-128..127`！** | **核心陷阱**：Python 必须写成 `signed_b = b - 256 if b >= 128 else b`！ |
| `mul-int/lit8 v3, v3, 0x1f` + `add-int v3, v3, v0` | `v3 = (v3 * 31 + v0) & 0xFFFFFFFF` | Dalvik 32 位 `int` 溢出自动回绕，Python 必须手动 `& 0xFFFFFFFF`！ |
| `invoke-static {v3, v1}, formatAndSha256` + `return-object v0` | `v0 = sha256(f"{v3:08x}\|{v1}")` | 格式化 8 位小写十六进制前缀拼接后返回 SHA-256 签名 |

---

## 2. 为什么“纯英文测试通过”是最危险的假象？

- 英文与数字的 UTF-8 字节全部在 **`0..127`（`0x00..0x7F`）**，在 Java 有符号 `byte` 和 Python 无符号 `bytes` 里**数值完全一致**！
- 一旦业务参数里出现**任意一个中文字符**（UTF-8 三字节全部在 `0x80..0xEF`），Dalvik 的 `aget-byte` 会把 `0xE4` 当成 **`-28`**，而 Python 循环默认当成 **`+228`**，签名瞬间全错！
- **接单铁律**：验证任何从 Java / Smali 移植的签名算法，**必须同时跑 1 条纯英文样本 + 1 条带中文/Emoji 的样本！**（排错神器见 [java_byte_diff.py](../../toolkit/java_byte_diff.py)）

---

## 3. 本关文件结构

- [ObfSign.smali](ObfSign.smali)：65 行带 `packed-switch` 与 `aget-byte` 循环的真实风格 Dalvik Smali 汇编源码
- [mock_server_and_client.py](mock_server_and_client.py)：现场演示“纯英文巧合相等 -> 中文下无符号循环被拒 `HTTP 403` -> 选错 `packed-switch` 分支被拒 `HTTP 403` -> 精确有符号翻译拉通 2 个渠道 2 页数据 `HTTP 200`”

---

## 4. 一键运行与预期输出

```powershell
# 1. 运行本关 Smali 还原攻防实验
.\.venv\Scripts\python.exe 05_android_reverse/cases/A11_smali_obfuscated_control_flow_lab/mock_server_and_client.py

# 2. 通过安卓总调度器运行本关
.\.venv\Scripts\python.exe 05_android_reverse/tools/run_all_android_cases.py --only A11
```

预期核心输出（摘要）：

```text
[A11 Smali packed-switch & Java Signed byte[] Lab] PASS
  1. ASCII illusion check: signed == unsigned on pure ASCII (True), diverges immediately on UTF-8 Chinese!
  2. Trap checks: naive unsigned byte -> HTTP 403 (invalid_smali_sign); wrong switch branch -> HTTP 403
  3. Page 1 (pswitch_1 / finance): HTTP 200 | items=3 | first='packed-switch 混淆分支还原实战'
  4. Page 2 (pswitch_2 / logistics): HTTP 200 | items=3 | first='寄存器 p0/p1 与 v0..v5 逐行追踪表'
```

---

## 5. 上下关衔接与延伸阅读

- 上一关：[A10 · `assets/*.der` 二进制公钥与 Java RSA `encryptLong` 分段加密](../A10_android_rsa_encrypt_long_and_keystore_lab/README.md)
- 下一关：[A12 · Native SO OLLVM 控制流平坦化认知与 Unidbg Trace 实战](../A12_native_so_ollvm_fla_and_unidbg_trace_lab/README.md)
- Smali 语法精讲手册：[03 · Java 与 Smali 逆向语法精讲与 JADX 实战手册](../../docs/03_Java与Smali逆向语法精讲与JADX实战手册.md)
- 配套工具：[smali_and_jni_helper.py](../../toolkit/smali_and_jni_helper.py) | [java_byte_diff.py](../../toolkit/java_byte_diff.py)
- 配套纠错挑战：[AC01 · Java 有符号 `byte[]` 陷阱](../../challenges/README.md)
- 配套 AI 多轮实战案例：[16 · 安卓逆向分场景 AI 多轮实战案例集（案例 2）](../../../03_prompts/16_安卓逆向分场景AI多轮实战案例集.md)
