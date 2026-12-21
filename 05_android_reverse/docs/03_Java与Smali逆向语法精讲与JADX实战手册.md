# Java 与 Smali 逆向语法精讲与 JADX 实战手册

> **小白定心丸**：做安卓逆向，**根本不需要先花 3 个月去学写 Java 后端框架**（对应外部课程第 03–09 讲只需挑着看）！
> 你只需要掌握**“逆向阅读视角”**——看懂 JADX 反编译出的高频加密特征（10 个语法点），并在 JADX 反编译失败（出现 `Method dump skipped`）时，能用 15 分钟读懂底层的 **Smali 汇编**。配合本仓库 [`../toolkit/smali_and_jni_helper.py`](../toolkit/smali_and_jni_helper.py)、[`../toolkit/java_byte_diff.py`](../toolkit/java_byte_diff.py) 与 [`A11`](../cases/A11_smali_obfuscated_control_flow_lab/README.md)，零 Java 基础也能丝滑还原绝大多数 App 的 Java 层签名！

---

## 第一部分：看懂 JADX 反编译代码必会的 10 个 Android Java / Kotlin 特征

打开 JADX 搜索到可疑加密类后，90% 的新手不是卡在算法本身，而是被下面这 **10 种 Java/Kotlin 写法**绊倒：

### 1. Java 有符号 `byte[] (-128..127)` 与 `& 0xFF`（头号跨语言翻车点！）

- **现象**：Python 里 `bytes` 每个字节范围是 **`0..255`（无符号）**；而 Java 的 `byte` 是**有符号 `-128..127`**！
- **踩坑后果**：只要待签名的字符串是纯英文 ASCII（字节都在 `0..127`），Python 和 Java 算出来完全一样；**一旦出现中文 UTF-8（首字节 `>= 0x80` 即 `128..255`，在 Java 里是负数！）**，遇到字节累加、异或或位移立刻分歧！
- **识别口诀**：在 JADX 里看到 `(b & 255)` 或 `(b & 0xFF)` 是在转无符号；如果直接写 `sum += b` 或 `b ^ 0x5A` 而**没写 `& 0xFF`**，Python 端必须先模拟 Java 有符号转换：

```python
def to_java_signed_byte(u8: int) -> int:
    return u8 - 256 if u8 >= 128 else u8
```

> 遇到 Frida 打印的 `[-28, -72, -83]` 这种带负号的数组，直接交给 [`../toolkit/java_byte_diff.py`](../toolkit/java_byte_diff.py) 一键互转与排错，并务必亲手闯一遍排错挑战 **`AC01`**（[`../challenges/README.md`](../challenges/README.md)）！

### 2. `String.getBytes("UTF-8")` 与 `String.length()` 的 UTF-16 陷阱

- 加密前几乎都会看到 `str.getBytes(StandardCharsets.UTF_8)` 或 `str.getBytes("UTF-8")`，对应 Python 的 `s.encode("utf-8")`；
- **隐藏大坑（对应挑战 `AC06`）**：Java 的 `String.length()` 返回的是 **UTF-16 码元个数**，而不是 Python 的 `len(s)`（Unicode 码点数）或 `len(s.encode("utf-8"))`！遇到普通中文（如 `"中"`）两者都是 `1`，但遇到 4 字节 Emoji（如 `"🔥"`），**Java `"🔥".length() == 2`**，而 Python `len("🔥") == 1`！若签名公式拼接了字符串长度，Python 需用 `len(s.encode("utf-16-le")) // 2` 对齐。

### 3. `TreeMap<String, String>` 自动按键字典序排序

在 JADX 里看到 `TreeMap` 放进一堆请求参数再遍历拼接，**它不需要显式调用 `sort()`**——`TreeMap` 天然按 Key 的 ASCII/Unicode 字典序自动升序排列！等价 Python 写法永远是：

```python
canonical = "&".join(f"{k}={v}" for k, v in sorted(params.items()))
```

### 4. `StringBuilder` 拼接 + 手写 Hex 格式化（含 `String.hashCode()` 坑）

对应安卓第 05 讲笔记里的经典签名拼接骨架：

```java
StringBuilder sb = new StringBuilder();
for (byte b : digestBytes) {
    String hex = Integer.toHexString(b & 0xFF);
    if (hex.length() == 1) sb.append('0'); // 补前导 0，防止 0x0a 变成 "a"！
    sb.append(hex);
}
```

- 这段 6 行循环就是标准小写十六进制编码，Python 直接一行 `digest_bytes.hex()` 即可等价替换！
- **额外警惕（对应挑战 `AC09`）**：若 JADX 里用到 `str.hashCode()`，它是带 **32 位有符号整数溢出回绕**的 `31 * h + charCode`（Python 整数不会自动溢出，必须手做 32 位截断 `((h + 0x80000000) & 0xFFFFFFFF) - 0x80000000`）。

### 5. 匿名内部类 `Foo$1` / `OkHttpClient$a`

看到类名叫 `ApiManager$1`、`LoginActivity$2`，别以为它是加密壳——Java 里随手写的 `new Interceptor() { ... }` 或 `new Callback() { ... }` 编译后会用 `$数字` 命名成独立 `.class`。想找谁调用了它，在 `Foo$1` 构造函数上按 `X`（Find Usage）就能瞬间跳回外层业务类！

### 6. Lambda 合成类 `$$ExternalSyntheticLambda0`

现代 Android (D8/R8) 会把 Java 8 / Kotlin 的箭头函数 `(req) -> sign(req)` 编译成 `SignHelper$$ExternalSyntheticLambda0`。它内部一般只有 1 个 `invoke`/`apply`/`run` 方法，直接点进去看它调用了哪个真正的业务函数即可。

### 7. Kotlin 反编译特征：`Intrinsics.checkNotNullParameter` 与 `Companion`

越来越多新 App 使用 Kotlin 开发，JADX 反编译后会冒出大量噪声样板：
- `Intrinsics.checkNotNullParameter(payload, "payload");` —— **纯空指针检查，和加密逻辑无关，直接忽略**（反而白送了你真实的参数变量名 `"payload"`！）；
- `SignUtil.Companion.buildSign(...)` —— Kotlin 没有 `static`，它用内部伴生类 `Companion` 实现静态工具方法，Frida Hook 时要注意类名可能是 `com.demo.SignUtil$Companion`。

### 8. Android `Base64.NO_WRAP` (`2`) vs `Base64.DEFAULT` (`0`)

- `android.util.Base64.encodeToString(raw, Base64.NO_WRAP)`（常量值 `2`）：**不插换行符**，对应 Python `base64.b64encode(raw).decode("ascii")`；
- `Base64.DEFAULT`（常量值 `0`）：**每 76 个字符自动插一个 `\n`**，若拿去塞 HTTP 请求头或做 HMAC 输入会直接 `HTTP 400` / 验签失败（对照 [`A3`](../cases/A3_java_aes_cbc_response_and_algo_helper_lab/README.md) 与 `AC02`）！
- `Base64.URL_SAFE | Base64.NO_WRAP | Base64.NO_PADDING`：对应 Python `base64.urlsafe_b64encode(raw).rstrip(b"=")`。

### 9. ProGuard / R8 混淆命名规律（`a.b.c`、`f1234a`、`m5678b`）

看到 `package p001a.p002b; public class C0123c { public static String m45a(...) }` 不要怕！ProGuard 只能改“开发者自己起的名字”，**以下 3 样东西永远改不了**：
1. **系统 API 名字**：`MessageDigest.getInstance`、`Cipher.getInstance`、`SecretKeySpec`、`okhttp3.Request`；
2. **明文字符串常量**：`"AES/CBC/PKCS5Padding"`、`"X-App-Sign"`、`"/api/v1/list"`；
3. **接口协议 JSON 键名**：`"page"`、`"timestamp"`、`"sign"`。

抓住这 3 根锚点，把这一小段混淆方法（30–100 行）喂给 [`16_安卓逆向分场景AI多轮实战案例集.md`](../../03_prompts/16_安卓逆向分场景AI多轮实战案例集.md)，AI 几秒就能帮你重命名得像源码一样清晰！

### 10. `native` 关键字 + `System.loadLibrary("xxx")` —— SO 层分界线

一旦在 JADX 里追到下面这两句：

```java
static { System.loadLibrary("signcore"); }
public static native String nativeSign(String data, long ts);
```

就说明**Java 层已经走到终点**，真正算签名的代码在 APK 的 `lib/arm64-v8a/libsigncore.so` 里！此时先用 [`../toolkit/dex_and_elf_inspector.py`](../toolkit/dex_and_elf_inspector.py) 查看 `.so` 的导出符号，再切到 [`04_Frida深度实战_Java与Native_SO与RPC完全指南.md`](./04_Frida深度实战_Java与Native_SO与RPC完全指南.md) 第三部分（以及 [`A5`](../cases/A5_native_so_jni_register_natives_lab/README.md)）继续追踪！

---

## 第二部分：15 分钟读懂 Smali 汇编（专治 JADX `Method dump skipped`）

当目标 App 加了轻度控制流混淆时，JADX 的反编译器偶尔会罢工，吐出令人心凉的一行注释：

> `/* JADX WARN: Method dump skipped, instructions count: 210 */`

此时**千万别放弃**！点开 JADX 底部标签页切到 **`Smali`** —— Smali 是 Dalvik 字节码的 1:1 文本反汇编，**永远不会失败**，而且它比 x86/ARM 汇编友好 10 倍，长得非常像“拆成单步的 Java”。

### 1. 先懂 3 条寄存器铁律（30 秒记住）

| 概念 | 含义 | 极易踩坑点 |
| :--- | :--- | :--- |
| `.locals N` | 该方法里用了 `N` 个局部变量寄存器（`v0` ~ `v(N-1)`） | 所有临时字符串、计算结果都存在 `v0`、`v1`... 里 |
| `p0`, `p1`, `p2`... | 该方法的**入参寄存器** | **非静态方法：`p0 = this`**，第 1 个实参是 `p1`；**`static` 静态方法无 `this`**，第 1 个实参就是 `p0`！ |
| 宽类型 `J` (`long`) / `D` (`double`) | 64 位数值在 Dalvik 里占 **2 个连续寄存器** | 若 `p1` 是 `long`，它占 `p1` 和 `p2`，**下一个参数直接跳到 `p3`**！可用 [`../toolkit/smali_and_jni_helper.py`](../toolkit/smali_and_jni_helper.py) 一键算出来 |

### 2. 逆向最高频 13 条 Smali 指令速查表

| Smali 指令 | 翻译成 Java | 大白话含义 |
| :--- | :--- | :--- |
| `const-string v0, "salt"` | `String v0 = "salt";` | 把字符串常量装进 `v0` |
| `const/16 v1, 0x10`（或 `const/4`） | `int v1 = 16;` | 把整数常量装进 `v1` |
| `invoke-virtual {v0, v1}, LCls;->fn(I)V` | `v0.fn(v1);` | 调用**实例方法**（括号第 1 个是调用者对象 `v0`） |
| `invoke-static {p0, v0}, LCls;->fn(...)` | `Cls.fn(p0, v0);` | 调用**静态方法**（无 `this`） |
| `invoke-direct {v0}, Ljava/lang/StringBuilder;-><init>()V` | `new StringBuilder()` | 调用构造方法或 `private` 方法 |
| `move-result-object v2`（基本类型用 `move-result`） | `v2 = <上条 invoke 返回值>;` | **必须紧跟在 `invoke-*` 下一行**接住返回值！ |
| `iget-object v1, p0, LCls;->key:Ljava/lang/String;` | `v1 = this.key;` | 读取**实例成员变量**（写入是 `iput-object`） |
| `sget-object v1, LCls;->TAG:Ljava/lang/String;` | `v1 = Cls.TAG;` | 读取**静态成员变量**（写入是 `sput-object`） |
| `if-eqz v0, :cond_0` | `if (v0 == 0) goto cond_0;` | 等于 0（或 `false` / `null`）就跳转（`if-nez` 相反） |
| `if-ne v0, v1, :cond_1` | `if (v0 != v1) goto cond_1;` | 两寄存器不相等就跳转（`if-eq` 相等） |
| `goto :goto_0` | `jump` | 无条件跳转到指定标签 |
| `packed-switch v0, :pswitch_data_0` | `switch (v0) { case 0: ... }` | 连续整数分发（**最常见的控制流混淆结构！**） |
| `return-object v0`（基本类型 `return` / `return-void`） | `return v0;` | 返回结果并结束方法 |

### 3. 实战演练：30 行完整 Smali 签名方法逐行翻译对照

下面是一段高度还原真实混淆风格的 Smali 签名函数（静态方法 `sign(String payload, int mode)`，内含 `packed-switch` 分支选择盐值 + 拼接后计算 SHA-256；更多 `byte[]` 有符号混算实战见 [`A11_smali_obfuscated_control_flow_lab`](../cases/A11_smali_obfuscated_control_flow_lab/README.md)）：

```smali
.method public static sign(Ljava/lang/String;I)Ljava/lang/String;
    .locals 3                              # 局部变量 v0, v1, v2；静态方法故 p0=payload, p1=mode
    packed-switch p1, :pswitch_data_0      # 按 mode (p1) 跳转选择盐值
    const-string v0, "fallback_salt"       # default 分支：v0 = "fallback_salt"
    goto :goto_0

    :pswitch_0                             # case 0:
    const-string v0, "alpha_2026"          #   v0 = "alpha_2026"
    goto :goto_0

    :pswitch_1                             # case 1:
    const-string v0, "beta_9527"           #   v0 = "beta_9527"

    :goto_0
    new-instance v1, Ljava/lang/StringBuilder;
    invoke-direct {v1}, Ljava/lang/StringBuilder;-><init>()V   # v1 = new StringBuilder()
    invoke-virtual {v1, p0}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    const-string v2, "|"
    invoke-virtual {v1, v2}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    invoke-virtual {v1, v0}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    invoke-virtual {v1}, Ljava/lang/StringBuilder;->toString()Ljava/lang/String;
    move-result-object v1                  # v1 = payload + "|" + salt

    invoke-static {v1}, Lcom/demo/HashUtil;->sha256Hex(Ljava/lang/String;)Ljava/lang/String;
    move-result-object v2                  # v2 = HashUtil.sha256Hex(v1)
    return-object v2                       # return v2

    :pswitch_data_0
    .packed-switch 0x0                     # 起始值 0x0 -> 第1项是 case 0，第2项是 case 1
        :pswitch_0
        :pswitch_1
    .end packed-switch
.end method
```

**翻译成等价 Java & 等价 Python（100% 一步到位）**：

```java
// 等价 Java
public static String sign(String payload, int mode) {
    String salt;
    switch (mode) {
        case 0: salt = "alpha_2026"; break;
        case 1: salt = "beta_9527";  break;
        default: salt = "fallback_salt"; break;
    }
    return HashUtil.sha256Hex(payload + "|" + salt);
}
```

```python
# 等价 Python（直接可运行校验！）
import hashlib

def sign_from_smali(payload: str, mode: int) -> str:
    salt = {0: "alpha_2026", 1: "beta_9527"}.get(mode, "fallback_salt")
    return hashlib.sha256(f"{payload}|{salt}".encode("utf-8")).hexdigest()
```

---

## 第三部分：静态体检 + 跨语言排坑工具链实战串联

碰到真实 APK 或难啃的 Java/Smali 签名时，记住这条 **3 分钟工具链**：

```powershell
# 1. 深度解析 APK / DEX 类表与加密字符串、ELF64 .so 导出符号（零外部依赖）
.venv\Scripts\python.exe 05_android_reverse\toolkit\dex_and_elf_inspector.py --self-test

# 2. 遇到复杂的 JNI/Smali 签名字符串，1 秒转成 Java 原型 + Frida overload + ARM64 寄存器映射
.venv\Scripts\python.exe 05_android_reverse\toolkit\smali_and_jni_helper.py --method "(Ljava/lang/String;I)Ljava/lang/String;" --arm64

# 3. Python 算出的签名与 Frida 日志对不上？用 8 大自动诊断引擎 1 秒定位根因
.venv\Scripts\python.exe 05_android_reverse\toolkit\java_byte_diff.py --self-test
```

### 配套进阶实战靶场与 AI 案例直达

- Java 国密双加密（`SM3` + `SM2 C1C3C2` + `SM4-CBC`）：[`A9_android_guomi_sm2_sm4_gov_app_lab`](../cases/A9_android_guomi_sm2_sm4_gov_app_lab/README.md)
- `assets/*.der` 二进制 X.509 公钥与 RSA `encryptLong` 分段加密：[`A10_android_rsa_encrypt_long_and_keystore_lab`](../cases/A10_android_rsa_encrypt_long_and_keystore_lab/README.md)
- 纯 Smali `packed-switch` 混淆 + Java 有符号 `byte[]` 逐行拆解：[`A11_smali_obfuscated_control_flow_lab`](../cases/A11_smali_obfuscated_control_flow_lab/README.md)
- Hybrid WebView `@JavascriptInterface` 跨端双层签名：[`A13_android_webview_jsbridge_hybrid_lab`](../cases/A13_android_webview_jsbridge_hybrid_lab/README.md)
- 10 道安卓真 Bug 排错挑战场（含 `AC01`–`AC10`）：[`../challenges/README.md`](../challenges/README.md)
- 多轮 AI 协同拆 Smali / 还原国密与 RSA 案例剧本：[`../../03_prompts/16_安卓逆向分场景AI多轮实战案例集.md`](../../03_prompts/16_安卓逆向分场景AI多轮实战案例集.md)
- 下一篇深度指南（Frida Java / Native SO / RPC）：[`04_Frida深度实战_Java与Native_SO与RPC完全指南.md`](./04_Frida深度实战_Java与Native_SO与RPC完全指南.md)
