# A10 · 金融/招标 App 高频：`assets/*.der` 二进制 X.509 公钥与 Java RSA `encryptLong` 分段加密实战

> **适合谁**：解包 APK 后在 `assets/` 里翻出一个 `server_pub.der` 或 `public.key`，记事本打开全是乱码（不是 `-----BEGIN PUBLIC KEY-----`），或者拿 Python `RSA` 加密中文长 JSON 直接报 **`ValueError: Plaintext is too long.`** 的同学！
> **核心技能**：掌握原始二进制 **X.509 DER 公钥** 加载方法、理解 RSA `PKCS1Padding` 的 **117 / 245 字节明文上限公式**，并 100% 复现 Android Java `ByteArrayOutputStream` 分段加密（`encryptLong`）！

---

## 1. 两个金融/招标 App 高频问题 30 秒搞懂

### 问题 ①：`assets/server_pub.der` 打开是乱码，怎么交给 Python？

- **PEM** 是把二进制 DER 做了 Base64 再包上 `-----BEGIN PUBLIC KEY-----` 头尾的文本格式。
- Android 的 `X509EncodedKeySpec` 直接吃**原始二进制 DER**（开头字节永远是 ASN.1 `SEQUENCE` 标记 `0x30`），因此很多 App 直接把 `.der` 放进 `assets/`！
- **千万别 `.decode("utf-8")`！** 在 Python `pycryptodome` 里直接传原始字节即可：
  ```python
  der_bytes = Path("server_pub.der").read_bytes()
  rsa_pub = RSA.import_key(der_bytes)  # 自动识别 DER / PEM！
  ```

### 问题 ②：为什么中文 JSON 一加密就报 `Plaintext is too long.`？

`RSA/ECB/PKCS1Padding` 每块加密需要保留 **11 字节随机填充空间**：

| RSA 密钥位数 | 单块密文输出字节数 | 单块最大明文字节数（`key_bytes - 11`） | 典型中文 JSON（200 字节 UTF-8） |
| :---: | :---: | :---: | :--- |
| **1024-bit** | 128 字节 | **117 字节** | 切成 2 块（117 + 83）-> 拼成 **256 字节**密文再 Base64 |
| **2048-bit** | 256 字节 | **245 字节** | 1 块即可；超过 245 字节按每 245 字节循环切块 |

---

## 2. 本关文件结构

- [RsaLongUtil.java](RsaLongUtil.java)：模拟 JADX 反编译出的 `assets/*.der` 加载 + `MAX_ENCRYPT_BLOCK = 117` 分段加密工具类
- [hook_rsa_cipher.js](hook_rsa_cipher.js)：严格只读观察型 Frida 脚本（观测 `AssetManager.open`、`X509EncodedKeySpec` 与 `Cipher.doFinal([B, int, int)` 分块偏移，通过 `node --check` 语法校验）
- [mock_server_and_client.py](mock_server_and_client.py)：临时目录生成 `assets/server_pub.der`（零残留）、验证 DER 误当 UTF-8 与单块超 117 字节报错、验证密文篡改返回 `HTTP 403`，并分段加密拉通 2 页招标数据（`HTTP 200`，6 条记录）

---

## 3. 一键运行与预期输出

```powershell
# 1. 校验 Frida RSA 观察脚本语法
node --check 05_android_reverse/cases/A10_android_rsa_encrypt_long_and_keystore_lab/hook_rsa_cipher.js

# 2. 运行本关 DER 公钥 + RSA 分段加密攻防实验
.\.venv\Scripts\python.exe 05_android_reverse/cases/A10_android_rsa_encrypt_long_and_keystore_lab/mock_server_and_client.py

# 3. 通过安卓总调度器运行本关
.\.venv\Scripts\python.exe 05_android_reverse/tools/run_all_android_cases.py --only A10
```

预期核心输出（摘要）：

```text
[A10 Android assets/*.der PubKey & RSA encryptLong Lab] PASS
  1. Binary DER pubkey loaded: len=162B (prefix=0x30; naive UTF-8 decode trapped=True)
  2. Traps: single-block (264B > 117B) -> ValueError('Plaintext is too long.'); tampered CT -> HTTP 403
  3. Page 1 multi-chunk RSA (3x128B): HTTP 200 | tenders=3 | first='2026 省级政务云数据平台采购公告'
  4. Page 2 multi-chunk RSA: HTTP 200 | tenders=3 | first='三甲医院移动端医疗数据中心建设项目'
```

---

## 4. 上下关衔接与延伸阅读

- 上一关：[A9 · 政务/民生 App 双国密 SM3 + SM2 + SM4 实战](../A9_android_guomi_sm2_sm4_gov_app_lab/README.md)
- 下一关：[A11 · JADX 失败怎么办？纯 Smali 汇编与 `packed-switch` + Java 有符号 `byte[]` 实战](../A11_smali_obfuscated_control_flow_lab/README.md)
- 配套纠错挑战：[AC07 · 二进制 DER 公钥误按 UTF-8 解码排坑](../../challenges/README.md)
- 配套 AI 多轮实战案例：[16 · 安卓逆向分场景 AI 多轮实战案例集（案例 3）](../../../03_prompts/16_安卓逆向分场景AI多轮实战案例集.md)
