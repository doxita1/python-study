# 05_android_reverse · 安卓 & iOS 逆向交互式排错闯关场（`AC01`–`AC25`）

> **设计理念**：看懂别人写好的代码不等于自己能写出 100% 对齐真机的签名！这里精选了移动端逆向里**最容易让新手卡一整天的 25 个真实跨语言陷阱**——每关都提供故意埋雷的 `buggy_*` 起手代码、自动定位首个分叉字符的判分器，以及可直接对照的 `fixed_*` 参考答案。

---

## 1. 闯关玩法（3 步闭环）

```powershell
# 第 1 步：运行全部 25 关含 Bug 的起手代码，亲眼看清每关报什么错
.\.venv\Scripts\python.exe 05_android_reverse/challenges/grade_android_challenges.py --mode=buggy

# 第 2 步：挑一关查看排错线索（如第 21 关），自己修改对应文件里的 buggy_* 函数后重跑验证
.\.venv\Scripts\python.exe 05_android_reverse/challenges/grade_android_challenges.py --challenge 21 --mode=buggy --show-hint

# 第 3 步：一键校验全部 25 关参考答案（100% PASS）
.\.venv\Scripts\python.exe 05_android_reverse/challenges/grade_android_challenges.py --mode=solution
```

---

## 2. 25 关安卓 & iOS 高频排雷索引（`AC01`–`AC25`）

| 关卡 | 文件名 | 难度 | 核心排雷点 | 配套实战案例 |
| :---: | :--- | :---: | :--- | :--- |
| **AC01** | [`challenge_01_java_signed_byte_trap.py`](./challenge_01_java_signed_byte_trap.py) | 入门 | Java 有符号 `byte[]` (`-128..127`) vs Python 无符号 `bytes` (`0..255`) | [A1 · APK 体检与 JADX 静态还原](../cases/A1_apk_triage_and_jadx_static_lab/README.md) |
| **AC02** | [`challenge_02_android_base64_nowrap_trap.py`](./challenge_02_android_base64_nowrap_trap.py) | 入门 | Android `Base64.DEFAULT`（每 76 字符插入 `\n`）vs `Base64.NO_WRAP` | [A3 · AES-CBC 与算法助手](../cases/A3_java_aes_cbc_response_and_algo_helper_lab/README.md) |
| **AC03** | [`challenge_03_smali_jni_descriptor_trap.py`](./challenge_03_smali_jni_descriptor_trap.py) | 进阶 | Frida `.overload(...)` 数组写法（`[Ljava.lang.String;`）与 JNI 描述符 | [A5 · Native SO 与 RegisterNatives](../cases/A5_native_so_jni_register_natives_lab/README.md) |
| **AC04** | [`challenge_04_okhttp_canonical_form_trap.py`](./challenge_04_okhttp_canonical_form_trap.py) | 进阶 | OkHttp `FormBody` 空格编码（`+` vs `%20`）与排序时机 | [A2 · OkHttp3 拦截器 HMAC](../cases/A2_java_hmac_okhttp_interceptor_lab/README.md) |
| **AC05** | [`challenge_05_native_so_endian_u32_trap.py`](./challenge_05_native_so_endian_u32_trap.py) | 进阶 | ARM64 Native SO 小端序（`<I` vs `>I`）与 `& 0xFFFFFFFF` 截断掩码 | [A5 · Native SO 与 RegisterNatives](../cases/A5_native_so_jni_register_natives_lab/README.md) |
| **AC06** | [`challenge_06_java_utf16_vs_utf8_len.py`](./challenge_06_java_utf16_vs_utf8_len.py) | 进阶 | Java `String.length()` UTF-16 码元计数（`"🔥"` 算 `2`）vs Python `len()` | [A11 · 纯 Smali 混淆分支还原](../cases/A11_smali_obfuscated_control_flow_lab/README.md) |
| **AC07** | [`challenge_07_android_der_vs_pem_pubkey.py`](./challenge_07_android_der_vs_pem_pubkey.py) | 入门 | `assets/*.der` 二进制公钥直接 `RSA.import_key(der_bytes)` 切勿 `.decode()` | [A10 · DER 公钥与 RSA 分段加密](../cases/A10_android_rsa_encrypt_long_and_keystore_lab/README.md) |
| **AC08** | [`challenge_08_unidbg_jni_method_sig.py`](./challenge_08_unidbg_jni_method_sig.py) | 进阶 | Unidbg JNI 方法签名 (`long->J` 与对象返回值 `Ljava/lang/String;`) | [A6 · Unidbg HTTP 签名微服务](../cases/A6_unidbg_emulation_http_service_lab/README.md) |
| **AC09** | [`challenge_09_java_int32_overflow_hash.py`](./challenge_09_java_int32_overflow_hash.py) | 进阶 | Java `String.hashCode()` 有符号 32 位整数溢出回绕 | [A1 · APK 体检与 JADX 静态还原](../cases/A1_apk_triage_and_jadx_static_lab/README.md) |
| **AC10** | [`challenge_10_xposed_classloader_and_guomi.py`](./challenge_10_xposed_classloader_and_guomi.py) | 高阶 | 政务国密 BouncyCastle SM2 密文顺序（`C1C3C2` `mode=1`）与 `04` 前缀 | [A9 · 政务 App 双国密 SM2/SM3/SM4](../cases/A9_android_guomi_sm2_sm4_gov_app_lab/README.md) |
| **AC11** | [`challenge_11_android_aes_gcm_tag_and_aad.py`](./challenge_11_android_aes_gcm_tag_and_aad.py) | 进阶 | Java `AES/GCM/NoPadding` 尾部 16B AuthTag 切分（`raw[:-16], raw[-16:]`）与 AAD | [A17 · Kotlin 协程与 AES-GCM](../cases/A17_android_kotlin_coroutines_and_aes_gcm_lab/README.md) |
| **AC12** | [`challenge_12_okhttp_gzip_before_vs_after_sign.py`](./challenge_12_okhttp_gzip_before_vs_after_sign.py) | 进阶 | OkHttp `Gzip + Protobuf` 签名顺序（对原始 Protobuf 签名，再压缩发包） | [A16 · OkHttp Gzip + Protobuf](../cases/A16_android_okhttp_gzip_and_protobuf_wire_lab/README.md) |
| **AC13** | [`challenge_13_ios_cccrypt_pkcs7_and_iv.py`](./challenge_13_ios_cccrypt_pkcs7_and_iv.py) | 入门 | iOS `CCCrypt(kCCAlgorithmAES128, PKCS7)` 显式 IV vs 全 0 默认 IV | [A8 · App 抓包与 iOS CCCrypt 互通](../cases/A8_app_capture_tls_and_ios_bridge_lab/README.md) |
| **AC14** | [`challenge_14_kotlin_null_and_enum_serialize.py`](./challenge_14_kotlin_null_and_enum_serialize.py) | 入门 | Kotlin Gson 默认省略 `null` 字段 vs Python `json.dumps` 保留 `null` | [A17 · Kotlin 协程与 AES-GCM](../cases/A17_android_kotlin_coroutines_and_aes_gcm_lab/README.md) |
| **AC15** | [`challenge_15_native_crc32_signed_int_trap.py`](./challenge_15_native_crc32_signed_int_trap.py) | 高阶 | Native JNI `jint` 有符号 32 位 CRC32 负数与 ARM64 小端 `<I` 打包 | [A18 · Native SO RC4 + 小端 CRC32](../cases/A18_android_jni_dynamic_so_rc4_and_crc32_lab/README.md) |
| **AC16** | [`challenge_16_flutter_dio_canonical_json.py`](./challenge_16_flutter_dio_canonical_json.py) | 入门 | Flutter Dart `jsonEncode` 紧凑 UTF-8 中文 vs Python 默认 `json.dumps` | [A21 · Flutter 与 Dart Dio 签名](../cases/A21_android_flutter_dart_and_native_http_lab/README.md) |
| **AC17** | [`challenge_17_android_grpc_5byte_prefix.py`](./challenge_17_android_grpc_5byte_prefix.py) | 进阶 | 移动端 `gRPC` 5 字节帧头 (`[flags 1B][len 4B BE]`) 剥离陷阱 | [A22 · 移动端 gRPC 5 字节帧头](../cases/A22_android_grpc_and_http2_mobile_api_lab/README.md) |
| **AC18** | [`challenge_18_native_custom_b64_table.py`](./challenge_18_native_custom_b64_table.py) | 入门 | Native SO 自定义 Base64 码表（`str.maketrans` 映射回标准表） | [A23 · 自定义 Base64 与魔改 MD5](../cases/A23_android_jni_whitebox_and_custom_base64_so_lab/README.md) |
| **AC19** | [`challenge_19_ios_keychain_base64_and_nonce.py`](./challenge_19_ios_keychain_base64_and_nonce.py) | 进阶 | iOS Swift `CryptoKit` `SealedBox.combined` (`nonce12 \|\| ct \|\| tag16`) 三段切片 | [A26 · Swift CryptoKit 与 Keychain](../cases/A26_ios_swift_crypto_and_ecdh_keychain_lab/README.md) |
| **AC20** | [`challenge_20_dex_uleb128_and_signed_shift.py`](./challenge_20_dex_uleb128_and_signed_shift.py) | 高阶 | Java / Dalvik 无符号右移 `>>>` (`ushr-int`) vs Python 算术右移 `>>` | [A23 · 自定义 Base64 与魔改 MD5](../cases/A23_android_jni_whitebox_and_custom_base64_so_lab/README.md) |
| **AC21** | [`challenge_21_hermes_and_rn_unicode_escape.py`](./challenge_21_hermes_and_rn_unicode_escape.py) | 入门 | React Native `encodeURIComponent` (`%20`) + UTF-8 JSON vs `urlencode` (`+`) | [A27 · React Native 与 Hermes 识别](../cases/A27_android_react_native_hermes_and_jsbundle_lab/README.md) |
| **AC22** | [`challenge_22_okhttp_clock_skew_and_nonce.py`](./challenge_22_okhttp_clock_skew_and_nonce.py) | 进阶 | `+35s` 远端时钟漂移 (`401 clock_skew`) 与重试复用 `X-Nonce` (`409`) | [A29 · OkHttp CookieJar 与 JWT 续签](../cases/A29_android_retrofit_okhttp_cookie_and_refresh_lab/README.md) |
| **AC23** | [`challenge_23_android_axml_utf8_vs_utf16.py`](./challenge_23_android_axml_utf8_vs_utf16.py) | 高阶 | 二进制 AXML 字符串池 `UTF-8` 标志 (`0x0100`) 误按 `UTF-16LE` 解码乱码 | [A30 · 第 30 关多 App 插件 SDK 压轴](../cases/A30_android_30th_mastery_polyglot_sdk_capstone_lab/README.md) |
| **AC24** | [`challenge_24_java_hmac_key_charset_trap.py`](./challenge_24_java_hmac_key_charset_trap.py) | 入门 | Java `SecretKeySpec(hexKey.getBytes("UTF-8"))` (32B) vs `bytes.fromhex` (16B) | [A2 · OkHttp3 拦截器 HMAC](../cases/A2_java_hmac_okhttp_interceptor_lab/README.md) |
| **AC25** | [`challenge_25_ios_nsdata_hex_and_url_safe.py`](./challenge_25_ios_nsdata_hex_and_url_safe.py) | 入门 | iOS `NSData` 大写 Hex (`%02X`) 与无 `=` 填充 URL-Safe Base64 | [A14 · iOS ObjC 与 Frida RPC](../cases/A14_ios_frida_objc_rpc_and_swift_sign_lab/README.md) |

---

## 3. 配套仿真台与 30 关毕业总控导航

- 零手机仿真工作台：[playground/README.md（8 关交互式安卓逆向仿真台）](../playground/README.md)
- 30 关毕业指南：[08 · 跨平台 RN 与 Unity 结构认知、App 抓包体检及 30 关毕业总览](../docs/08_跨平台RN与Unity结构认知与App抓包体检及30关毕业总览.md)
- 全套速查总表：[06 · 安卓与 iOS 逆向 20 天打卡表与全套案例速查总表](../docs/06_安卓与iOS逆向20天打卡表与全套20案例速查总表.md)
- AI 毕业总典：[19 · 安卓与 iOS 全栈 30 关毕业提示词总典](../../03_prompts/19_安卓与iOS全栈30关毕业提示词总典_抓包体检与跨平台与SDK.md)
- 安卓模块主页：[05_android_reverse/README.md](../README.md)
