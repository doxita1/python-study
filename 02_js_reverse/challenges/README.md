# JS 逆向交互式排错闯关场（`02_js_reverse/challenges`）

> 看懂教程只是第一步，**亲手修好 30 个商业接单最高频的真实 Bug**，你才算真正跨过新手门槛！
> 本闯关场精选 30 个「代码能跑但结果永远和浏览器对不上」的经典翻车现场，内置 **自动判分器 + `diff_debugger.py` 自动诊断 + 分步提示 + 可运行参考答案**。

---

## 一、怎么玩（3 步闯关流程）

```powershell
# 第 1 步：先运行 buggy 模式，直观看到 30 个真实翻车现象 + diff_debugger 自动诊断线索
.venv/Scripts/python.exe 02_js_reverse/challenges/grade_challenges.py --mode=buggy

# 第 2 步：任选一关打开对应 .py 文件，阅读注释并动手修改 `buggy_*` 函数
#         卡壳时加上 --show-hint 看官方排错提示：
.venv/Scripts/python.exe 02_js_reverse/challenges/grade_challenges.py --challenge 26 --mode=buggy --show-hint

# 第 3 步：核对全部 30 关标准参考答案（验证题库 30/30 PASS）
.venv/Scripts/python.exe 02_js_reverse/challenges/grade_challenges.py --mode=solution
```

> 改完某一关的 `buggy_*` 函数后，再次执行 `--challenge N --mode=buggy`，看到 `[PASS*]` 即表示你亲手通关！

---

## 二、30 大实战关卡总览（C01–C30）

| 关卡 | 题目文件 | 难度 | 还原的真实接单翻车 Bug | 关联实验室 / 工具 |
| :---: | :--- | :---: | :--- | :--- |
| **01** | [`challenge_01_timestamp_and_json.py`](./challenge_01_timestamp_and_json.py) | 入门 | 13 位毫秒 vs 10 位秒级时间戳 + Python `json.dumps` 默认多了空格导致 SHA-256 雪崩全错 | [`L6_dynamic_header_hmac_lab`](../cases/L6_dynamic_header_hmac_lab/README.md) · [`diff_debugger.py`](../toolkit/diff_debugger.py) |
| **02** | [`challenge_02_aes_iv_and_padding.py`](./challenge_02_aes_iv_and_padding.py) | 入门 | 把 32 位 Hex 密钥直接 `.encode("utf-8")` 误走 AES-256 + 混用 `MODE_ECB` 与 `MODE_CBC` 报 `Padding is incorrect` | [`L3_aes_request_response_lab`](../cases/L3_aes_request_response_lab/README.md) · [`03_symmetric_aes_des.py`](../algorithms/03_symmetric_aes_des.py) |
| **03** | [`challenge_03_rsa_utf8_chunk.py`](./challenge_03_rsa_utf8_chunk.py) | 入门 | RSA `encryptLong` 按字符数切片而非 UTF-8 字节数切片，中文膨胀触发 `Plaintext is too long` | [`L7_rsa_long_and_hybrid_lab`](../cases/L7_rsa_long_and_hybrid_lab/README.md) · [`04_asymmetric_rsa.py`](../algorithms/04_asymmetric_rsa.py) |
| **04** | [`challenge_04_sm2_prefix_mode.py`](./challenge_04_sm2_prefix_mode.py) | 进阶 | 国密 SM2 把带 `04` 前缀的 130 位公钥直接塞给 `gmssl` 且漏传 `mode=1` (C1C3C2)，不报错但解出乱码 | [`L8_guomi_sm2_sm4_gov_lab`](../cases/L8_guomi_sm2_sm4_gov_lab/README.md) · [`05_guomi_sm2_sm3_sm4.py`](../algorithms/05_guomi_sm2_sm3_sm4.py) |
| **05** | [`challenge_05_webpack_this_binding.py`](./challenge_05_webpack_this_binding.py) | 进阶 | Webpack 扣取对象方法单独导出丢失 `this` 上下文（[`challenge_05_webpack_module.js`](./challenge_05_webpack_module.js)），静默拼出 `undefined` 错误签名 | [`L4_webpack_bundle_lab`](../cases/L4_webpack_bundle_lab/README.md) · [`node_runner.py`](../toolkit/node_runner.py) |
| **06** | [`challenge_06_aes_gcm_tag_split.py`](./challenge_06_aes_gcm_tag_split.py) | 进阶 | Web Crypto `AES-GCM` 忘记把密文尾部 16 字节 AuthTag 拆分（`raw[:-16], raw[-16:]`），触发 `MAC check failed` | [`L20_webcrypto_aes_gcm_promise_lab`](../cases/L20_webcrypto_aes_gcm_promise_lab/README.md) · [`docs/07`](../docs/07_现代前端加密新趋势_WebCrypto与GraphQL与高并发工程化.md) |
| **07** | [`challenge_07_gzip_order_and_magic.py`](./challenge_07_gzip_order_and_magic.py) | 入门 | 对 `1f 8b` Gzip 二进制响应直接 `.decode("utf-8")` 报 `UnicodeDecodeError`（未先 `gzip.decompress`） | [`L21_gzip_binary_response_lab`](../cases/L21_gzip_binary_response_lab/README.md) |
| **08** | [`challenge_08_canonical_query_encoding.py`](./challenge_08_canonical_query_encoding.py) | 入门 | Canonical Query HMAC 签名误用 `urlencode`（空格变 `+` 而非 `%20`）且忘记按键名排序 | [`L6_dynamic_header_hmac_lab`](../cases/L6_dynamic_header_hmac_lab/README.md) · [`01_encoding_base64_url.py`](../algorithms/01_encoding_base64_url.py) |
| **09** | [`challenge_09_js_int32_bitwise_trap.py`](./challenge_09_js_int32_bitwise_trap.py) | 进阶 | JS 32 位位运算（`<<` / `^` / `>>>`）直译 Python 漏写 `& 0xFFFFFFFF`，整数无限膨胀算错签名 | [`docs/07`](../docs/07_现代前端加密新趋势_WebCrypto与GraphQL与高并发工程化.md) · [`L17_custom_base64_and_mod_hash_lab`](../cases/L17_custom_base64_and_mod_hash_lab/README.md) |
| **10** | [`challenge_10_async_promise_and_nonce.py`](./challenge_10_async_promise_and_nonce.py) | 进阶 | 异步 WebCrypto 签名（[`challenge_10_async_signer.js`](./challenge_10_async_signer.js)）漏 `await` 产出 `"[object Promise]"` + 跨页复用 `nonce` 触发重放冲突 | [`L19_jwt_nonce_replay_lab`](../cases/L19_jwt_nonce_replay_lab/README.md) · [`node_sign_server.py`](../toolkit/node_sign_server.py) |
| **11** | [`challenge_11_clock_skew_and_window.py`](./challenge_11_clock_skew_and_window.py) | 入门 | 严格时间窗接口未用 `server_offset_ms` 校准 +45s 时钟漂移，触发 `clock_skew_exceeded` 与 30s 时间槽错位 | [`L33_time_window_clock_skew_lab`](../cases/L33_time_window_clock_skew_lab/README.md) · [`docs/11`](../docs/11_现代Web前端进阶_Vite与SSE与MessagePack与状态存储逆向指南.md) |
| **12** | [`challenge_12_aes_ctr_counter_endian.py`](./challenge_12_aes_ctr_counter_endian.py) | 进阶 | `AES-128-CTR` 直接把 16 字节 IV 当 `nonce` 传给 `pycryptodome` 报错（未用 `nonce=b"", initial_value=big_endian`） | [`L26_jsonp_and_aes_ctr_stream_lab`](../cases/L26_jsonp_and_aes_ctr_stream_lab/README.md) |
| **13** | [`challenge_13_jsonp_unsafe_slice.py`](./challenge_13_jsonp_unsafe_slice.py) | 入门 | JSONP 误用 `str.strip("mtopjsonp1();")` 硬编码删字符，换回调名或值含括号即崩盘（改用最外层 `find('(')/rfind(')')`） | [`L26_jsonp_and_aes_ctr_stream_lab`](../cases/L26_jsonp_and_aes_ctr_stream_lab/README.md) |
| **14** | [`challenge_14_oaep_hash_mismatch.py`](./challenge_14_oaep_hash_mismatch.py) | 进阶 | RSA-OAEP 漏传 `hashAlgo=SHA256` 静默走默认 SHA-1，导致服务端报 `Incorrect decryption` | [`L27_envelope_oaep_gcm_lab`](../cases/L27_envelope_oaep_gcm_lab/README.md) |
| **15** | [`challenge_15_msgpack_and_binary_sign.py`](./challenge_15_msgpack_and_binary_sign.py) | 进阶 | MessagePack 二进制接口错对 `json.dumps` 文本加签，而不是对最终发出的原始二进制 bytes 计算 HMAC | [`L34_msgpack_binary_api_lab`](../cases/L34_msgpack_binary_api_lab/README.md) · [`docs/11`](../docs/11_现代Web前端进阶_Vite与SSE与MessagePack与状态存储逆向指南.md) |
| **16** | [`challenge_16_ecdh_hkdf_derivation.py`](./challenge_16_ecdh_hkdf_derivation.py) | 进阶 | ECDH (P-256) 直接使用原始共享点当对称密钥，漏跑 `HKDF-SHA256(salt, info)` 派生 | [`L37_ecdh_chacha20_poly1305_lab`](../cases/L37_ecdh_chacha20_poly1305_lab/README.md) |
| **17** | [`challenge_17_chacha20_nonce_length.py`](./challenge_17_chacha20_nonce_length.py) | 进阶 | `ChaCha20-Poly1305` 误传 16 字节 AES 风格 IV 且漏传 AAD（RFC-8439 需 12B Nonce + `.update(aad)`） | [`L37_ecdh_chacha20_poly1305_lab`](../cases/L37_ecdh_chacha20_poly1305_lab/README.md) |
| **18** | [`challenge_18_vite_esm_require_error.py`](./challenge_18_vite_esm_require_error.py) | 进阶 | 对含顶层 `await` 的 Vite ES Module（[`challenge_18_esm_helper.mjs`](./challenge_18_esm_helper.mjs)）直接 `require()` 报错，改走 [`challenge_18_esm_bridge.js`](./challenge_18_esm_bridge.js) `await import()` 桥接 | [`L32_vite_esm_bundle_lab`](../cases/L32_vite_esm_bundle_lab/README.md) · [`docs/11`](../docs/11_现代Web前端进阶_Vite与SSE与MessagePack与状态存储逆向指南.md) |
| **19** | [`challenge_19_cursor_tamper_and_dedup.py`](./challenge_19_cursor_tamper_and_dedup.py) | 入门 | 加密不透明游标 `next_cursor` 误删末尾 `==` 触发 `HTTP 400 invalid_cursor` + 跨页边界记录未去重 | [`L39_encrypted_cursor_checkpoint_lab`](../cases/L39_encrypted_cursor_checkpoint_lab/README.md) |
| **20** | [`challenge_20_storage_key_hex_vs_utf8.py`](./challenge_20_storage_key_hex_vs_utf8.py) | 入门 | `localStorage` 中 32 位 Hex 密钥误调 `.encode("utf-8")` 静默变 AES-256（应用 `bytes.fromhex()` 解成 16B AES-128） | [`L35_storage_stateful_key_lab`](../cases/L35_storage_stateful_key_lab/README.md) |
| **21** | [`challenge_21_sigv4_header_order.py`](./challenge_21_sigv4_header_order.py) | 进阶 | AWS SigV4 / TC3 `CanonicalHeaders` 保留大写 Header 名且未按字母排序导致多级 HMAC 雪崩 | [`L41_hmac_aws_sigv4_style_lab`](../cases/L41_hmac_aws_sigv4_style_lab/README.md) |
| **22** | [`challenge_22_ecdsa_der_vs_p1363.py`](./challenge_22_ecdsa_der_vs_p1363.py) | 进阶 | ECDSA P-256 直接发 70–72B ASN.1 DER 签名被要求 64B IEEE P1363 (`r||s`) 的服务端拒收 `HTTP 400` | [`L42_ecdsa_p256_client_sign_lab`](../cases/L42_ecdsa_p256_client_sign_lab/README.md) |
| **23** | [`challenge_23_xxtea_delta_and_u32.py`](./challenge_23_xxtea_delta_and_u32.py) | 进阶 | 非标密码 XXTEA (`0x9E3779B9`) 移植 Python 漏写 `& 0xFFFFFFFF` 32 位无符号掩码溢出崩溃 | [`L49_rc4_and_xxtea_legacy_crypto_lab`](../cases/L49_rc4_and_xxtea_legacy_crypto_lab/README.md) · [`docs/14`](../docs/14_非标算法与企业协议专题_RC4与XXTEA与gRPC-Web与NDJSON.md) |
| **24** | [`challenge_24_grpc_web_frame_header.py`](./challenge_24_grpc_web_frame_header.py) | 进阶 | `grpc-web-text` 解开 Base64 后漏剥 5 字节帧头 `[Flags 1B][Len 4B]` 直接喂 Protobuf 报错 | [`L48_grpc_web_text_frame_lab`](../cases/L48_grpc_web_text_frame_lab/README.md) · [`docs/14`](../docs/14_非标算法与企业协议专题_RC4与XXTEA与gRPC-Web与NDJSON.md) |
| **25** | [`challenge_25_crc32_signed_negative.py`](./challenge_25_crc32_signed_negative.py) | 入门 | CRC32 误用有符号 int32 (`crc | 0`) 产出带负号 Hex，应用 `crc & 0xFFFFFFFF` / `crc >>> 0` | [`L45_crc32_xor_custom_binary_frame_lab`](../cases/L45_crc32_xor_custom_binary_frame_lab/README.md) |
| **26** | [`challenge_26_aes_cfb_segment_size.py`](./challenge_26_aes_cfb_segment_size.py) | 进阶 | `AES-128-CFB` 踩 `pycryptodome` 默认 `segment_size=8` 坑导致乱码（必须显式传 `segment_size=128`） | [`L53_aes_cfb_ofb_and_zero_padding_lab`](../cases/L53_aes_cfb_ofb_and_zero_padding_lab/README.md) · [`cipher_trial.py`](../toolkit/cipher_trial.py) |
| **27** | [`challenge_27_pkce_base64url_padding.py`](./challenge_27_pkce_base64url_padding.py) | 入门 | `OAuth2 PKCE S256` 误用标准 `b64encode`（含 `+`/`/`/`=`）而非 43 位无填充 `Base64URL` | [`L51_oauth2_pkce_spa_flow_lab`](../cases/L51_oauth2_pkce_spa_flow_lab/README.md) |
| **28** | [`challenge_28_protobuf_zigzag_signed.py`](./challenge_28_protobuf_zigzag_signed.py) | 进阶 | Protobuf `sint32` 把 ZigZag 编码后的 `83` 当无符号正数读取（漏了 `(u >> 1) ^ -(u & 1)` 还原 `-42`） | [`L54_protobuf_repeated_and_varint_signed_lab`](../cases/L54_protobuf_repeated_and_varint_signed_lab/README.md) |
| **29** | [`challenge_29_jwe_aad_protected_header.py`](./challenge_29_jwe_aad_protected_header.py) | 进阶 | RFC 7516 5 段式 JWE AES-GCM 解密漏传第 1 段 `protected_header` ASCII 字节作为 AAD 报 `MAC check failed` | [`L56_jwe_compact_serialization_lab`](../cases/L56_jwe_compact_serialization_lab/README.md) · [`docs/16`](../docs/16_盲测解密与高阶专题_JWE与scrypt与SVG数据与插件化架构.md) |
| **30** | [`challenge_30_nested_json_canonical_sort.py`](./challenge_30_nested_json_canonical_sort.py) | 入门 | 嵌套 JSON/数组规范化签名只排顶层键，漏排内层 dict 导致 HMAC-SHA256 雪崩 | [`L58_hmac_replay_sliding_nonce_batch_lab`](../cases/L58_hmac_replay_sliding_nonce_batch_lab/README.md) · [`docs/16`](../docs/16_盲测解密与高阶专题_JWE与scrypt与SVG数据与插件化架构.md) |

---

## 三、卡壳了怎么办？

1. 运行 `--challenge N --mode=buggy --show-hint` 查看精简提示；
2. 对照 [`../../03_prompts/04_JS逆向AI提示词速查卡与报错急救手册.md`](../../03_prompts/04_JS逆向AI提示词速查卡与报错急救手册.md) 与 [`../../03_prompts/12_AI逆向盲测解密与插件化多站交付提示词指南.md`](../../03_prompts/12_AI逆向盲测解密与插件化多站交付提示词指南.md)；
3. 实在想不出时，直接翻到该题目文件下方的 `fixed_*` 函数，对比每一行和 `buggy_*` 的差异！
