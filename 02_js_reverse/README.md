# JS 逆向学习、脚手架与标准算法工具箱（`02_js_reverse`）

> 本模块面向 **零基础小白到商业爬虫实战**，已建成 **18 篇体系化保姆级详解与精讲手册 + 10 关本地离线 Chrome F12 实操演练靶场 + 整站 `.har` 分析器 / 1 秒盲测解密神器 `cipher_trial.py` / 7-Pass Babel AST 工作台 `ast_workbench.js` + 高性能持久 Node 签名管道 + 5 大标准加解密 Python/Node 对照模板 + L1–L65 六十五关全栈可运行实战实验室 + 30 关交互式排错闯关场 + 一键学习助手 CLI**。成熟还原的签名与加解密模块可直接对接 [`../01_crawler_starter/`](../01_crawler_starter/README.md) 用于日常采集与项目交付。

---

## 一、1 分钟快速上手（新环境开箱即用）

> 本模块与仓库根目录共享 `.venv`（Python 3.12），Node 依赖安装在 `02_js_reverse/node_modules/`（已被根 `.gitignore` 忽略）。

```powershell
# 1. 安装 Python 侧加密依赖（含 pycryptodome / cryptography / gmssl）
uv pip install --python .venv/Scripts/python.exe -r 02_js_reverse/requirements.txt

# 2. 安装 Node.js 侧加密与 AST 依赖（crypto-js / sm-crypto / node-forge / @babel/*）
cd 02_js_reverse
npm install
cd ..

# 3. 一键全仓库健康体检 & 资产盘点（快速版含 HAR/盲测解密/AST工作台/10 关靶场自测；加 --full 顺带跑全量算法与 30 关闯关）
.venv/Scripts/python.exe 02_js_reverse/tools/reverse_doctor.py
.venv/Scripts/python.exe 02_js_reverse/tools/reverse_doctor.py --full

# 4. 启动本地离线 Chrome F12 实操靶场（浏览器打开 http://127.0.0.1:8765 练 10 关真 F12 调试）
.venv/Scripts/python.exe 02_js_reverse/playground/playground_server.py

# 5. 一键回归验证全部 L1–L65 实战案例（离线时可加 --skip-network 跑 62 个本地实验室）
.venv/Scripts/python.exe 02_js_reverse/tools/run_all_cases.py

# 6. 小白学习路线秒查助手（按关键词 / 难度阶段 / 第 1~30 天打卡推荐）
.venv/Scripts/python.exe 02_js_reverse/tools/study_tracker.py --topic 国密
.venv/Scripts/python.exe 02_js_reverse/tools/study_tracker.py --day 1
```

---

## 二、模块目录导航（全量文件总览）

```text
02_js_reverse/
├── README.md                                  # 本文件：总入口、环境配置、工具包与开源工具指南
├── package.json / requirements.txt            # Node.js 与 Python 加密/AST 依赖清单
│
├── playground/                                # 【100% 本地离线 Chrome F12 实操演练靶场（10 关满配版）】
│   ├── README.md                              # 1 行启动 + 10 关 F12 实操任务清单（零封号/零验证码/零 CDN/零 .wasm 落地）
│   ├── playground_server.py                   # 本地服务（默认 127.0.0.1:8765，支持 --self-test 自动验证 10/10 关）
│   └── static/                                # index.html + app_drills.js + mini_webpack.js + obf_drill.js + wasm_drill.js
│
├── docs/                                      # 【体系化保姆级文档、精讲集与总控矩阵（00–17）】
│   ├── 00_JS逆向总览与小白学习路线.md          # 先看这份：大白话全景图 + 6 阶段路线 + 高 ROI 看课清单
│   ├── 01_40讲课程全景与资料索引.md            # 40 讲录播 + AI 逆向课 + 作业合集 + 本地工具箱索引
│   ├── 02_小白零基础入门到实战阶梯教程.md      # 手把手通关教程 + 接入 01_crawler_starter 指南
│   ├── 03_前端发包与异步调试保姆级详解.md      # 7 个逆向怪语法 + XHR/fetch/Axios 拦截器 + 异步跟栈 QA
│   ├── 04_加密算法识别与参数定位实战手册.md    # 30 秒密文体检表 + 6 大商业加密架构 + 5 分钟定位决策树
│   ├── 05_混淆反混淆与补环境深度指南.md        # 6 层混淆图鉴 + Babel AST 原理 + Node 补环境与原型链排坑
│   ├── 06_微信小程序WebSocket与商业接单避坑指南.md          # WS/Protobuf + Cookie 分诊 + 小程序逆向地图 + 接单报价与面试
│   ├── 07_现代前端加密新趋势_WebCrypto与GraphQL与高并发工程化.md  # WebCrypto AES-GCM + 二进制魔数 + GraphQL + JS位运算6坑 + 高并发选型
│   ├── 08_JS逆向30天新手成长打卡表与自测题库.md             # 30 天每日通关打卡计划 + 30 道综合自测题（含解析）
│   ├── 09_前端代码速读字典_逆向高频JS语法与API图鉴.md       # 36 个逆向怪语法与 Web/Node 核心 API 人话查字典
│   ├── 10_全套29个实战案例索引与按需求速查矩阵.md           # 终极总控速查矩阵（已持续扩充索引全部 L1–L65 + C01–C30 + 10关靶场 + docs 00–17）
│   ├── 11_现代Web前端进阶_Vite与SSE与MessagePack与状态存储逆向指南.md  # Vite ESM + SSE 加密流 + Multipart + 时钟漂移 + MessagePack + Storage 密钥链
│   ├── 12_新手逐行读代码精讲集_5段真实混淆签名源码拆解.md   # 5 段真实压缩/混淆签名 JS 逐行中文拆解与变量还原
│   ├── 13_浏览器F12实操演练指南与进阶协议专题.md            # 离线 F12 靶场 Drills 1–4 手册 + SigV4 / ECDSA / iframe / WASM 内存 / CRC32
│   ├── 14_非标算法与企业协议专题_RC4与XXTEA与gRPC-Web与NDJSON.md  # 离线靶场 Drills 5–8 详解 + RC4 / XXTEA / gRPC-Web / Chunked NDJSON / 指纹边界
│   ├── 15_实战进阶补充_HAR整站分析与SourceMap与冷门加密排坑.md    # har_analyzer 整站抓包过滤 + 靶场 Drills 9–10 + PKCE/Ed25519/AES-CFB/Protobuf/SourceMap
│   ├── 16_盲测解密与高阶专题_JWE与scrypt与SVG数据与插件化架构.md  # cipher_trial 1秒盲测解密 + JWE(RFC7516)/scrypt/递归规范化/SVG防爬/多站插件SDK
│   └── 17_进阶密码与AST工作台_SHA3与EtM与RawDeflate与Digest认证.md  # ast_workbench 7-Pass 工作台 + SHA3/BLAKE2s/Encrypt-then-MAC/Raw Deflate/HTTP Digest
│
├── notes/                                     # 【速查手册】
│   └── 01_DevTools调试与Hook速查手册.md        # F12 抓包、断点、调用栈、Hook 调试口袋手册
│
├── toolkit/                                   # 【JS 逆向核心脚手架、整站 HAR 分析与盲测/AST 工具包（13 件套）】
│   ├── __init__.py                            # 工具包统一导出
│   ├── node_runner.py                         # Python subprocess 单次调 Node.js（UTF-8 JSON，替代 PyExecJS）
│   ├── node_sign_server.py                    # 高性能常驻 NDJSON Node 签名管道（PersistentNodeWorker，千页提速 100x+）
│   ├── curl_to_spec.py                        # Chrome Copy as cURL 一键解析 + 自动脱敏 + 加密指纹体检 + AI 交接卡
│   ├── har_analyzer.py                        # Chrome Save all as HAR 整站过滤 + 100% 脱敏 + Cookie 分诊 + 链路追踪 + AI 报告
│   ├── cipher_trial.py                        # 1 秒盲测解密神器（AES 6模式/DES/SM4/RC4/XXTEA × 编码/填充/自动解压 + 吐代码）
│   ├── crypto_identifier.py                   # 小白加密密文/签名一键指纹识别工具（Top-3 算法推断）
│   ├── diff_debugger.py                       # 3 分钟 First Divergence 联调排错助手（10 大差异排查）
│   ├── hook_snippets.js                       # Chrome DevTools 调试观察 Hook 库（Cookie/XHR/fetch/JSON/Base64/WS）
│   ├── webpack_loader_template.js             # Webpack 加载器扣取与 Node 导出教学模板
│   ├── env_proxy_template.js                  # ES6 Proxy 浏览器环境属性访问观察模板
│   ├── ast_deobf_starter.js                   # Babel AST 混淆代码可读性还原入门脚本
│   ├── ast_workbench.js                       # 模块化 7-Pass Babel AST 反混淆工作台（可开关 Pass + JSON 指标 + 语义等价自测）
│   └── check_js_env.py                        # 一键环境体检脚本
│
├── tools/                                     # 【工程效率命令行（5 件套）】
│   ├── reverse_doctor.py                      # 全仓库 JS 逆向健康体检 & 学习资产总览面板（支持 --full）
│   ├── study_tracker.py                       # 学习路线关键词检索 + 难度分级 + 30 天每日任务推荐 CLI
│   ├── new_case.py                            # 5 秒新建 cases/<name>/ 标准三件套脚手架
│   ├── run_all_cases.py                       # L1–L65 全案例自动一键回归运行器（支持 --only / --skip-network）
│   └── setup_oss_tools.py                     # 成熟 GitHub 开源逆向工具检查与外部目录安装器
│
├── algorithms/                                # 【5 大标准加解密 Python & Node.js 对照库】
│   ├── 01_encoding_base64_url.py / .js        # Base64 / URL-Safe / 魔改码表 / Hex / encodeURIComponent
│   ├── 02_hash_md5_sha_hmac.py / .js          # MD5(32/16/B64) / SHA1 / SHA256 / SHA512 / HMAC
│   ├── 03_symmetric_aes_des.py / .js          # AES-128/256 (CBC/ECB) / DES / 3DES (PKCS7)
│   ├── 04_asymmetric_rsa.py / .js             # RSA PKCS#1 v1.5 / RSA-OAEP / RSA-SHA256 签名验签
│   ├── 05_guomi_sm2_sm3_sm4.py / .js          # 国密 SM2(C1C3C2) / SM3 / SM4(ECB & CBC)
│   └── test_all_algorithms.py                 # 一键运行全部 5 组对照 + 非对称双向交叉解密验算
│
├── challenges/                                # 【30 关交互式排错闯关场（新手亲手修 Bug）】
│   ├── README.md                              # 闯关说明与 C01–C30 关卡导航
│   ├── grade_challenges.py                    # 自动判分器（--mode=buggy 自动联动 diff_debugger / --mode=solution）
│   └── challenge_01..30_*.py (+ .js/.mjs)     # 覆盖 30 个商业逆向最高频真实翻车 Bug
│
└── cases/                                     # 【由简到难 L1 -> L65 六十五关全栈可运行实战实验室】
    ├── L1_spa2_sha1_token/                    # L1：公开靶场 spa2（Base64 + SHA1 动态 token）
    ├── L2_spa6_obfuscated_token/              # L2：公开靶场 spa6（混淆 JS 签名逆向）
    ├── L3_aes_request_response_lab/           # L3：本地 AES-CBC 请求签名 + 响应体解密实验
    ├── L4_webpack_bundle_lab/                 # L4：本地 Webpack 多模块加载器扣取实验
    ├── L5_spa14_wasm_encrypt/                 # L5：公开靶场 spa14（WebAssembly .wasm 加密调用）
    ├── L6_dynamic_header_hmac_lab/            # L6：动态请求头键名 + Canonical String 双重 HMAC-SHA512
    ├── L7_rsa_long_and_hybrid_lab/            # L7：两步拉动态公钥 + MD5 + RSA encryptLong 分段加密
    ├── L8_guomi_sm2_sm4_gov_lab/              # L8：政企双国密 SM3 + SM2(C1C3C2) 请求 + SM4-CBC 响应解密
    ├── L9_ob_ast_deobfuscation_lab/           # L9：OB 混淆 + while-switch 控制流平坦化多 Pass Babel AST 还原
    ├── L10_proxy_env_patch_lab/               # L10：Node 补环境 + 原型链/toString 检测 + Proxy 探测修复
    ├── L11_local_rpc_ws_lab/                  # L11：本地 WebSocket RPC 逃课架构（零额外依赖跑通端到端）
    ├── L12_websocket_protobuf_lab/            # L12：WebSocket 建链加签 + Protobuf 二进制帧实时解析
    ├── L13_async_webpack_chunk_lab/           # L13：多 Chunk 异步 Webpack + 自动模块收集器（24 -> 4 模块剪枝）
    ├── L14_mini_jsvmp_anatomy_lab/            # L14：JSVMP 零恐惧入门：字节码解剖 + 指令插桩日志还原
    ├── L15_commercial_order_e2e_lab/          # L15：商业接单端到端闭环（JS 逆向 + 01_crawler_starter 导出 Excel）
    ├── L16_cookie_triage_and_js_cookie_lab/   # L16：Cookie 反爬分诊（HttpOnly vs document.cookie 前端加密）
    ├── L17_custom_base64_and_mod_hash_lab/    # L17：魔改算法应对（自定义 Base64 码表 + 魔改初始向量 MD5）
    ├── L18_high_concurrency_sign_pool_lab/    # L18：高并发工程化（本地 Node HTTP 签名服务 + asyncio 并发 20 页压测）
    ├── L19_jwt_nonce_replay_lab/              # L19：现代 SPA 认证（JWT 解析 + Nonce 防重放 409 + 401 自动续签）
    ├── L20_webcrypto_aes_gcm_promise_lab/     # L20：Web Crypto API（crypto.subtle PBKDF2 + AES-256-GCM 异步加解密）
    ├── L21_gzip_binary_response_lab/          # L21：二进制响应与压缩嵌套（AES-CBC + Gzip 1f8b / Zlib 789c 双向还原）
    ├── L22_graphql_signed_query_lab/          # L22：GraphQL 单入口多 operationName + Persisted Query + 加密 variables
    ├── L23_anti_debug_study_lab/              # L23：反调试防御机制认知与安全观测教学（DevTools 调试技巧）
    ├── L24_font_woff_and_css_offset_lab/      # L24：动态字体映射 (PUA 码点 + 字形轮廓指纹) + CSS 坐标偏移还原
    ├── L25_canvas_tile_descramble_lab/        # L25：Canvas 切片混淆内容图片 + JS 种子洗牌算法逆向重组（Pillow）
    ├── L26_jsonp_and_aes_ctr_stream_lab/      # L26：电商 H5 JSONP 回调加签 + AES-128-CTR 流模式无填充加解密
    ├── L27_envelope_oaep_gcm_lab/             # L27：企业级信封加密（RSA-OAEP-SHA256 包装会话密钥 + AES-256-GCM 双向加解密）
    ├── L28_gov_bidding_capstone_lab/          # L28：毕业靶场 A（Webpack 动态 portal-sign + AES-CBC + PersistentNodeWorker 5 页采集）
    ├── L29_multi_field_guomi_capstone_lab/    # L29：毕业压轴靶场 B（X-Uuid + SM3 + SM2 C1C3C2 + SM4-CBC 双模式全链路）
    ├── L30_sse_stream_encrypted_chunks_lab/   # L30：SSE (text/event-stream) 流式分片加密解析与 Last-Event-ID 断线续传
    ├── L31_multipart_upload_sign_lab/         # L31：Multipart/Form-Data 文件上传接口 + 文件二进制 SHA256 签名链
    ├── L32_vite_esm_bundle_lab/               # L32：现代 Vite / Rollup ES Module (.mjs) 打包识别与动态 import 桥接
    ├── L33_time_window_clock_skew_lab/        # L33：严格时间窗 + 本地时钟漂移自校准（服务端 Date 头 / 时间接口偏移）
    ├── L34_msgpack_binary_api_lab/            # L34：MessagePack 二进制序列化协议解析与原始字节流 HMAC 签名
    ├── L35_storage_stateful_key_lab/          # L35：localStorage / sessionStorage 跨页动态初始化密钥链 Hook 追踪
    ├── L36_web_worker_postmessage_lab/        # L36：Web Worker 多线程加密卸载 + postMessage 跨线程 Hook 拦截
    ├── L37_ecdh_chacha20_poly1305_lab/        # L37：2026 前沿现代套件（ECDH P-256 + HKDF-SHA256 + ChaCha20-Poly1305）
    ├── L38_proxy_and_comma_obf_lab/           # L38：非 OB 进阶混淆（Proxy 动态键名陷阱 + 逗号表达式 SequenceExpression AST 展开）
    ├── L39_encrypted_cursor_checkpoint_lab/   # L39：瀑布流加密不透明游标 next_cursor + 断线续采 Checkpoint 实战
    ├── L40_grand_capstone_full_pipeline_lab/  # L40：40 讲终极毕业大满贯（时钟校准 + Init + Vite ESM + 持久管道 + GCM + 游标 + Excel 交单）
    ├── L41_hmac_aws_sigv4_style_lab/          # L41：云厂商/大厂多级派生 HMAC（AWS SigV4 / 腾讯云 TC3 风格规范串与 3 级密钥派生）
    ├── L42_ecdsa_p256_client_sign_lab/        # L42：客户端 ECDSA (P-256) 数字签名与 ASN.1 DER ↔ IEEE P1363 (r||s) 格式转换
    ├── L43_nested_iframe_postmessage_lab/     # L43：跨域嵌套 iframe 与 window.postMessage 双向通信签名监听
    ├── L44_wasm_memory_string_glue_lab/       # L44：WASM 线性内存 (WebAssembly.Memory / HEAPU8) 字符串读写胶水代码原理
    ├── L45_crc32_xor_custom_binary_frame_lab/ # L45：自定义二进制封包（DataView vs Python struct + CRC32 尾部校验与流解包）
    ├── L46_hmac_body_stream_chunked_lab/      # L46：Transfer-Encoding: chunked + 逐行加密 NDJSON 流式响应解析
    ├── L47_browser_fingerprint_canvas_audio_study_lab/  # L47：浏览器指纹哈希原理认知与隔离 Proxy 观测（严守合规边界）
    ├── L48_grpc_web_text_frame_lab/           # L48：gRPC-Web (application/grpc-web-text) 5 字节帧头 + Protobuf + Trailer 拆包
    ├── L49_rc4_and_xxtea_legacy_crypto_lab/   # L49：非标老旧密码 RC4 (256B S-Box) 与 XXTEA (0x9E3779B9) 双语还原
    ├── L50_ultimate_polyglot_50th_milestone_lab/  # L50：50 关黄金收官压轴（多协议融合 + 全栈交付终极演练）
    ├── L51_oauth2_pkce_spa_flow_lab/          # L51：现代 SPA 授权流 OAuth2 + PKCE (S256 无填充 Base64URL) + state 全链路
    ├── L52_ed25519_detached_sig_lab/          # L52：新一代确定性非对称签名 Ed25519 (Web3/API 网关) 双语 64B 零误差校验
    ├── L53_aes_cfb_ofb_and_zero_padding_lab/  # L53：冷门对称模式 AES-128-CFB (segment_size=128) / OFB + ZeroPadding 排坑
    ├── L54_protobuf_repeated_and_varint_signed_lab/  # L54：Protobuf 进阶线型编码（ZigZag sint32 + packed repeated + float/double）
    ├── L55_sourcemap_and_minified_diff_lab/   # L55：SourceMap (.js.map Base64-VLQ) 源码还原与网站 v1 -> v2 改版 15 秒热修
    ├── L56_jwe_compact_serialization_lab/     # L56：RFC 7516 5 段式 JWE (RSA-OAEP-256 + A256GCM + Protected Header AAD) 双向互通
    ├── L57_scrypt_argon2_client_kdf_lab/      # L57：客户端慢哈希 scrypt (N/r/p) 密钥派生 + AES-256-GCM 跨语言对齐
    ├── L58_hmac_replay_sliding_nonce_batch_lab/  # L58：嵌套 JSON/数组递归深度规范化签名 + Idempotency-Key 幂等批量查询
    ├── L59_svg_path_and_css_sprite_data_lab/  # L59：图表防爬 SVG <path d="M...L..."> 折线数值反算 + CSS Sprite 图标偏移映射
    ├── L60_multi_tenant_plugin_sdk_capstone_lab/  # L60：第 60 关多站点插件化逆向签名 SDK (SignerRegistry) + 三租户统一回归架构
    ├── L61_bip_hkdf_and_hmac_sha512_256_lab/  # L61：新一代 64 位哈希 SHA3-256 / HMAC-SHA3-256 与 BLAKE2s-256 跨语言对齐
    ├── L62_cbc_hmac_encrypt_then_mac_lab/     # L62：单字段打包密文 Encrypt-then-MAC (IV[16B] || CT || HMAC[32B]) 先验 MAC 拆解
    ├── L63_brotli_and_deflate_raw_stream_lab/ # L63：二进制压缩三连坑 Deflate Raw (wbits=-15) vs Zlib vs Gzip + AES 嵌套
    ├── L64_http_digest_and_hawk_auth_lab/     # L64：质询-应答认证头 HTTP 401 WWW-Authenticate: Digest (RFC 7616) + nc 防重放
    └── L65_client_replay_test_harness_capstone_lab/  # L65：交付前自动化回归质检（ast_workbench + cipher_trial + Golden Fixture）
```

> 配套 AI 协同武器库（`03_prompts/`，共 14 份完整提示词体系）：
> - [`../03_prompts/02_JS逆向专项AI提示词库.md`](../03_prompts/02_JS逆向专项AI提示词库.md)（11 套直接可复制给 AI 的逆向分析提示词 + 红黄绿灯速查表）
> - [`../03_prompts/03_JS逆向分场景AI实战案例集.md`](../03_prompts/03_JS逆向分场景AI实战案例集.md)（6 大商业高频场景多轮对话实战脚本 + 脱敏清单 + 8 个神级追问话术）
> - [`../03_prompts/04_JS逆向AI提示词速查卡与报错急救手册.md`](../03_prompts/04_JS逆向AI提示词速查卡与报错急救手册.md)（1 分钟场景选卡表 + 新手 15 大高频报错 AI 急救包 + 接单前可行性/报价提示词）
> - [`../03_prompts/05_AI逆向高阶工程与架构协同提示词.md`](../03_prompts/05_AI逆向高阶工程与架构协同提示词.md)（8 套现代前端与高并发工程化提示词 + 全链路 AI 协同工作台）
> - [`../03_prompts/06_AI逆向端到端实战脚本库_从Copy_as_cURL到交单.md`](../03_prompts/06_AI逆向端到端实战脚本库_从Copy_as_cURL到交单.md)（Copy as cURL -> `curl_to_spec.py` -> 5 大行业端到端交单流水线 + 交单前 10 项自检）
> - [`../03_prompts/07_AI逆向架构师指南_复杂前端排障与团队SOP.md`](../03_prompts/07_AI逆向架构师指南_复杂前端排障与团队SOP.md)（6 套 Vite/SSE/Multipart/时钟漂移/MessagePack/Storage 模板 + 长期运维与改版排障 SOP）
> - [`../03_prompts/08_AI辅助代码精读与逐行反编译提示词指南.md`](../03_prompts/08_AI辅助代码精读与逐行反编译提示词指南.md)（6 套逐行反编译与苏格拉底式逆向私教模板 + 提示词总览地图）
> - [`../03_prompts/09_AI逆向进阶协议与浏览器联调实战提示词.md`](../03_prompts/09_AI逆向进阶协议与浏览器联调实战提示词.md)（离线 F12 靶场实时联调教练 + SigV4/ECDSA/iframe/WASM 内存/CRC32 封包 6 大模板）
> - [`../03_prompts/10_AI逆向非标算法与全栈50关毕业提示词总典.md`](../03_prompts/10_AI逆向非标算法与全栈50关毕业提示词总典.md)（NDJSON/指纹边界/gRPC-Web/RC4-XXTEA/Drills 5–8 私教/面试作品集 6 大模板 + 11 份总典导航）
> - [`../03_prompts/11_AI逆向HAR整站分析与改版热修提示词手册.md`](../03_prompts/11_AI逆向HAR整站分析与改版热修提示词手册.md)（整站 HAR 链路分析/PKCE-Ed25519/AES-CFB-ZeroPadding/Protobuf 进阶/SourceMap 改版热修/Drills 9–10 私教 6 大模板）
> - [`../03_prompts/12_AI逆向盲测解密与插件化多站交付提示词指南.md`](../03_prompts/12_AI逆向盲测解密与插件化多站交付提示词指南.md)（盲测解密封装/JWE-scrypt/递归规范化/SVG 反算/多站插件 SDK 重构/60 关冲刺课表 6 大模板 + 13 册总库速查）
> - [`../03_prompts/13_AI逆向AST多Pass流水线与冷门认证提示词指南.md`](../03_prompts/13_AI逆向AST多Pass流水线与冷门认证提示词指南.md)（AST 定制新 Pass/SHA3-BLAKE2s/Encrypt-then-MAC/Raw Deflate/HTTP Digest/Golden Fixture 回归包 6 大模板 + 14 册索引）

---

## 三、推荐学习路径（先在 10 关离线 F12 靶场练手，再走 65 关！）

> - **新手第一站（强推！）**：先启动 [`playground/README.md`](./playground/README.md) 本地离线 10 关 Chrome F12 靶场，对照 [`docs/13_浏览器F12实操演练指南与进阶协议专题.md`](./docs/13_浏览器F12实操演练指南与进阶协议专题.md)、[`docs/14_非标算法与企业协议专题_RC4与XXTEA与gRPC-Web与NDJSON.md`](./docs/14_非标算法与企业协议专题_RC4与XXTEA与gRPC-Web与NDJSON.md) 与 [`docs/15_实战进阶补充_HAR整站分析与SourceMap与冷门加密排坑.md`](./docs/15_实战进阶补充_HAR整站分析与SourceMap与冷门加密排坑.md) 亲手点通 10 关真 F12 调试！
> - **按线索/行业秒查案例**：打开 [`docs/10_全套29个实战案例索引与按需求速查矩阵.md`](./docs/10_全套29个实战案例索引与按需求速查矩阵.md)（已持续同步涵盖全部 L1–L65 案例与 C01–C30 闯关），或直接跑 `tools/study_tracker.py --topic <关键词>`！
> - **看懂怪语法与每天打卡**：翻 [`docs/09_前端代码速读字典_逆向高频JS语法与API图鉴.md`](./docs/09_前端代码速读字典_逆向高频JS语法与API图鉴.md)、[`docs/12_新手逐行读代码精讲集_5段真实混淆签名源码拆解.md`](./docs/12_新手逐行读代码精讲集_5段真实混淆签名源码拆解.md) 与 [`docs/08_JS逆向30天新手成长打卡表与自测题库.md`](./docs/08_JS逆向30天新手成长打卡表与自测题库.md)！

1. **建立全局认知 + 离线 F12 动手热身**：先读 [`docs/00_JS逆向总览与小白学习路线.md`](./docs/00_JS逆向总览与小白学习路线.md) 与 [`docs/01_40讲课程全景与资料索引.md`](./docs/01_40讲课程全景与资料索引.md)，并在 [`playground/playground_server.py`](./playground/playground_server.py) 实操 10 关浏览器调试。
2. **吃透前端基础、F12 调试与读源码**：精读 [`docs/03_前端发包与异步调试保姆级详解.md`](./docs/03_前端发包与异步调试保姆级详解.md)、[`docs/12_新手逐行读代码精讲集_5段真实混淆签名源码拆解.md`](./docs/12_新手逐行读代码精讲集_5段真实混淆签名源码拆解.md) 与 [`notes/01_DevTools调试与Hook速查手册.md`](./notes/01_DevTools调试与Hook速查手册.md)，配合 [`toolkit/hook_snippets.js`](./toolkit/hook_snippets.js)、[`toolkit/har_analyzer.py`](./toolkit/har_analyzer.py) 与 [`toolkit/ast_workbench.js`](./toolkit/ast_workbench.js) 掌握整站降噪抓包、7-Pass AST 反混淆与异步跟栈。
3. **30 秒识破加密算法 + 1 秒盲测解密**：阅读 [`docs/04_加密算法识别与参数定位实战手册.md`](./docs/04_加密算法识别与参数定位实战手册.md)，逐个运行 `algorithms/01~05` 并用 [`toolkit/curl_to_spec.py`](./toolkit/curl_to_spec.py)、[`toolkit/har_analyzer.py`](./toolkit/har_analyzer.py)、[`toolkit/crypto_identifier.py`](./toolkit/crypto_identifier.py)、[`toolkit/cipher_trial.py`](./toolkit/cipher_trial.py) 和 [`toolkit/diff_debugger.py`](./toolkit/diff_debugger.py) 练习识别、盲测与排错。
4. **攻克高阶前端、现代协议与交付质检架构**：进阶精读 [`docs/05_混淆反混淆与补环境深度指南.md`](./docs/05_混淆反混淆与补环境深度指南.md)、[`docs/06_微信小程序WebSocket与商业接单避坑指南.md`](./docs/06_微信小程序WebSocket与商业接单避坑指南.md)、[`docs/07_现代前端加密新趋势_WebCrypto与GraphQL与高并发工程化.md`](./docs/07_现代前端加密新趋势_WebCrypto与GraphQL与高并发工程化.md)、[`docs/11_现代Web前端进阶_Vite与SSE与MessagePack与状态存储逆向指南.md`](./docs/11_现代Web前端进阶_Vite与SSE与MessagePack与状态存储逆向指南.md)、[`docs/13_浏览器F12实操演练指南与进阶协议专题.md`](./docs/13_浏览器F12实操演练指南与进阶协议专题.md)、[`docs/14_非标算法与企业协议专题_RC4与XXTEA与gRPC-Web与NDJSON.md`](./docs/14_非标算法与企业协议专题_RC4与XXTEA与gRPC-Web与NDJSON.md)、[`docs/15_实战进阶补充_HAR整站分析与SourceMap与冷门加密排坑.md`](./docs/15_实战进阶补充_HAR整站分析与SourceMap与冷门加密排坑.md)、[`docs/16_盲测解密与高阶专题_JWE与scrypt与SVG数据与插件化架构.md`](./docs/16_盲测解密与高阶专题_JWE与scrypt与SVG数据与插件化架构.md) 与 [`docs/17_进阶密码与AST工作台_SHA3与EtM与RawDeflate与Digest认证.md`](./docs/17_进阶密码与AST工作台_SHA3与EtM与RawDeflate与Digest认证.md)。
5. **L1–L65 由简到难全量通关**：结合 [`docs/02_小白零基础入门到实战阶梯教程.md`](./docs/02_小白零基础入门到实战阶梯教程.md) 逐个动手运行：
   - **基础签名与混淆（L1–L2）**：[`L1_spa2_sha1_token`](./cases/L1_spa2_sha1_token/README.md) · [`L2_spa6_obfuscated_token`](./cases/L2_spa6_obfuscated_token/README.md)
   - **对称加密、Webpack 与 WASM（L3–L5）**：[`L3_aes_request_response_lab`](./cases/L3_aes_request_response_lab/README.md) · [`L4_webpack_bundle_lab`](./cases/L4_webpack_bundle_lab/README.md) · [`L5_spa14_wasm_encrypt`](./cases/L5_spa14_wasm_encrypt/README.md)
   - **商业高频架构（L6–L8）**：[`L6_dynamic_header_hmac_lab`](./cases/L6_dynamic_header_hmac_lab/README.md) · [`L7_rsa_long_and_hybrid_lab`](./cases/L7_rsa_long_and_hybrid_lab/README.md) · [`L8_guomi_sm2_sm4_gov_lab`](./cases/L8_guomi_sm2_sm4_gov_lab/README.md)
   - **反混淆、补环境与 RPC（L9–L11）**：[`L9_ob_ast_deobfuscation_lab`](./cases/L9_ob_ast_deobfuscation_lab/README.md) · [`L10_proxy_env_patch_lab`](./cases/L10_proxy_env_patch_lab/README.md) · [`L11_local_rpc_ws_lab`](./cases/L11_local_rpc_ws_lab/README.md)
   - **进阶协议、多 Chunk 与 JSVMP（L12–L14）**：[`L12_websocket_protobuf_lab`](./cases/L12_websocket_protobuf_lab/README.md) · [`L13_async_webpack_chunk_lab`](./cases/L13_async_webpack_chunk_lab/README.md) · [`L14_mini_jsvmp_anatomy_lab`](./cases/L14_mini_jsvmp_anatomy_lab/README.md)
   - **接单闭环、Cookie 分诊与魔改降维（L15–L17）**：[`L15_commercial_order_e2e_lab`](./cases/L15_commercial_order_e2e_lab/README.md) · [`L16_cookie_triage_and_js_cookie_lab`](./cases/L16_cookie_triage_and_js_cookie_lab/README.md) · [`L17_custom_base64_and_mod_hash_lab`](./cases/L17_custom_base64_and_mod_hash_lab/README.md)
   - **现代前端、二进制与高并发工程（L18–L23）**：[`L18_high_concurrency_sign_pool_lab`](./cases/L18_high_concurrency_sign_pool_lab/README.md) · [`L19_jwt_nonce_replay_lab`](./cases/L19_jwt_nonce_replay_lab/README.md) · [`L20_webcrypto_aes_gcm_promise_lab`](./cases/L20_webcrypto_aes_gcm_promise_lab/README.md) · [`L21_gzip_binary_response_lab`](./cases/L21_gzip_binary_response_lab/README.md) · [`L22_graphql_signed_query_lab`](./cases/L22_graphql_signed_query_lab/README.md) · [`L23_anti_debug_study_lab`](./cases/L23_anti_debug_study_lab/README.md)
   - **字体/图片反爬与企业级毕业综合靶场（L24–L29）**：[`L24_font_woff_and_css_offset_lab`](./cases/L24_font_woff_and_css_offset_lab/README.md) · [`L25_canvas_tile_descramble_lab`](./cases/L25_canvas_tile_descramble_lab/README.md) · [`L26_jsonp_and_aes_ctr_stream_lab`](./cases/L26_jsonp_and_aes_ctr_stream_lab/README.md) · [`L27_envelope_oaep_gcm_lab`](./cases/L27_envelope_oaep_gcm_lab/README.md) · [`L28_gov_bidding_capstone_lab`](./cases/L28_gov_bidding_capstone_lab/README.md) · [`L29_multi_field_guomi_capstone_lab`](./cases/L29_multi_field_guomi_capstone_lab/README.md)
   - **现代前沿协议与状态密钥链（L30–L35）**：[`L30_sse_stream_encrypted_chunks_lab`](./cases/L30_sse_stream_encrypted_chunks_lab/README.md) · [`L31_multipart_upload_sign_lab`](./cases/L31_multipart_upload_sign_lab/README.md) · [`L32_vite_esm_bundle_lab`](./cases/L32_vite_esm_bundle_lab/README.md) · [`L33_time_window_clock_skew_lab`](./cases/L33_time_window_clock_skew_lab/README.md) · [`L34_msgpack_binary_api_lab`](./cases/L34_msgpack_binary_api_lab/README.md) · [`L35_storage_stateful_key_lab`](./cases/L35_storage_stateful_key_lab/README.md)
   - **多线程、现代加密、游标续采与毕业大满贯（L36–L40）**：[`L36_web_worker_postmessage_lab`](./cases/L36_web_worker_postmessage_lab/README.md) · [`L37_ecdh_chacha20_poly1305_lab`](./cases/L37_ecdh_chacha20_poly1305_lab/README.md) · [`L38_proxy_and_comma_obf_lab`](./cases/L38_proxy_and_comma_obf_lab/README.md) · [`L39_encrypted_cursor_checkpoint_lab`](./cases/L39_encrypted_cursor_checkpoint_lab/README.md) · [`L40_grand_capstone_full_pipeline_lab`](./cases/L40_grand_capstone_full_pipeline_lab/README.md)
   - **企业进阶协议专题（L41–L45）**：[`L41_hmac_aws_sigv4_style_lab`](./cases/L41_hmac_aws_sigv4_style_lab/README.md) · [`L42_ecdsa_p256_client_sign_lab`](./cases/L42_ecdsa_p256_client_sign_lab/README.md) · [`L43_nested_iframe_postmessage_lab`](./cases/L43_nested_iframe_postmessage_lab/README.md) · [`L44_wasm_memory_string_glue_lab`](./cases/L44_wasm_memory_string_glue_lab/README.md) · [`L45_crc32_xor_custom_binary_frame_lab`](./cases/L45_crc32_xor_custom_binary_frame_lab/README.md)
   - **非标算法、流式协议与 50 关黄金收官（L46–L50）**：[`L46_hmac_body_stream_chunked_lab`](./cases/L46_hmac_body_stream_chunked_lab/README.md) · [`L47_browser_fingerprint_canvas_audio_study_lab`](./cases/L47_browser_fingerprint_canvas_audio_study_lab/README.md) · [`L48_grpc_web_text_frame_lab`](./cases/L48_grpc_web_text_frame_lab/README.md) · [`L49_rc4_and_xxtea_legacy_crypto_lab`](./cases/L49_rc4_and_xxtea_legacy_crypto_lab/README.md) · [`L50_ultimate_polyglot_50th_milestone_lab`](./cases/L50_ultimate_polyglot_50th_milestone_lab/README.md)
   - **实战进阶补充与生产改版热修（L51–L55）**：[`L51_oauth2_pkce_spa_flow_lab`](./cases/L51_oauth2_pkce_spa_flow_lab/README.md) · [`L52_ed25519_detached_sig_lab`](./cases/L52_ed25519_detached_sig_lab/README.md) · [`L53_aes_cfb_ofb_and_zero_padding_lab`](./cases/L53_aes_cfb_ofb_and_zero_padding_lab/README.md) · [`L54_protobuf_repeated_and_varint_signed_lab`](./cases/L54_protobuf_repeated_and_varint_signed_lab/README.md) · [`L55_sourcemap_and_minified_diff_lab`](./cases/L55_sourcemap_and_minified_diff_lab/README.md)
   - **高阶加密、视觉反爬与多站插件架构（L56–L60）**：[`L56_jwe_compact_serialization_lab`](./cases/L56_jwe_compact_serialization_lab/README.md) · [`L57_scrypt_argon2_client_kdf_lab`](./cases/L57_scrypt_argon2_client_kdf_lab/README.md) · [`L58_hmac_replay_sliding_nonce_batch_lab`](./cases/L58_hmac_replay_sliding_nonce_batch_lab/README.md) · [`L59_svg_path_and_css_sprite_data_lab`](./cases/L59_svg_path_and_css_sprite_data_lab/README.md) · [`L60_multi_tenant_plugin_sdk_capstone_lab`](./cases/L60_multi_tenant_plugin_sdk_capstone_lab/README.md)
   - **进阶密码、压缩协议与回归质检框架（L61–L65）**：[`L61_bip_hkdf_and_hmac_sha512_256_lab`](./cases/L61_bip_hkdf_and_hmac_sha512_256_lab/README.md) · [`L62_cbc_hmac_encrypt_then_mac_lab`](./cases/L62_cbc_hmac_encrypt_then_mac_lab/README.md) · [`L63_brotli_and_deflate_raw_stream_lab`](./cases/L63_brotli_and_deflate_raw_stream_lab/README.md) · [`L64_http_digest_and_hawk_auth_lab`](./cases/L64_http_digest_and_hawk_auth_lab/README.md) · [`L65_client_replay_test_harness_capstone_lab`](./cases/L65_client_replay_test_harness_capstone_lab/README.md)
6. **亲手排错通关巩固**：进入 [`challenges/README.md`](./challenges/README.md)，用 `grade_challenges.py` 亲手修通 30 个经典翻车 Bug（`C01`–`C30`）！
7. **用 AI + 脚手架提效接单**：整站导出 `.har` 跑 `toolkit/har_analyzer.py` -> 混淆代码过 `toolkit/ast_workbench.js` 7-Pass 清理 -> 密文跑 `toolkit/cipher_trial.py` 1 秒盲测 -> 单接口 Copy as cURL 跑 `toolkit/curl_to_spec.py` -> 配合 `03_prompts/02~13` 十二件套快速交付。

---

## 四、脚手架、演练靶场、排错工具与闯关场速查

| 文件 | 用途 | 常用运行/调用示例 |
| :--- | :--- | :--- |
| [`playground/playground_server.py`](./playground/playground_server.py) | 100% 本地离线 Chrome F12 实操靶场（10 关真实断点/Hook/Webpack/JSONP/OB/GraphQL/Worker/SSE/WASM 练习，详见 [`playground/README.md`](./playground/README.md)） | `.venv/Scripts/python.exe 02_js_reverse/playground/playground_server.py` |
| [`toolkit/har_analyzer.py`](./toolkit/har_analyzer.py) | Chrome `Save all as HAR` 整站抓包一键过滤 + 100% 凭证脱敏 + Cookie 分诊 + 链路追踪 + AI 报告 | `.venv/Scripts/python.exe 02_js_reverse/toolkit/har_analyzer.py --har site.har` |
| [`toolkit/cipher_trial.py`](./toolkit/cipher_trial.py) | 1 秒盲测解密神器（自动试遍 AES 6 模式/DES/SM4/RC4/XXTEA × 编码/填充/自动解压，命中吐 Python 代码） | `.venv/Scripts/python.exe 02_js_reverse/toolkit/cipher_trial.py --cipher "<密文>" --key "<密钥>" --iv "<IV>"` |
| [`toolkit/curl_to_spec.py`](./toolkit/curl_to_spec.py) | Chrome `Copy as cURL`（Bash/CMD）一键解析 + 100% 凭证脱敏 + 加密指纹体检 + AI 交接卡 | `.venv/Scripts/python.exe 02_js_reverse/toolkit/curl_to_spec.py --file req.txt` |
| [`toolkit/node_runner.py`](./toolkit/node_runner.py) | Python 单次 subprocess 调 Node.js（UTF-8 JSON、隔离 `console.log`、自动注入 `NODE_PATH`） | `NodeRunner("sign.js").call("sign", {"page": 1})` |
| [`toolkit/node_sign_server.py`](./toolkit/node_sign_server.py) | 常驻 NDJSON 持久管道 `PersistentNodeWorker`（千页高并发提速 100x+、崩溃自愈、退出零残留） | `.venv/Scripts/python.exe 02_js_reverse/toolkit/node_sign_server.py --self-test` |
| [`toolkit/crypto_identifier.py`](./toolkit/crypto_identifier.py) | 密文 / Token / 签名指纹一键识别（输出 Top-3 推断、推荐算法脚本与 AI 模板） | `.venv/Scripts/python.exe 02_js_reverse/toolkit/crypto_identifier.py --sample "<密文>"` |
| [`toolkit/diff_debugger.py`](./toolkit/diff_debugger.py) | 3 分钟 First Divergence 联调排错（自动排查大小写/空格/URL编码/Hex与Base64/时间戳/JSON空格/SM2 `04` 前缀等 10 大坑） | `.venv/Scripts/python.exe 02_js_reverse/toolkit/diff_debugger.py --expected "浏览器值" --actual "本地值"` |
| [`toolkit/hook_snippets.js`](./toolkit/hook_snippets.js) | Chrome DevTools Snippets 调试观察 Hook 库（Cookie / XHR / fetch / JSON / Base64 / WS，支持 `DevHooks.unhookAll()`） | 粘贴到 Chrome `Sources -> Snippets` 运行后调用 `DevHooks.hookXHR("/api/", "X-Sign")` |
| [`toolkit/webpack_loader_template.js`](./toolkit/webpack_loader_template.js) | Webpack `!function(e){...}` 加载器导出模板（`window.__export_module`） | `node 02_js_reverse/toolkit/webpack_loader_template.js` |
| [`toolkit/env_proxy_template.js`](./toolkit/env_proxy_template.js) | ES6 `Proxy` 浏览器对象访问日志观察模板（自动汇总缺失属性） | `node 02_js_reverse/toolkit/env_proxy_template.js` |
| [`toolkit/ast_deobf_starter.js`](./toolkit/ast_deobf_starter.js) | Babel AST 入门反混淆（十六进制/Unicode 还原、常量折叠、下标转点号、死分支清理） | `node 02_js_reverse/toolkit/ast_deobf_starter.js` 或 `--in raw.js --out clean.js` |
| [`toolkit/ast_workbench.js`](./toolkit/ast_workbench.js) | 模块化 7-Pass Babel AST 反混淆工作台（支持 `--passes` 开关、字符串数组内联、控制流平坦化展开、逗号拆分与 `--json` 统计） | `node 02_js_reverse/toolkit/ast_workbench.js --in raw.js --out clean.js --passes all --json` |
| [`toolkit/check_js_env.py`](./toolkit/check_js_env.py) | Python + Node.js + npm + `node_runner` 一键环境体检 | `.venv/Scripts/python.exe 02_js_reverse/toolkit/check_js_env.py` |
| [`tools/reverse_doctor.py`](./tools/reverse_doctor.py) | 全仓库 JS 逆向健康体检 & 学习资产总览面板（支持快速版与 `--full` 深度版） | `.venv/Scripts/python.exe 02_js_reverse/tools/reverse_doctor.py --full` |
| [`tools/study_tracker.py`](./tools/study_tracker.py) | 小白学习路线关键词检索 + 难度分级 + 30 天每日打卡推荐 CLI | `.venv/Scripts/python.exe 02_js_reverse/tools/study_tracker.py --topic webpack` |
| [`tools/new_case.py`](./tools/new_case.py) | 5 秒生成 `cases/<name>/` 标准案例模板（支持 `node` / `webpack` / `python` 模式与 `--dry-run`） | `.venv/Scripts/python.exe 02_js_reverse/tools/new_case.py demo_api --mode node` |
| [`tools/run_all_cases.py`](./tools/run_all_cases.py) | 按 `L1..L65` 顺序自动一键回归运行全部实战案例（支持 `--list` / `--only` / `--skip-network`） | `.venv/Scripts/python.exe 02_js_reverse/tools/run_all_cases.py --skip-network` |
| [`tools/setup_oss_tools.py`](./tools/setup_oss_tools.py) | 管理成熟 GitHub 开源逆向/AST 工具，强制安装到仓库外部 `OSS_TOOLS_ROOT` | `.venv/Scripts/python.exe 02_js_reverse/tools/setup_oss_tools.py --list` |
| [`challenges/grade_challenges.py`](./challenges/grade_challenges.py) | 30 关交互式排错闯关自动判分器（详见 [`challenges/README.md`](./challenges/README.md)） | `.venv/Scripts/python.exe 02_js_reverse/challenges/grade_challenges.py --mode=buggy --show-hint` |

### 常用快速自检与排错命令

```powershell
# 1. 全仓库健康体检 + HAR 整站分析 + 1 秒盲测解密 + 7-Pass AST 工作台 + 本地 10 关靶场自测
.venv/Scripts/python.exe 02_js_reverse/tools/reverse_doctor.py --full
.venv/Scripts/python.exe 02_js_reverse/toolkit/har_analyzer.py --self-test
.venv/Scripts/python.exe 02_js_reverse/toolkit/cipher_trial.py --self-test
node 02_js_reverse/toolkit/ast_workbench.js --self-test
.venv/Scripts/python.exe 02_js_reverse/playground/playground_server.py --self-test

# 2. 学习助手秒查（按关键词 / 阶段 / 30 天打卡）
.venv/Scripts/python.exe 02_js_reverse/tools/study_tracker.py --topic 国密
.venv/Scripts/python.exe 02_js_reverse/tools/study_tracker.py --day 1

# 3. 批量运行案例回归测试（全量 L1–L65 / 局部筛选 / 离线仅跑 62 个本地实验室）
.venv/Scripts/python.exe 02_js_reverse/tools/run_all_cases.py --list
.venv/Scripts/python.exe 02_js_reverse/tools/run_all_cases.py --only L61,L62,L63,L64,L65
.venv/Scripts/python.exe 02_js_reverse/tools/run_all_cases.py --skip-network

# 4. 30 关交互式排错闯关判分
.venv/Scripts/python.exe 02_js_reverse/challenges/grade_challenges.py --mode=buggy
.venv/Scripts/python.exe 02_js_reverse/challenges/grade_challenges.py --mode=solution
```

### `node_runner.py` 与 `node_sign_server.py` 常用调用写法

```python
import sys
from pathlib import Path

sys.path.insert(0, str(Path("02_js_reverse").resolve()))
from toolkit.node_runner import NodeRunner, call_js_func, eval_js
from toolkit.node_sign_server import PersistentNodeWorker

# 1. 少量调试/单次调用：NodeRunner
runner = NodeRunner("02_js_reverse/toolkit/webpack_loader_template.js")
res = runner.call("signDemo", {"page": 1, "ts": 1700000000})

# 2. 批量采集（数百~数万页）：PersistentNodeWorker（只起 1 个常驻 Node 进程，提速 100x+）
with PersistentNodeWorker("02_js_reverse/toolkit/webpack_loader_template.js") as worker:
    batch = [worker.call("signDemo", {"page": p, "ts": 1700000000}) for p in range(1, 51)]

# 3. 一次性表达式求值
val = eval_js("Buffer.from('hello').toString('base64')")
```

---

## 五、标准加解密算法对照库（`algorithms/`）

所有 5 组模板均包含 **Python 版** 与 **Node.js 版**，支持直接打印易读表格，也支持 `--json` 供自动化比对：

| 序号 | Python 文件 | Node.js 文件 | 涵盖算法与逆向常见坑 |
| :---: | :--- | :--- | :--- |
| 01 | [`01_encoding_base64_url.py`](./algorithms/01_encoding_base64_url.py) | [`01_encoding_base64_url.js`](./algorithms/01_encoding_base64_url.js) | Base64、URL-Safe Base64、魔改 64 字符码表、Hex、`encodeURIComponent` 与 `urllib.parse.quote` 对齐 |
| 02 | [`02_hash_md5_sha_hmac.py`](./algorithms/02_hash_md5_sha_hmac.py) | [`02_hash_md5_sha_hmac.js`](./algorithms/02_hash_md5_sha_hmac.js) | MD5（32/16位/Base64）、SHA-1/256/512、HMAC-MD5/SHA256、参数排序签名模板 |
| 03 | [`03_symmetric_aes_des.py`](./algorithms/03_symmetric_aes_des.py) | [`03_symmetric_aes_des.js`](./algorithms/03_symmetric_aes_des.js) | AES-128/256 (CBC/ECB)、DES-CBC、3DES-CBC（PKCS7 填充，强调 `Utf8.parse` 避坑） |
| 04 | [`04_asymmetric_rsa.py`](./algorithms/04_asymmetric_rsa.py) | [`04_asymmetric_rsa.js`](./algorithms/04_asymmetric_rsa.js) | RSA PKCS#1 v1.5、RSA-OAEP (SHA-256)、确定性 RSA-SHA256 签名 + 双向交叉加解密 |
| 05 | [`05_guomi_sm2_sm3_sm4.py`](./algorithms/05_guomi_sm2_sm3_sm4.py) | [`05_guomi_sm2_sm3_sm4.js`](./algorithms/05_guomi_sm2_sm3_sm4.js) | 国密 SM2 (C1C3C2 `mode=1` + `04` 前缀说明)、SM3 哈希、SM4 (ECB & CBC) |

一键验算全部 5 组对照：

```powershell
.venv/Scripts/python.exe 02_js_reverse/algorithms/test_all_algorithms.py
```

---

## 六、成熟 GitHub 开源工具与本地已有工具对照

> **重要工程原则**：成熟开源工具体积大且自带 `.git`，**严禁直接 `git clone` 进本仓库内部**。请统一存放于外部目录（通过环境变量 `OSS_TOOLS_ROOT` 或 `--dest` 指定，如 `<软件目录>/js_reverse_tools`）。

### 1. 本机课程资料包中已包含的工具（`<本地资料目录>/爬虫逆向工具/`）

先检查已有本地归档，避免重复下载：

| 本地条目 | 类型 | 说明与使用建议 |
| :--- | :--- | :--- |
| `decodeObfuscator-main`（及 `.zip`） | Babel AST 开源项目 | 对应 GitHub `Tsaiboss/decodeObfuscator`：将 OB 混淆文件放入 `input/demo.js`，执行 `node main.js` 即可一键初步还原 |
| `sk-rpc.zip` | RPC 学习工具包 | Sekiro 风格浏览器 RPC 远程调用学习归档，适合理解 WebSocket RPC 桥接原理 |
| `油猴.zip` | 浏览器扩展离线包 | Tampermonkey v4.19.0 Chrome 扩展（`.crx` + 说明书），用于持久化注入调试观察脚本 |
| `WeChatOpenDevTools-Python-main.zip` | 辅助研究工具 | 微信 PC 端内置浏览器/小程序 DevTools 调试研究资料（与 `WeChatSetup.exe` 配套，仅供学习参考） |
| `node-v16.20.1-win-x64.zip` | 离线 Node 安装包 | 早期课程备份的旧版 Node.js；如本机已安装较新 LTS 版本 Node.js，无需降级使用 |

### 2. 一键检查/拉取 GitHub 成熟开源工具（`tools/setup_oss_tools.py`）

脚本内置 6 款高频开源 JS 逆向/AST 工具清单：`decodeObfuscator`、`webcrack`（现代反混淆 + Webpack 拆包神器）、`synchrony`、`v_jstools`（Chrome 调试扩展）、`js-beautify`、`sekiro-open`。

```powershell
# 查看内置开源工具清单与安装状态
.venv/Scripts/python.exe 02_js_reverse/tools/setup_oss_tools.py --list

# 检查本机 git/node/npm，并顺带扫描已有本地资料目录防止重复下载
.venv/Scripts/python.exe 02_js_reverse/tools/setup_oss_tools.py --check --local-dir "<本地资料目录>/爬虫逆向工具"

# 预览安装命令（--dry-run 不会写入任何文件）
$env:OSS_TOOLS_ROOT = "<软件目录>/js_reverse_tools"
.venv/Scripts/python.exe 02_js_reverse/tools/setup_oss_tools.py --install webcrack js-beautify --dry-run

# 确认无误后去掉 --dry-run 真正安装到外部目录
.venv/Scripts/python.exe 02_js_reverse/tools/setup_oss_tools.py --install webcrack js-beautify
```

---

## 七、AI 辅助 JS 逆向 4 步工作流与合规红线

1. **整站 HAR 降噪 + 1 秒盲测解密 + Copy as cURL 脱敏体检**：面对多接口整站先用 Chrome `Save all as HAR` 喂给 `toolkit/har_analyzer.py` 筛出 3~5 条核心 API 与前置链路，拿到疑似密钥与密文直接用 `toolkit/cipher_trial.py` 1 秒盲测出精确算法/填充/压缩配方，再右键目标请求 `Copy as cURL` 用 `toolkit/curl_to_spec.py` 自动脱敏 Cookie/Token 并精切 30–80 行核心加密片段。
2. **AI 协同拆解、AST 流水线与多站回归交付**：套用 [`../03_prompts/02_JS逆向专项AI提示词库.md`](../03_prompts/02_JS逆向专项AI提示词库.md) ~ [`../03_prompts/13_AI逆向AST多Pass流水线与冷门认证提示词指南.md`](../03_prompts/13_AI逆向AST多Pass流水线与冷门认证提示词指南.md) 十二件套拆解算法、配合 `toolkit/ast_workbench.js` 与 10 关离线靶场联调并固化回归质检包。
3. **最小化 Node 封装与 3 分钟 Diff 验算**：非标准逻辑或 Webpack/Vite 模块先精简为纯 JS，小规模用 `toolkit/node_runner.py`，批量采集直接切 `toolkit/node_sign_server.py` (`PersistentNodeWorker`)；若输出不一致，用 `toolkit/diff_debugger.py` 定位首分歧直至 100% 一致。
4. **回归验证与合规交付**：记录到 `cases/<name>/`，用 `tools/reverse_doctor.py --full` 与 `tools/run_all_cases.py` 验收，并将稳定工具函数复用进 [`../01_crawler_starter/`](../01_crawler_starter/README.md)。

> **合规红线声明**：本模块全部教程、本地靶场、脚本、闯关题与工具仅用于公开接口参数分析、标准密码学学习与合法授权的数据采集研发。**严禁收录、编写或使用任何验证码破解、滑块绕过、人机风控/WAF 绕过或未授权访问脚本，严禁在仓库内提交真实 Cookie、Token 或私密凭证。**
