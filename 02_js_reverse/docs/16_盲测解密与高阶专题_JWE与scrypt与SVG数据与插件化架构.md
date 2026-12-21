# 盲测解密与高阶专题：JWE、scrypt、SVG 视觉数据与多站插件化 SDK

> 欢迎来到本仓库 **60 关实战体系 + 30 关排错挑战** 的高阶工程收官手册！
> 本文分为两部分：第一部分教你用 [`../toolkit/cipher_trial.py`](../toolkit/cipher_trial.py) **1 秒自动盲测出精确解密配方**，彻底告别“手猜 20 种加密组合”；第二部分精讲商业级项目中的 **5 大高阶专题**（5 段式 `JWE`、`scrypt` 慢哈希、嵌套 JSON 递归签名与幂等、`SVG <path>` & CSS Sprite 视觉数据反算，以及多站点插件化 `SignerRegistry` 架构，对应 [`L56`](../cases/L56_jwe_compact_serialization_lab/README.md)–[`L60`](../cases/L60_multi_tenant_plugin_sdk_capstone_lab/README.md)）。

---

## 第一部分：用 `cipher_trial.py` 1 秒盲测出精确解密配方

小白做响应解密时最消耗心态的场景往往是：**“我明明已经在 F12 找到了密文、疑似 Key 和疑似 IV，可自己写 Python 解出来要么报 `Padding is incorrect`，要么是一坨乱码！”**

原因通常是排列组合太多：密钥是 UTF-8 还是 Hex？模式是 CBC / ECB / CFB-128 / OFB / CTR / GCM？算法是 AES / DES / SM4 / RC4 / XXTEA？填充是 PKCS7 还是 ZeroPadding？解密完里面是不是还包了一层 Gzip (`1f 8b`) / Zlib (`78 9c`)？

现在直接交给 [`../toolkit/cipher_trial.py`](../toolkit/cipher_trial.py) **1 秒全自动穷举验证**：

```powershell
# 1. 把抓到的脱敏密文和疑似 Key/IV 喂给盲测工具，命中直接打印配方 + 可复制 Python 代码！
.venv\Scripts\python.exe 02_js_reverse\toolkit\cipher_trial.py --cipher "<密文Base64或Hex>" --key "<疑似Key>" --iv "<疑似IV>"

# 2. 如果怀疑是 AES-GCM 带 AAD，可附加 --aad 参数
.venv\Scripts\python.exe 02_js_reverse\toolkit\cipher_trial.py --cipher "<密文>" --key "<Key>" --iv "<12B_IV>" --aad "<AAD>"

# 3. 跑内置 8 类典型密文自检（AES-CBC/Zero/CFB128/GCM/Gzip嵌套/SM4/RC4/XXTEA）
.venv\Scripts\python.exe 02_js_reverse\toolkit\cipher_trial.py --self-test
```

- **自动覆盖盲测矩阵**：
  - 密文解析：Standard Base64 / URL-safe Base64 / Hex；
  - Key / IV 解析：UTF-8 原串 / Hex 字节 / Base64 字节；
  - 算法 × 模式：`AES`（ECB / CBC / CFB-128 / OFB / CTR / GCM）、`DES`（ECB / CBC）、国密 `SM4`（ECB / CBC）、`RC4`、`XXTEA`；
  - 填充与内层压缩：`PKCS7` / `ZeroPadding` / 无填充 × 自动识别解包 `Gzip (1f 8b)` 与 `Zlib (78 9c)`！
- **拿到命中配方后**：把输出结果直接贴给 [`../../03_prompts/12_AI逆向盲测解密与插件化多站交付提示词指南.md`](../../03_prompts/12_AI逆向盲测解密与插件化多站交付提示词指南.md) 的 **模板 S1**，让 AI 一步封装成带单测的生产模块！

---

## 第二部分：5 大高阶实战专题精讲（对照 `L56`–`L60`）

### 专题 1：5 段式 `JWE (RFC 7516)` vs 3 段式 `JWT/JWS`（[`L56`](../cases/L56_jwe_compact_serialization_lab/README.md) & `C29`）

看到用小数点 `.` 拼接的长令牌，**先数有几个 `.`**：
- **3 段（2 个 `.`）= JWT / JWS**：`Header.Payload.Signature` —— **只防篡改、不加密**，第二段直接 Base64URL 解码就能看明文；
- **5 段（4 个 `.`）= JWE（JSON Web Encryption，RFC 7516）**：真正把载荷加密了！

```text
JWE 紧凑序列化 5 段结构：
  <第1段 Protected Header> . <第2段 Encrypted CEK> . <第3段 IV(12B)> . <第4段 Ciphertext> . <第5段 AuthTag(16B)>
        (Base64URL)             (RSA-OAEP-256)          (AES-GCM)         (AES-256-GCM)        (16B MAC)
```

- **🚨 第一大避坑（对应 `C29`）**：RFC 7516 硬性规定，AES-GCM 认证加密时的 **AAD 必须是第 1 段原始 Base64URL 字符串的 ASCII 字节（`protected_header_b64url.encode("ascii")`）**！一旦忘喂 AAD，或者服务端有人篡改第 1 段 `alg`/`enc` 字段，解密必然爆 `ValueError: MAC check failed`！

---

### 专题 2：客户端慢哈希 `scrypt (N/r/p)` 密钥派生对齐（[`L57`](../cases/L57_scrypt_argon2_client_kdf_lab/README.md)）

相比 `PBKDF2`，高安全登录/金库类接口越来越爱用抗 GPU/ASIC 爆破的内存硬函数 **`scrypt`**（Node 内置 `crypto.scryptSync`，Python 内置 `hashlib.scrypt`）：
- **核心参数**：`N`（CPU/内存开销因子，2 的幂如 `16384`）、`r`（块大小，常为 `8`）、`p`（并行度，常为 `1`）、`dkLen`（派生密钥字节数，如 `32`），内存消耗约 `128 × N × r` 字节。
- **跨语言 2 大隐形坑**：
  1. **Python `maxmem` 过小报错**：`hashlib.scrypt` 默认 `maxmem` 仅约 32MB，遇到 `N >= 32768` 会抛 `ValueError: memory limit exceeded` → 务必显式传 **`maxmem=64 * 1024 * 1024`**（Node 侧对应 `maxmem` 选项）；
  2. **Hex 盐值当 UTF-8 传**：如果前置接口 `/api/kdf/params` 返回 `salt_hex: "a1b2..."`，务必核对前端源码是 `Buffer.from(salt_hex, "hex")` 还是直接 `utf8` 字符串！

---

### 专题 3：嵌套 JSON 递归规范化签名与 `Idempotency-Key` 幂等防重（[`L58`](../cases/L58_hmac_replay_sliding_nonce_batch_lab/README.md) & `C30`）

1. **为什么只排最外层 Key 经常报 `403`？**
   复杂批量查询请求的 JSON 往往套了 2~3 层（如 `filters: [{ field: "price", range: { max: 500, min: 100 } }]`）。前端排序算法如果是**递归深度排键**，而 Python 只写了 `dict(sorted(payload.items()))`，内层 `range` 的顺序依然错位！
   - **Python 一行完美解法**：`json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)`（`sort_keys=True` 天然递归排序每一层字典！）；
   - **JS 等价递归排键**：遇到数组保留顺序并递归处理每个元素，遇到普通对象按 `Object.keys(v).sort()` 重建键值后再 `JSON.stringify`。
2. **`Idempotency-Key`（幂等键）工程机制**：
   - 当网络超时重试**同一个批次请求**时，带着相同的 `Idempotency-Key`，服务端直接返回缓存结果（响应头常带 `X-Idempotent-Replay: true`）避免重复扣费/重复写入；
   - 而发起**下一批新查询**时，必须生成全新的 `Idempotency-Key`（同时用新 Key 重算签名），否则永远只会拿到第一批的缓存数据！

---

### 专题 4：图表与视觉数据防爬——`SVG <path>` 坐标反算 + CSS Sprite 映射（[`L59`](../cases/L59_svg_path_and_css_sprite_data_lab/README.md)）

在金融走势图、商品历史价格曲线、酒店评分星级页面里，HTML 里根本没有 `<span class="price">128.5</span>` 这样的文本节点，数据被“画”在了 SVG 矢量路径或 CSS 雪碧图里：

1. **SVG `<path d="M 40,150.00 L 140,110.00 H 240 V 90"/>` 数值反算**：
   - 认清 SVG 4 个常用路径命令：`M x,y`（落笔起点）、`L x,y`（连线到点）、`H x`（水平移动到新 x，y 不变）、`V y`（垂直移动到新 y，x 不变）；
   - **⚠️ 坐标方向铁律**：SVG 的 `y = 0` 在**画布最顶部**，数值越大 `y` 像素值越小！
   - **线性反算公式**（读出页面纵轴刻度 `y_min` / `y_max` 及绘图区 `plot_top` / `plot_height`）：
     ```python
     value = y_max - ((y_pixel - plot_top) / plot_height) * (y_max - y_min)
     ```
2. **CSS Sprite 雪碧图偏移反查**：
   - 页面元素本身是空标签 `<span class="ico" style="background-position: -48px -16px"></span>`；
   - 解析 CSS 规则里的背景位移 `(-col * tile_w, -row * tile_h)`，即可精确还原星级、等级或状态标签，无需 OCR！

---

### 专题 5：多站点插件化逆向签名 SDK（`SignerRegistry`）架构（[`L60`](../cases/L60_multi_tenant_plugin_sdk_capstone_lab/README.md)）

当你的商业接单从“写 1 个一次性脚本”成长为“长期维护 5~10 个不同客户站点”时，如果把所有加密代码全堆在一个大 `if/elif` 里，改 A 站点极易把 B 站点改崩。

[`L60_multi_tenant_plugin_sdk_capstone_lab`](../cases/L60_multi_tenant_plugin_sdk_capstone_lab/README.md) 给出了可直接套用的专业级 **多租户插件化注册中心架构**：

```text
业务采集调度层（统一调用，不关心底层是 HMAC / AES-GCM / RC4 还是 Node！）
   │
   ▼  SignerRegistry.create(tenant_name)  （支持 with 上下文管理，退出自动关闭 Node 进程）
   ├─ @register("alpha") ──▶ 纯 Python：Canonical HMAC-SHA256 + AES-128-CBC
   ├─ @register("beta")  ──▶ 纯 Python：AES-256-GCM 双向认证加解密 (+ AAD)
   └─ @register("gamma") ──▶ 常驻 PersistentNodeWorker：JS 多轮定制签名 + RC4 解密
```

新增第 11 个客户站点时，只需新建 1 个独立插件类并加上 `@SignerRegistry.register("new_site")`，零修改原有调度主干代码！

---

## 第三部分：60 关大满贯导航直达

- 1 秒盲测解密神器：[`../toolkit/cipher_trial.py`](../toolkit/cipher_trial.py)
- Wave 11 五大高阶实战靶场：[`L56`](../cases/L56_jwe_compact_serialization_lab/README.md) · [`L57`](../cases/L57_scrypt_argon2_client_kdf_lab/README.md) · [`L58`](../cases/L58_hmac_replay_sliding_nonce_batch_lab/README.md) · [`L59`](../cases/L59_svg_path_and_css_sprite_data_lab/README.md) · [`L60`](../cases/L60_multi_tenant_plugin_sdk_capstone_lab/README.md)
- 30 关交互式真 Bug 排错挑战场（含 `C26`–`C30`）：[`../challenges/README.md`](../challenges/README.md)
- 盲测解密与插件化多站交付 AI 提示词（模板 S1–S6）：[`../../03_prompts/12_AI逆向盲测解密与插件化多站交付提示词指南.md`](../../03_prompts/12_AI逆向盲测解密与插件化多站交付提示词指南.md)
- 回到全仓 **60 案例 + 30 挑战 + 10 关 F12 靶场** 终极总控台：[`10_全套29个实战案例索引与按需求速查矩阵.md`](./10_全套29个实战案例索引与按需求速查矩阵.md)
