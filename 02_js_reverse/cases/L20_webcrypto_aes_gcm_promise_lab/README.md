# L20 实战案例：2026 现代前端 `Web Crypto API` (`crypto.subtle`) PBKDF2 + AES-256-GCM

> **难度**：★★★★☆（现代新站高频趋势：零 CryptoJS 依赖、全异步 `Promise`、自带 16 字节完整性校验标签！）  
> **运行环境**：100% 本地自闭环靶场（Node v24 原生 `globalThis.crypto.subtle` + Python `pycryptodome` 双向互通）  
> **核心技能**：Hook 观测 `crypto.subtle` 异步调用 -> 理解 `ArrayBuffer` / `Uint8Array` -> 解决头号坑 **尾部 16 字节 AuthTag 拆分** -> `NodeRunner` 无缝调用 `async` JS  
> **配套阅读**：[现代前端加密新趋势：WebCrypto、GraphQL 与高并发工程化](../../docs/07_现代前端加密新趋势_WebCrypto与GraphQL与高并发工程化.md) ｜ **上一关**：[L19 JWT + Nonce 防重放实战](../L19_jwt_nonce_replay_lab/README.md)

---

## 1. 为什么用 AES-GCM 解密浏览器 `crypto.subtle` 密文时，小白 100% 会先踩这个坑？

```mermaid
flowchart LR
    P["明文 JSON (N 字节)<br/>AES-GCM 无需 PKCS7 填充!"] --> E["crypto.subtle.encrypt<br/>(iv=12B, AAD, tagLength=128)"]
    E --> B["浏览器返回的 ArrayBuffer (N + 16 字节)<br/>[ 前 N 字节: 密文 ct ] + [ 末尾 16 字节: AuthTag ]"]
    B --> PY["Python pycryptodome 拆包:<br/>ct, tag = raw[:-16], raw[-16:]"]
    PY --> D["cipher.update(aad)<br/>cipher.decrypt_and_verify(ct, tag)"]
```

- **头号大坑**：`pycryptodome` 的 `AES.MODE_GCM` 要求把 **密文 `ct`** 和 **认证标签 `tag`** 作为两个独立参数传给 `decrypt_and_verify(ct, tag)`；但 Chrome 浏览器的 `crypto.subtle.encrypt` 习惯把 **16 字节 `tag` 直接焊在密文末尾**！不先切出 `raw[-16:]`，解密永远报 `MAC check failed`！
- **二号细节**：如果前端传了 `additionalData`（AAD，附加认证数据），Python 解密前必须先调 `cipher.update(aad_bytes)`！

---

## 2. DevTools 10 秒观测 `crypto.subtle` 的安全 Hook

在 F12 Console 贴入下面这段观察片段，即可在不破坏加密的前提下打印出算法名、IV 十六进制与加密前明文：

```js
(function () {
  const rawEncrypt = crypto.subtle.encrypt.bind(crypto.subtle);
  crypto.subtle.encrypt = async function (algo, key, data) {
    const ivHex = algo && algo.iv ? Array.from(new Uint8Array(algo.iv)).map(b => b.toString(16).padStart(2, "0")).join("") : "";
    console.log("[WebCrypto Hook]", algo.name, "| iv=", ivHex, "| plain=", new TextDecoder().decode(data).slice(0, 80));
    return rawEncrypt(algo, key, data);
  };
})();
```

---

## 3. 运行方式与预期输出

在仓库根目录执行：

```powershell
# 1) 独立运行 Node.js 原生 crypto.subtle 异步加解密自测
node 02_js_reverse/cases/L20_webcrypto_aes_gcm_promise_lab/webcrypto_target.js

# 2) 独立运行 Python PBKDF2 + AES-256-GCM 还原自测
.venv\Scripts\python.exe 02_js_reverse/cases/L20_webcrypto_aes_gcm_promise_lab/python_gcm_solution.py

# 3) 启动本地双向互通靶场（PBKDF2/GCM逐字节一致 + 篡改1字节/AAD拦403 + Python/Node各抓一页！）
.venv\Scripts\python.exe 02_js_reverse/cases/L20_webcrypto_aes_gcm_promise_lab/mock_server_and_client.py
```

**预期输出示例**：

```text
[L20 Web Crypto API (PBKDF2 + AES-256-GCM) 实战靶场] 全链路验证 PASS
  跨端逐字节校验: PBKDF2密钥 & AES-256-GCM(ct+tag16) Python == Node crypto.subtle PASS
  完整性校验    : 篡改1字节密文 -> HTTP 403 | 篡改AAD -> HTTP 403
  双端异步采集  : 纯Python(p1)->HTTP 200 | NodeRunner异步crypto.subtle(p2)->HTTP 200
  解密记录汇总  : 2 页共 6 条（总计 6 条），代表样本:
    1. [WC-2026-001] WebCrypto AES-GCM 认证加密接口规范 (公开)
    2. [WC-2026-004] 前后端 AAD 附加认证数据防篡改实践 (公开)
```

---

## 4. 本关文件说明

- [`webcrypto_target.js`](./webcrypto_target.js)：浏览器同源 `globalThis.crypto.subtle` PBKDF2 + AES-256-GCM 异步加解密实现。
- [`python_gcm_solution.py`](./python_gcm_solution.py)：纯 Python `hashlib.pbkdf2_hmac` + `pycryptodome` `MODE_GCM`（含尾部 16 字节 AuthTag 拆分）实现。
- [`mock_server_and_client.py`](./mock_server_and_client.py)：本地闭环服务端 + 双端逐字节校验 + 密文/AAD 篡改拦截 + 异步 `NodeRunner` 采集实测。
- 下一关：前往 [L21 二进制响应与 Gzip/Zlib 压缩嵌套逆向实战](../L21_gzip_binary_response_lab/README.md)！
