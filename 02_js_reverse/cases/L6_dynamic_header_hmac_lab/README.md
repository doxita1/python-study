# L6 实战案例：动态请求头键名 + Canonical String + 双重 HMAC-SHA512

> **难度**：★★★☆☆（商查 / 工业大宗类网站高频招牌加密：宝钢 `Content-Md5` + 企查查“动态 Header 键名”合体版）  
> **运行环境**：100% 本地自闭环靶场（自动绑定随机空闲端口、绕过系统代理）  
> **核心技能**：识别动态 Header 键名 -> `setRequestHeader` Hook 秒定位 -> Canonical String 规范拼接 -> RFC 1864 `Content-MD5` + 双重 `HMAC-SHA512` 还原  
> **前置参考**：[加密算法识别与参数定位实战手册](../../docs/04_加密算法识别与参数定位实战手册.md) ｜ [DevTools 调试与 Hook 速查手册](../../notes/01_DevTools调试与Hook速查手册.md)

---

## 1. 抓包现象：什么是“动态请求头键名”？

平时抓包我们见惯了固定名字的请求头（比如 `X-Sign`、`Authorization`），但点开企查查 / 宝钢这类中高级商业站，打开 F12 **Network -> Request Headers** 会发现一个怪现象：

```text
X-Timestamp: 1700000000
X-Content-MD5: 9sF3k2...==
c4e18f0a2b7d93e61209: 7a3f5c91e0b4...（128 位十六进制！）
```

- 那个 **`c4e18f0a2b7d93e61209` 根本不是写死的名字**！只要你从“企业搜索接口”切到“企业详情接口”，**连请求头的名字本身都会一起变！**
- 很多小白在代码里全局搜 `c4e18f0a2b7d93e61209` 死活搜不到，就是因为它是运行时用 **第 1 重 HMAC-SHA512** 现算出来的！

---

## 2. 10 秒抓出动态键名的杀手锏：`setRequestHeader` Hook

既然名字搜不到，就别搜名字——**直接蹲守浏览器设置请求头的唯一必经大门 `XMLHttpRequest.prototype.setRequestHeader(key, value)`！**

在 F12 Console（或油猴脚本，详见 [hook_snippets.js](../../toolkit/hook_snippets.js)）注入 6 行观察代码：

```js
(function () {
  const rawSetHeader = XMLHttpRequest.prototype.setRequestHeader;
  XMLHttpRequest.prototype.setRequestHeader = function (name, value) {
    // 发现 20 位十六进制动态键名（或 128 位签名值）立刻停在调用现场！
    if (/^[0-9a-f]{20}$/i.test(name) || String(value).length === 128) {
      console.log("[Hook 命中动态头]", name, "=>", String(value).slice(0, 24) + "...");
      debugger; // 停住后看右侧 Call Stack 上一层，就是加签拦截器！
    }
    return rawSetHeader.apply(this, arguments);
  };
})();
```

---

## 3. 逐行算法公式拆解

```mermaid
flowchart LR
    P["接口路径 path.toLowerCase()"] --> H1["第1重 HMAC-SHA512<br/>slice(8, 28)"] --> DK["动态 Header 键名<br/>(20位小写Hex)"]
    B["紧凑 JSON Body"] --> MD5["Base64(MD5原始16字节)"] --> CM["X-Content-MD5"]
    P --> CS["4行 Canonical String<br/>path + query + ts + md5"]
    Q["Query按Key升序拼接"] --> CS
    T["秒级 X-Timestamp"] --> CS
    CM --> CS
    CS --> H2["第2重 HMAC-SHA512"] --> DV["动态 Header 签名值<br/>(128位小写Hex)"]
```

### 小白 4 大高频踩坑表（90% 报 403 都在这里！）

| 踩坑点 | 错误写法 | 正确写法 |
| :--- | :--- | :--- |
| **1. `Content-MD5` 编码搞反** | `base64(hashlib.md5(s).hexdigest())`（对 32 位字符串做 Base64） | `base64(hashlib.md5(s).digest())`（对 **16 字节原始摘要**做 Base64！） |
| **2. Query 键顺序不同** | 直接按字典插入顺序拼接 `size=3&page=1` | 必须先 `sorted(keys)` 变成 `keyword=科技&page=1&size=3` |
| **3. JSON Body 多余空格** | Python 默认 `json.dumps(obj)` 含 `": "` 和 `", "` | 务必加 `separators=(",", ":")` 与 `ensure_ascii=False` |
| **4. 路径大小写不统一** | 忘记统一 `.lower()` | 路径与 Hex 签名按前端源码统一转小写 |

---

## 4. 运行方式与预期输出

在仓库根目录执行：

```powershell
# 1) 独立运行前端模拟拦截器 (Node.js)
node 02_js_reverse/cases/L6_dynamic_header_hmac_lab/target_frontend_sign.js

# 2) 独立运行纯 Python 还原模块
.venv\Scripts\python.exe 02_js_reverse/cases/L6_dynamic_header_hmac_lab/sign_solution.py

# 3) 启动本地商业靶场（交叉验算 + 篡改Body拦403 + Python/Node各抓一页200）
.venv\Scripts\python.exe 02_js_reverse/cases/L6_dynamic_header_hmac_lab/mock_server_and_client.py
```

**预期输出示例**：

```text
[L6 动态Header + 双HMAC 商业靶场] 全链路验证 PASS
  本地靶场    : 127.0.0.1:56789 | Python == Node 逐字节一致: PASS
  动态头示例  : key=3b6d491e... | md5=...==
  篡改拦截    : 篡改Body -> HTTP 403 (content-md5 mismatch) | 正常采集 -> HTTP 200/200
  采得条数    : 2 页共 6 条（总计 6 家企业），代表样本:
    1. [ENT-2026-001] 星河智能科技有限公司 | 浙江 | 注册资本 5000 万
    2. [ENT-2026-004] 数智供应链科技有限公司 | 浙江 | 注册资本 3600 万
```

---

## 5. 本关文件说明

- [`target_frontend_sign.js`](./target_frontend_sign.js)：模拟目标网站 Axios 请求拦截器的动态头双重 HMAC 实现。
- [`sign_solution.py`](./sign_solution.py)：纯 Python 1:1 协议还原实现。
- [`mock_server_and_client.py`](./mock_server_and_client.py)：本地闭环服务端 + `NodeRunner` 交叉验算 + 篡改拦截验证。
- 下一关：前往 [L7 动态公钥 + MD5 + RSA `encryptLong` 分段加密实战](../L7_rsa_long_and_hybrid_lab/README.md)！
