# L26 实战案例：电商 H5 经典 JSONP 回调加签 (`mtopjsonp`) + `AES-128-CTR` 流模式加解密

> **难度**：★★★☆☆（电商 H5 / 移动端老牌接口高频形态：抓包看到 `mtopjsonp1({...})` 必学！）  
> **运行环境**：100% 本地自闭环靶场（Node 原生 `crypto` + Python `pycryptodome` 双向逐字节对齐）  
> **核心技能**：安全剥离 JSONP 外壳（严禁 `eval`）-> 识别 `callback` 参与签名的坑 -> 攻克 `AES-128-CTR` 流模式无填充与大端计数器坑  
> **上一关**：[L25 Canvas 切片混淆内容图片重组实战](../L25_canvas_tile_descramble_lab/README.md)

---

## 1. 什么是 JSONP？新手抓包为什么 `resp.json()` 直接报错？

老牌电商 H5（如经典 `mtopjsonp1` 接口）为了兼容跨域 `<script>` 标签加载，后端返回的不是标准 JSON，而是一段 **`text/javascript` 函数调用**：

```javascript
mtopjsonp1({"ret":"SUCCESS","page":1,"nonce":"000102...","cipher":"K9p2x..."});
```

- 直接调 `resp.json()` 会报 `JSONDecodeError`！
- **千万不要用 Python/JS 的 `eval()` 去解析 JSONP**（有代码注入风险）！正确做法是用正则剥离外层函数调用，再走标准 `json.loads()`：
  ```python
  m = re.match(r"^\s*([A-Za-z_$][\w$]*)\s*\((.*)\)\s*;?\s*$", text, re.S)
  data = json.loads(m.group(2))
  ```
- **高频坑**：`callback=mtopjsonp1` 往往也参与了 `sign` 的计算！抓包调试时如果随手把 `mtopjsonp1` 改成 `cb`，必须同步重算 `sign`，否则直接 `HTTP 403`！

---

## 2. 什么是 `AES-128-CTR` 流模式？为什么和 `AES-CBC` 不一样？

| 对比项 | AES-CBC ([L3](../L3_aes_request_response_lab/README.md)) | AES-CTR（本案例） |
| :--- | :--- | :--- |
| **是否需要填充 (PKCS7)** | 必须填充到 16 字节整数倍 | **完全不需要填充！** 明文 45 字节 -> 密文也是 45 字节 |
| **16 字节参数含义** | 初始向量 `IV` | 128 位大端初始计数器 (`initial_value`) |
| **pycryptodome 头号坑** | `AES.new(key, AES.MODE_CBC, iv)` | **不能传 `nonce=iv16`！** 必须写 `AES.new(key, AES.MODE_CTR, nonce=b"", initial_value=iv16)` 才能与 Node `createCipheriv("aes-128-ctr", key, iv16)` 逐字节一致！ |

---

## 3. 运行方式与预期输出

在仓库根目录执行：

```powershell
# 1) 独立运行 Node.js JSONP + AES-128-CTR 自测
node 02_js_reverse/cases/L26_jsonp_and_aes_ctr_stream_lab/jsonp_ctr.js

# 2) 独立运行 Python JSONP + AES-128-CTR 自测
.venv\Scripts\python.exe 02_js_reverse/cases/L26_jsonp_and_aes_ctr_stream_lab/jsonp_ctr.py

# 3) 运行本地电商 H5 靶场（跨端校验 + 篡改 callback 拦 403 + 两页流解密！）
.venv\Scripts\python.exe 02_js_reverse/cases/L26_jsonp_and_aes_ctr_stream_lab/mock_server_and_client.py
```

**预期输出示例**：

```text
[L26 电商H5 JSONP回调加签 + AES-128-CTR 流模式靶场] 全链路验证 PASS
  跨端逐字节校验: MD5 & AES-128-CTR(54B==54B无填充) Python == Node PASS
  回调防篡改    : 篡改 callback -> HTTP 403 ({"ret":"FAIL_SYS_ILLEGAL_ACCESS"}) | 合法请求 -> HTTP 200/200
  安全解包示例  : mtopjsonp1(...) 与 mtopjsonp2(...) 均无 eval() 剥离成功
  解密商品列表  : 2 页共 6 件（总计 6 件），代表样本:
    1. [H5-0001] 主动降噪真无线蓝牙耳机 Pro | ¥299.0 | 销量 12800
    2. [H5-0004] 低延迟电竞无线蓝牙耳机 | ¥239.0 | 销量 5100
```

---

## 4. 本关文件说明

- [`jsonp_ctr.js`](./jsonp_ctr.js)：Node.js 原生 `aes-128-ctr` 加解密 + JSONP 签名与安全剥离。
- [`jsonp_ctr.py`](./jsonp_ctr.py)：Python `pycryptodome` (`nonce=b"", initial_value=iv`) 逐字节等价实现。
- [`mock_server_and_client.py`](./mock_server_and_client.py)：本地 H5 JSONP 靶场 + 篡改回调拦截 + 双端采集实测。
- 下一关（企业压轴）：前往 [L27 企业级信封加密：`RSA-OAEP-SHA256` + `AES-256-GCM` 实战](../L27_envelope_oaep_gcm_lab/README.md)！
