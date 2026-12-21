# L3 实战案例：商业级 AES-CBC 请求签名 + 响应解密全链路靶场

> **难度**：★★★☆☆（接单主力题型：80% 招投标 / 政务 / 企业数据平台都是这个套路！）  
> **运行环境**：100% 本地自闭环靶场（自动绑定空闲端口、绕过系统代理、零网络抖动）  
> **核心技能**：AES-128-CBC（Key / IV / PKCS7 / Base64）+ SHA256 防篡改签名 + 密文响应解密 + 无缝接入 `01_crawler_starter` 交单  
> **上一关**：[L2 `spa6` 混淆 JS 案例](../L2_spa6_obfuscated_token/README.md)

---

## 1. 商业接单里最常见的“双向加密”长什么样？

你在招投标、政务公开、行业指数等中阶外包单里，经常会看到这种抓包画面：

- **发出去的请求载荷**不是明文 `{page: 1}`，而是一串看不懂的密文 + 签名：
  ```json
  {
    "payload": "9uN3x8...==",
    "ts": 1700000000,
    "sign": "5f1a9c0e..."
  }
  ```
- **收到的响应数据**也不是明文数组，而是：
  ```json
  {
    "code": 0,
    "msg": "ok",
    "data": "tR8kP2...=="
  }
  ```

### F12 里怎么一眼认出 AES-CBC？

全局搜索（`Ctrl + Shift + F`）以下任意关键词，命中后在旁边打断点就能直接看到 **Key、IV、模式和填充**：

| 搜索关键词 | 你要从断点里抄走的 4 个核心要素 |
| :--- | :--- |
| `AES.encrypt` / `AES.decrypt` | ① **Key**（16/24/32 字节对应 AES-128/192/256） |
| `mode.CBC` / `mode.ECB` | ② **加密模式**（CBC 必有 IV；ECB 无 IV） |
| `pad.Pkcs7` / `ZeroPadding` | ③ **填充方式**（95% 都是 PKCS7） |
| `JSON.parse(`（解密后的下一行） | ④ **编码格式**（密文是 Base64 还是 Hex？） |

---

## 2. 运行方式与预期输出

在仓库根目录执行：

```powershell
# 1) 独立验证 Python 版 AES 加解密与签名
.venv\Scripts\python.exe 02_js_reverse/cases/L3_aes_request_response_lab/crypto_solution.py

# 2) 独立验证 Node.js 版 AES 加解密与签名（零第三方依赖）
node 02_js_reverse/cases/L3_aes_request_response_lab/crypto_solution.js

# 3) 启动本地双向加密靶场，跑通「交叉验算 -> 篡改拦截 403 -> 两页请求解密」全链路！
.venv\Scripts\python.exe 02_js_reverse/cases/L3_aes_request_response_lab/mock_server_and_client.py
```

**预期输出示例**：

```text
[L3 AES-CBC 双向加解密实战靶场] 全链路验证 PASS
  本地靶场地址 : 127.0.0.1:54321 | Python == Node 密文与签名一致: PASS
  防篡改校验   : 篡改签名 -> HTTP 403 (拦截成功) | 合法请求 -> HTTP 200/200
  加密响应示例 : data=tR8kP2... (密文 len=512)
  解密还原条数 : 2 页共 6 条（总库 8 条），前 3 条样本:
    1. [BID-2026-001] 智慧农业传感器数据采集平台 | 四川 | 预算 48.5 万
    2. [BID-2026-002] 城市公共交通客流分析系统 | 浙江 | 预算 120.0 万
    3. [BID-2026-003] 政务公开目录结构化归档项目 | 福建 | 预算 35.0 万
```

---

## 3. 接单落地：如何把 `crypto_solution.py` 接入 `01_crawler_starter`？

本案的 `crypto_solution.py` 已经是**纯 Python 零浏览器方案**，可以直接嵌入 [base_template.py](../../../01_crawler_starter/spiders/base_template.py) 的同步或异步引擎：

```python
# 同步引擎示例（继承 BaseOrderSpider，完整对接见阶梯教程第 6 章）
from spiders.base_template import BaseOrderSpider
from utils.http_client import HttpClient
from crypto_solution import build_signed_request, parse_encrypted_response

class EncryptedBidSpider(BaseOrderSpider):
    TASK_NAME = "order_encrypted_bids"
    DEDUP_KEY = "order_id"
    API_URL = "https://target.example.com/api/v1/orders/search"

    def fetch_list_page(self, client: HttpClient, page: int) -> list[dict]:
        # 1. 请求前：加密载荷 + 生成签名
        req_body = build_signed_request({"category": "gov_bid", "page": page, "page_size": 20})
        # 2. 发送请求（自动享受 curl_cffi TLS 伪装、重试、限速、代理）
        resp = client.post(self.API_URL, json=req_body)
        # 3. 收到后：解密响应体 data 字段，返回干净字典列表
        decrypted = parse_encrypted_response(resp.json())
        return decrypted.get("items", [])
```

> 更多关于异步高并发引擎 `BaseAsyncOrderSpider` 以及 Node 子进程封装的完整模板，请看总教程 [第六章：商业接单落地](../../docs/02_小白零基础入门到实战阶梯教程.md)。

---

## 4. 本关文件说明

- [`crypto_solution.py`](./crypto_solution.py)：Python (`pycryptodome`) 双向加解密 + 签名实现。
- [`crypto_solution.js`](./crypto_solution.js)：Node.js 内置 `crypto` 逐字节等价实现。
- [`mock_server_and_client.py`](./mock_server_and_client.py)：本地自闭环模拟服务端 + 全链路自动化验证脚本。
- 下一关：前往 [L4 Webpack 多模块打包加载器抠取实战](../L4_webpack_bundle_lab/README.md)！
