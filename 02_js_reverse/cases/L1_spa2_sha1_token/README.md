# L1 实战案例：`spa2.scrape.center` SHA1 + Base64 动态 Token 还原

> **难度**：★☆☆☆☆（小白入门第 1 站）  
> **目标站**：`https://spa2.scrape.center/`（合法公开爬虫练习靶场）  
> **核心技能**：F12 抓包定位 -> Initiator 调用栈追凶 -> 标准哈希 + Base64 纯协议还原 -> Python/Node 双端验算  
> **前置阅读**：[小白零基础入门到实战阶梯教程](../../docs/02_小白零基础入门到实战阶梯教程.md)

---

## 1. 抓包现象：为什么直接请求接口会报错？

打开 `https://spa2.scrape.center/`，按 `F12` 切换到 **Network（网络） -> Fetch/XHR**，刷新页面会看到列表数据来自：

```text
GET /api/movie/?limit=10&offset=0&token=MzgyN2Ux...
```

如果你在 Python 里把 `token` 去掉直接请求，服务器会立刻返回 `401 Unauthorized`；如果把浏览器里抓到的旧 `token` 写死，几十秒后就会过期失效。说明 **`token` 是一个带时间戳的动态加密签名**。

---

## 2. F12 定位 3 步法（不用盲猜！）

1. **看调用栈（Initiator）**：在 `/api/movie/` 这条请求的 **Initiator** 列，点进业务代码 `chunk-10192a00.*.js` 的 `onFetchData` 方法。
2. **定位生成点**：格式化代码（点左下角 `{}`）后，一眼看到两行关键代码：
   ```js
   var a = (this.page - 1) * this.limit;
   var e = Object(i["a"])(this.$store.state.url.index, a);
   this.$axios.get(this.$store.state.url.index, {
     params: { limit: this.limit, offset: a, token: e }
   });
   ```
   这里传入了 2 个参数：`"/api/movie"` 和 `offset`（如 `0`、`10`、`20`）。
3. **跟进加密函数**：在 `Object(i["a"])(...)` 下断点刷新，按 `F11` 步入模块 `"7d92"`（位于 `chunk-4136500c.*.js`），源码非常干净：
   ```js
   // 模块 "7d92" 原型（整理后）
   function generateToken(...args) {
     const ts = Math.round(Date.now() / 1000).toString();
     args.push(ts);                                     // ["/api/movie", 0, "1700000000"]
     const sha1 = CryptoJS.SHA1(args.join(",")).toString(CryptoJS.enc.Hex);
     return CryptoJS.enc.Base64.stringify(
       CryptoJS.enc.Utf8.parse([sha1, ts].join(","))
     );
   }
   ```

> **附赠彩蛋（详情页加密 ID）**：同一份 chunk 中的模块 `"3e22"` 负责把数字 ID 编成详情路由 `key`：
> `Base64("ef34#teuq0btua#(-57w1q5o5--j@98xygimlyfxs*-!i-0-mb" + id)`。
> 请求详情页 `/api/movie/<key>/?token=<token>` 时，传入 `generateToken("/api/movie/" + key)`（不传 `offset`）即可！

---

## 3. 运行方式与预期输出

在仓库根目录执行：

```powershell
# 1) 独立运行 Node.js 版签名还原（零第三方依赖）
node 02_js_reverse/cases/L1_spa2_sha1_token/sign.js

# 2) 运行 Python 实战脚本（自动与 Node 逐字验算 + 实时抓第 1 页电影）
.venv\Scripts\python.exe 02_js_reverse/cases/L1_spa2_sha1_token/demo.py
```

**预期输出示例（简洁摘要，不刷屏）**：

```text
[L1 spa2 | Python] 纯协议 SHA1 + Base64 动态 Token 实时抓取成功
  HTTP 状态   : 200 | Python == Node 验算: PASS
  动态 Token  : MzgyN2UxYzE4... (len=68)
  本页/总条数 : 10 条 / 总计 100 部电影
  前 3 条样本 :
    1. 霸王别姬 | 评分 9.5 | 上映 1993-07-26 | 详情key=ZWYzNCN0ZXVxMGJ0...
    2. 这个杀手不太冷 | 评分 9.5 | 上映 1994-09-14 | 详情key=ZWYzNCN0ZXVxMGJ0...
    3. 肖申克的救赎 | 评分 9.5 | 上映 1994-09-10 | 详情key=ZWYzNCN0ZXVxMGJ0...
```

---

## 4. 本关文件说明

- [`sign.js`](./sign.js)：Node.js 内置 `crypto` 实现（支持 `--json` 模式供 Python 交叉验算）。
- [`demo.py`](./demo.py)：纯 Python `hashlib` + `base64` 实现，自动验算并实时请求 `spa2` 公开接口。
- 下一关：前往 [L2 `spa6` 混淆 JS 逆向案例](../L2_spa6_obfuscated_token/README.md)，看看当代码全变成 `_0x456254` 且调用参数暗中变化时怎么一眼识破！
