# L2 实战案例：`spa6.scrape.center` 混淆 JS 定位与去壳还原

> **难度**：★★☆☆☆（入门进阶：看穿混淆“纸老虎”）  
> **目标站**：`https://spa6.scrape.center/`（合法公开爬虫练习靶场）  
> **核心技能**：XHR 断点穿透混淆代码 -> 混淆代码 3 步翻译 -> 对比调用点参数差异（避开 `401` 经典坑）  
> **上一关**：[L1 `spa2` SHA1 + Base64 案例](../L1_spa2_sha1_token/README.md)

---

## 1. 为什么刚打开 `spa6` 源码会头晕？

在 F12 中打开 `spa6.scrape.center` 的 `chunk-19c920f8.*.js` 和 `chunk-4dec7ef0.*.js`，你会发现它和 `spa2` 长得完全不一样——满屏都是 `_0x456254`、`0x3e8`、`Math['round']`！

```js
// spa6 真实混淆源码片段（模块 '7d92'）
function _0x456254() {
  for (
    var _0x5da681 = Math['round'](new Date()['getTime']() / 0x3e8)['toString'](),
        _0x2a83dd = arguments['length'],
        _0x31a891 = new Array(_0x2a83dd),
        _0x596a02 = 0x0;
    _0x596a02 < _0x2a83dd;
    _0x596a02++
  )
    _0x31a891[_0x596a02] = arguments[_0x596a02];
  _0x31a891['push'](_0x5da681);
  var _0xf7c3c7 = _0x189cbb['SHA1'](_0x31a891['join'](','))['toString'](_0x189cbb['enc']['Hex']),
      _0x3c8435 = [_0xf7c3c7, _0x5da681]['join'](','),
      _0x104b5b = _0x358b1f['encode'](_0x3c8435);
  return _0x104b5b;
}
```

**小白记住一句话**：这种基础混淆只是给代码“戴了个墨镜”，**逻辑一行没改**！

---

## 2. 混淆代码 3 步“人话翻译法”

| 混淆障眼法 | 还原技巧 | 翻译结果 |
| :--- | :--- | :--- |
| 十六进制数字 `0x3e8`、`0x0`、`0xa` | 在 Console 输入 `0x3e8` 回车即可 | `1000`、`0`、`10` |
| 中括号属性 `Math['round']`、`_0x31a891['push']` | 直接把 `['xxx']` 改回 `.xxx` | `Math.round`、`_0x31a891.push` |
| 乱码变量名 `_0x5da681`、`_0xf7c3c7` | 结合断点右侧 **Scope** 里的实时值重命名 | `ts`、`sha1Hex` |

### 本关最大的“隐藏坑”：只看加密函数还不够，必须看调用点！

很多新手看到模块 `'7d92'` 的内部逻辑和 L1 一模一样，就直接照搬 L1 的脚本去请求 `spa6`，结果立刻吃到一个 **`HTTP 401`**！

为什么？顺着 Call Stack 退回到上一层调用点 `onFetchData`（`chunk-19c920f8.*.js`）：

```js
// spa2 调用点（传入了 2 个参数：url 和 offset）
e = Object(i["a"])(this.$store.state.url.index, a);

// spa6 调用点（只传入了 1 个参数：url，没有 offset！）
_0x263439 = Object(_0x2fa7bd['a'])(this['$store']['state']['url']['index']);
```

**教训**：逆向时永远要确认两个信息 —— ① **算法内部怎么算**；② **调用点传进来了哪几个入参**！

---

## 3. 运行方式与预期输出

在仓库根目录执行：

```powershell
# 1) 独立运行 Node.js 去混淆还原脚本
node 02_js_reverse/cases/L2_spa6_obfuscated_token/sign.js

# 2) 运行 Python 实战脚本（含「盲抄L1报401」vs「还原算法200」实时对照！）
.venv\Scripts\python.exe 02_js_reverse/cases/L2_spa6_obfuscated_token/demo.py
```

**预期输出示例**：

```text
[L2 spa6 | Python] 混淆 JS 逆向 + 调用参数差异对照实测成功
  对照实验(盲抄L1带offset): HTTP 401 (服务端拒收，证明必须查调用栈！)
  还原算法(spa6不带offset): HTTP 200 | Python == Node 验算: PASS
  本页/总条数             : 10 条 / 总计 100 部电影
  前 3 条样本             :
    1. 霸王别姬 | 评分 9.5 | 上映 1993-07-26
    2. 这个杀手不太冷 | 评分 9.5 | 上映 1994-09-14
    3. 肖申克的救赎 | 评分 9.5 | 上映 1994-09-10
```

---

## 4. 本关文件说明

- [`sign.js`](./sign.js)：对照混淆原文逐行注释的 Node.js 还原实现。
- [`demo.py`](./demo.py)：包含 401 踩坑对照实验 + Node 交叉验算 + 实时抓包验证。
- 下一关：前往 [L3 对称加密（AES-CBC 请求签名 + 响应解密）商业实战靶场](../L3_aes_request_response_lab/README.md)！
