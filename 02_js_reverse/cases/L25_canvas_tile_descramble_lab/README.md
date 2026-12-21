# L25 实战案例：Canvas 切片混淆内容图片 + JS 种子洗牌算法逆向重组

> **难度**：★★★☆☆（漫画 / 图文详情 / 商品价格卡片内容防爬，纯内存 `Pillow` 逐像素重组）  
> **合规定位**：本案例严格面向公开图文内容卡片的 Canvas 切片重组教学，**绝不涉及任何验证码或人机校验**！  
> **运行环境**：100% 本地自闭环（Node.js 零依赖 + Python `.venv` 已安装的 `Pillow`，纯内存处理零临时图片残留）  
> **核心技能**：理解 `ctx.drawImage` 9 参数切片绘制 -> DevTools Hook 观测切片坐标 -> JS `>>> 0`/`Math.imul` 无损转 Python -> `Pillow` 逐像素拼接  
> **上一关**：[L24 动态 PUA 字体映射与 CSS 坐标偏移实战](../L24_font_woff_and_css_offset_lab/README.md)

---

## 1. 为什么直接下载网页图片打开全是“拼图碎片”？

不少漫画、商品长图、报告卡片站点会把服务端存储的原图切成 `4×4`（或 `10×1`）图块打乱后再下发 PNG，最后由前端 JS 在 `<canvas>` 上用 **`ctx.drawImage`** 把打乱的图块重新按正确位置画出来：

```js
// 9 参数 drawImage：从混淆图 (sx, sy, sw, sh) 裁一块，贴到画布正确位置 (dx, dy, dw, dh)
ctx.drawImage(scrambledImg, sx, sy, sw, sh, dx, dy, dw, dh);
```

### F12 10 秒自动录下全部图块坐标的只读 Hook

在 DevTools Console 运行下面这段安全观察片段，刷新页面后即可直接打印每一块图块的「来源格 -> 目标格」坐标映射：

```js
(function () {
  const rawDraw = CanvasRenderingContext2D.prototype.drawImage;
  CanvasRenderingContext2D.prototype.drawImage = function (img, sx, sy, sw, sh, dx, dy, dw, dh) {
    if (arguments.length === 9) {
      console.log(`[Canvas 切片] src(${sx},${sy}) -> dst(${dx},${dy}) size=${sw}x${sh}`);
    }
    return rawDraw.apply(this, arguments);
  };
})();
```

---

## 2. 跨语言避坑：JS 洗牌算法转 Python 必须补 `& 0xFFFFFFFF`！

本案例的 [`tile_shuffle.js`](./tile_shuffle.js) 使用了前端最常见的 32 位位运算伪随机数（FNV-1a + `xorshift32`）：
- JS 的 `x << 13`、`x >>> 0`、`Math.imul(h, 0x01000193)` 会自动截断为 **32 位无符号整数**；
- Python 整数是**无限精度**的，直接照抄 `x << 13` 数值会越界变大导致洗牌顺序全错（详见 [challenge_09](../../challenges/challenge_09_js_int32_bitwise_trap.py) 与 [现代前端加密新趋势](../../docs/07_现代前端加密新趋势_WebCrypto与GraphQL与高并发工程化.md)）！
- 每次位移/乘法后加上 **`& 0xFFFFFFFF`**，即可让 Python 与 Node 算出的 16 格洗牌顺序 100% 逐项对齐！

---

## 3. 运行方式与预期输出

在仓库根目录执行：

```powershell
# 1) 独立运行 JS 确定性种子洗牌算法
node 02_js_reverse/cases/L25_canvas_tile_descramble_lab/tile_shuffle.js

# 2) 运行本地 Canvas 混淆图片靶场（跨端校验排列 + Pillow 纯内存逐像素重组！）
.venv\Scripts\python.exe 02_js_reverse/cases/L25_canvas_tile_descramble_lab/mock_server_and_client.py
```

**预期输出示例**：

```text
[L25 Canvas 切片混淆内容图片重组靶场 | Pillow + JS] 逐像素还原 PASS
  卡片规格   : 240x160 (4x4=16 块切片) | 纯内存重组，0 磁盘脏文件
  跨端洗牌   : Python(& 0xFFFFFFFF) == Node(>>> 0) 16/16 排列一致 PASS
  洗牌顺序   : [11, 2, 14, 7, 5, 9, 1, 13] ... (共 16 格)
  像素校验   : 混淆时错位 36000/38400 像素 -> 重组后差异 0/38400 像素 (100% 完美还原!)
```

---

## 4. 本关文件说明

- [`tile_shuffle.js`](./tile_shuffle.js)：模拟前端 FNV-1a + `xorshift32` + Fisher-Yates 图块洗牌算法。
- [`mock_server_and_client.py`](./mock_server_and_client.py)：纯内存 Pillow 生成卡片 -> 混淆下发 -> Python/Node 双端验算排列 -> 反向拼回并断言 0 像素误差。
- 下一关：前往 [L26 电商 H5 经典：JSONP 回调加签 (`mtopjsonp`) + `AES-128-CTR` 流模式加解密实战](../L26_jsonp_and_aes_ctr_stream_lab/README.md)！
