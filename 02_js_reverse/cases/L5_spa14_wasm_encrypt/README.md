# L5 实战案例：`spa14.scrape.center` WebAssembly (`.wasm`) 黑盒直调实战

> **难度**：★★★★★（进阶杀手锏：把 `.wasm` 二进制当成现成函数库直接跑！）  
> **目标站**：`https://spa14.scrape.center/`（合法公开爬虫练习靶场）  
> **核心技能**：F12 捕获 `.wasm` 文件 -> 定位 `this.$wasm.asm.encrypt(offset, ts)` 调用点 -> 用 Node.js 原生 `WebAssembly.instantiate()` 黑盒直调 -> 全程 0 浏览器毫秒级翻页采集  
> **上一关**：[L4 Webpack 多模块打包加载器抠取实战](../L4_webpack_bundle_lab/README.md)

---

## 1. 什么是 WebAssembly (`.wasm`)？新手为什么一看到就怕？

你可以把 `.wasm` 理解成“**能在浏览器里直接运行的编译版 `.dll` / `.exe` 函数库**”——通常是开发者用 C / C++ / Rust 写好加密算法，再编译成二进制 `.wasm` 放到前端，防止别人直接看明文 JS。

**新手最常走的弯路**：一看到 `.wasm` 就急着装 `wabt` / `wasm2c` / `IDA` 去硬啃反编译汇编！  
**商业接单降维解法（90% 的场景直接通关）**：

> **能直接调用的 `.wasm` 文件，就别费劲去反编译！**  
> Node.js 原生内置了和 Chrome 浏览器一模一样的 `WebAssembly` 引擎。只要把目标站的 `.wasm` 下载下来，用 5 行代码 `WebAssembly.instantiate()` 加载，就能直接调用里面的导出加密函数！

---

## 2. F12 定位 3 步法

1. **抓包找 `.wasm` 资源**：打开 `https://spa14.scrape.center/`，在 **Network** 面板勾选 `Wasm`（或直接过滤 `wasm`），刷新页面，立刻抓到：
   ```text
   GET https://spa14.scrape.center/js/Wasm.wasm   （仅 232 字节！）
   ```
2. **顺着 `/api/movie/` 找 `sign` 参数来源**：在 **Fetch/XHR** 中找到 `/api/movie/?limit=10&offset=0&sign=...`，点进 Initiator 指向的 `chunk-67143ceb.*.js` 的 `onFetchData`：
   ```js
   onFetchData: function () {
     var n = (this.page - 1) * this.limit;
     var e = this.$wasm.asm.encrypt(
       n,
       parseInt(Math.round(new Date().getTime() / 1e3).toString())
     );
     this.$axios.get(this.$store.state.url.index, {
       params: { limit: this.limit, offset: n, sign: e }
     });
   }
   ```
3. **直调 `.wasm` 导出函数**：在 Node.js 里直接实例化该 `.wasm`，打印 `Object.keys(instance.exports)`，一眼就能看到导出的 `encrypt` 函数，传入 `(offset, timestamp)` 即刻算出与浏览器分毫不差的 `sign`！

---

## 3. 运行方式与预期输出

在仓库根目录执行：

```powershell
# 1) 独立运行 Node.js WASM 黑盒调用脚本（零第三方依赖，自动拉取并缓存到系统临时目录）
node 02_js_reverse/cases/L5_spa14_wasm_encrypt/wasm_caller.js

# 2) 运行 Python 实战脚本（全程不开浏览器，实时翻页抓取 spa14 第 1~2 页共 20 部电影！）
.venv\Scripts\python.exe 02_js_reverse/cases/L5_spa14_wasm_encrypt/demo.py
```

**预期输出示例**：

```text
[L5 spa14 WASM | Python -> Node WebAssembly] 零浏览器实时采集成功
  WASM 信息   : 232 bytes | 导出函数: memory, encrypt, __indirect_function_table, _initialize...
  第 1 页签名 : offset=0  -> sign=599292912 -> 抓回 10 条 (HTTP 200)
  第 2 页签名 : offset=10 -> sign=599292922 -> 抓回 10 条 (HTTP 200)
  累计采得    : 20 条 / 站点总计 100 部电影，代表样本:
    1. 霸王别姬 | 评分 9.5 | 上映 1993-07-26
    2. 这个杀手不太冷 | 评分 9.5 | 上映 1994-09-14
    3. V字仇杀队 | 评分 8.9 | 上映 2005-12-11
    4. 少年派的奇幻漂流 | 评分 8.9 | 上映 2012-11-22
```

---

## 4. 本关文件说明与进阶提示

- [`wasm_caller.js`](./wasm_caller.js)：纯 Node.js 原生 `WebAssembly.instantiate` 黑盒调用脚本（支持 `--offset` / `--ts` / `--wasm` / `--json` 参数）。
- [`demo.py`](./demo.py)：下载并校验 `\x00asm` 魔数（缓存于系统临时目录，不污染 Git 仓库），调用 `wasm_caller.js` 实时抓取 2 页电影。
- **进阶提示**：当 `.wasm` 接收/返回的是**字符串**而不是整数（例如 `spa15.scrape.center`）时，需要借助 Emscripten 胶水代码（`ccall` / `cwrap` 或读写 `memory.buffer` 线性内存），原理完全一致！
- 回到总教程，学习如何把 L1~L5 的签名能力封装进接单脚手架：[小白零基础入门到实战阶梯教程](../../docs/02_小白零基础入门到实战阶梯教程.md)。
