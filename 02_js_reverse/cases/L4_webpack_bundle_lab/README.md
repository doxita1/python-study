# L4 实战案例：Webpack 多模块打包加载器定位与抠取实战

> **难度**：★★★★☆（中高级接单核心技：遇到魔改加密不想手写 Python 时的必杀技！）  
> **运行环境**：100% 本地自闭环（Node.js 零第三方依赖 + Python `subprocess` 调用）  
> **核心技能**：识别 Webpack `!function(e){...}` 骨架 -> 暴露加载器 `r` -> 剥离干扰模块、只抠最小依赖链 -> 缺模块排错 -> Python 桥接调用  
> **上一关**：[L3 AES-CBC 双向加解密靶场](../L3_aes_request_response_lab/README.md)

---

## 1. 一图看懂 Webpack 打包结构（为什么直接复制函数会报错？）

现代前端项目（Vue / React / Angular）上线前都会经过 Webpack 打包，把几十个源码文件合并成下面这种结构：

```mermaid
flowchart LR
    A["外层自执行函数 !function(e){...}"] --> B["核心加载器 function r(id)"]
    B --> C["核心目标模块 m_signer"]
    C --> D["依赖模块 m_salt (盐值)"]
    C --> E["依赖模块 m_codec (魔改编码)"]
    C --> F["依赖模块 m_hash (定制摘要)"]
    B -. 剥离不抠 .-> G["干扰模块 m_ui_header / m_analytics"]
```

很多新手在 F12 里找到 `m_signer` 后，直接把里面的 `signRequest` 复制出来跑，结果满屏 `r is not defined` 或 `saltMod is not defined`——因为 **`m_signer` 离不开 Webpack 的加载器 `r` 和它引用的子模块**！

---

## 2. “抠 Webpack”万能 3 步法

对照 [`target_webpack_bundle.js`](./target_webpack_bundle.js)（模拟目标网站原包）和 [`extracted_loader.js`](./extracted_loader.js)（抠取成品）：

1. **找加载器并导出到全局**：在原包头部找到形如 `e[n].call(o.exports, o, o.exports, r)` 的函数 `r`，在它后面加一行 `wpRequire = r;`（并去掉末尾自动跑页面 UI 的 `return r("m_entry")`）。
2. **只抠目标模块 + 最小依赖链**：
   - 把目标模块 `"m_signer"` 放进模块字典；
   - 试跑 `wpRequire("m_signer")`，报错缺 `"m_salt"` 就去原包把 `"m_salt"` 粘进来；
   - 接着补 `"m_codec"`、`"m_hash"`，直到不再报缺模块为止（彻底无视 `m_ui_header`、`m_analytics` 等垃圾代码！）。
3. **封出口给 Python 调**：在文件底部用 `--json` 接收参数、输出 JSON，由 Python `demo.py` 通过 `subprocess`（或脚手架 [node_runner.py](../../toolkit/node_runner.py)）调用。

### 新手高频排错表

| 常见报错 | 真正原因 | 10 秒解决法 |
| :--- | :--- | :--- |
| `Cannot read properties of undefined (reading 'call')` | 漏抠了某个被 `r("xxxx")` 引用的子模块 | 在 `r(n)` 里加 `console.log(n)`，看报错前最后打印的模块 ID，回原包补上 |
| `window is not defined` | 某个模块头部引用了浏览器全局对象 | 在文件最顶部先加 `global.window = global;`（或在 [env_proxy_template.js](../../toolkit/env_proxy_template.js) 中补缺项） |
| 单个文件体积好几 MB，模块分散在多个 chunk | 目标用了异步分包 `webpackJsonp.push` | 把相关 chunk 里的模块对象合并进同一个 `{ ... }` 字典即可 |

---

## 3. 运行方式与预期输出

在仓库根目录执行：

```powershell
# 1) 运行原始模拟打包文件，观察其闭包内基准签名
node 02_js_reverse/cases/L4_webpack_bundle_lab/target_webpack_bundle.js

# 2) 运行抠取后的最小 Webpack 加载器（已剥离 4 个无关模块）
node 02_js_reverse/cases/L4_webpack_bundle_lab/extracted_loader.js

# 3) 运行 Python 端调用脚本（自动比对原包基准 100% 一致 + 批量翻页签名）
.venv\Scripts\python.exe 02_js_reverse/cases/L4_webpack_bundle_lab/demo.py
```

**预期输出示例**：

```text
[L4 Webpack 加载器实战 | Python -> Node] 全流程验算 PASS
  原包基准对照 : extracted_loader == target_webpack_bundle -> PASS
  基准 x_token : v4.92f1e0a7...
  动态翻页生成 : 共生成 3 组非标准魔改签名:
    1. kw=Python爬虫 | page=1 | digest=... | x_token=v4....
    2. kw=Python爬虫 | page=2 | digest=... | x_token=v4....
    3. kw=招投标采集 | page=3 | digest=... | x_token=v4....
```

---

## 4. 本关文件说明

- [`target_webpack_bundle.js`](./target_webpack_bundle.js)：模拟目标站点的原始 Webpack 8 模块打包文件。
- [`extracted_loader.js`](./extracted_loader.js)：抠取加载器 + 最小 4 模块依赖链的改造版。
- [`demo.py`](./demo.py)：Python `subprocess` 桥接调用与原包逐字一致性验证脚本。
- 脚手架通用模板参考：[webpack_loader_template.js](../../toolkit/webpack_loader_template.js)。
- 下一关（终极实战）：前往 [L5 `spa14` WebAssembly (`.wasm`) 黑盒直调实战](../L5_spa14_wasm_encrypt/README.md)！
