# L9 实战案例：OB 混淆 + 控制流平坦化（`while-switch`）5-Pass AST 自动还原

> **难度**：★★★★☆（混淆对抗与编译原理核心关）  
> **运行模式**：100% 本地自闭环（Node.js + `@babel/*` + Python `NodeRunner`，零网络依赖）  
> **核心技能**：识破 OB 混淆 5 层套路 -> 用 Babel 把 JS 转成 AST 树 -> 写 5 个自动化 Pass 还原明文逻辑 -> 双端等价验算  
> **前置阅读**：[AST 静态还原入门模板](../../toolkit/ast_deobf_starter.js) · [前端发包与异步调试保姆级详解](../../docs/03_前端发包与异步调试保姆级详解.md)

---

## 1. 小白先懂：为什么肉眼看 OB 混淆代码像“天书”？

当你用 F12 抓到一个加签 JS，格式化之后却满屏都是 `_0x4f20(0x104)`、`_0x5c11["kAdd"](a, b)` 和一个巨大的 `while (!![]) { switch (_0xflow[_0xstep++]) { ... } }`，这就是爬虫逆向里最常见的 **OB 混淆（Obfuscator.io 风格）**。

不要慌！OB 混淆本质上只是把一段不到 20 行的干净代码，按固定模板套了 **5 层“马甲”**：

| 混淆层 | 混淆后的长相（你在 F12 看到的） | 真实意图（剥掉马甲后） | 对应还原 Pass |
| --- | --- | --- | --- |
| **第 1 层：大数组 + 自旋转 + 索引解码** | `_0x3a91()` + 自执行旋转 + `_0x4f20(0x104)` + 别名 `_0x2b18` | 隐藏所有敏感词（如 `"sha256"`、`"createHash"`） | **Pass 1**：隔离 `vm` 沙箱跑通解码器，把调用替换成明文字面量 |
| **第 2 层：转义字面量与常量拆分** | `"\x73\x68\x61\x32\x35\x36"`、`"\u5b89\u5168\u7b7e\u540d"`、`0x10 + 0x10`、`!![]` | 让你全局搜索 `sha256` 搜不到 | **Pass 1 & 2**：删掉 `node.extra` + `path.evaluate()` 常量折叠 |
| **第 3 层：花指令代理对象** | `_0x5c11["kAdd"](a, b)`、`_0x5c11["kCall2"](fn, x, y)` | 把简单的 `a + b` 和 `fn(x, y)` 绕弯包装成对象方法调用 | **Pass 2**：识别纯代理对象，自底向上全部内联还原 |
| **第 4 层：中括号属性访问** | `Object["keys"](params)["sort"]()` | 隐藏标准方法名，破坏编辑器跳转 | **Pass 3**：合法标识符全部还原为 `Object.keys(params).sort()` |
| **第 5 层：`while-switch` 控制流平坦化** | `var _0xflow = "3|0|4|1|5|2".split("|"); while (true) { switch (...) }` | 打乱代码从上到下的阅读顺序，让单步调试跳来跳去 | **Pass 4**：读取分发顺序数组，按 `3 -> 0 -> 4 -> 1 -> 5 -> 2` 拼回顺序代码 |
| **扫尾清理** | 已经不再被用到的 `_0x3a91`、`_0x4f20`、`_0x5c11`、死 `if` 分支 | 干扰视线的空壳垃圾代码 | **Pass 5**：刷新作用域引用计数，引用为 0 的整块删除 |

---

## 2. 还原前后直观对照（Before vs After）

### 还原前（[`obfuscated_target.js`](./obfuscated_target.js) 核心节选）

```js
var _0xflow = _0x5c11["pFlow"][_0x2b18(0x10a)](_0x5c11["pSep"]);
var _0xstep = 0x0;
while (!![]) {
  switch (_0xflow[_0xstep++]) {
    case "0":
      _0xcanon = _0xkeys[_0x2b18(0x102)](function (_0xk) {
        return _0x5c11["kAdd"](_0x5c11["kAdd"](_0xk, _0x5c11["pEq"]), String(params[_0xk]));
      })[_0x2b18(0x103)](_0x5c11["pAmp"]);
      continue;
    case "1":
      _0xdigest = _0xcrypto[_0x2b18(0x105)](_0x5c11["pAlg"])[_0x2b18(0x106)](_0xsalted)[_0x2b18(0x107)](_0x5c11["pHex"]);
      continue;
    case "2":
      return { sign: _0xsig, canonical: _0xcanon, ... };
    case "3":
      if (_0x5c11["kEq"]("\x64\x65\x61\x64", "\x6c\x69\x76\x65")) { return { sign: "fake_dead_branch" }; }
      _0xkeys = Object[_0x2b18(0x100)](params || {})[_0x2b18(0x101)]();
      continue;
    ...
  }
  break;
}
```

### 还原后（运行 [`deobf_pipeline.js`](./deobf_pipeline.js) 5-Pass 输出）

```js
function signPayload(params) {
  var _0xkeys, _0xcanon, _0xmask, _0xsalted, _0xdigest, _0xsig;
  _0xkeys = Object.keys(params || {}).sort();
  _0xcanon = _0xkeys.map(function (_0xk) {
    return _0xk + "=" + String(params[_0xk]);
  }).join("&");
  _0xmask = _0xmixMask(_0xcanon.length, 90);
  _0xsalted = "v2_" + _0xcanon + ("|" + "ob_lab_salt_2026") + ("|" + String(_0xmask));
  _0xdigest = _0xcrypto.createHash("sha256").update(_0xsalted).digest("hex");
  _0xsig = "sig_" + _0xdigest.slice(0, 32);
  return {
    sign: _0xsig,
    canonical: _0xcanon,
    digest_prefix: _0xdigest.slice(0, 12),
    checksum: _0xmask,
    label: "安全签名"
  };
}
```

一眼就能看穿全部业务逻辑：参数按 key 排序拼 `k=v&...` -> 计算 `(len ^ 90) + 16` -> 拼前缀与盐值 -> 做标准 `SHA256` -> 取前 32 位加 `sig_` 前缀！

---

## 3. 为什么 AST 还原必须按“流水线顺序”执行？

```text
原始 OB 源码
   │
   ▼ [Pass 1] VM 沙箱解字符串数组 + 去转义
   │          把 _0x2b18(0x10b) 变成 "3|0|4|1|5|2"，此时还包在 _0x5c11 里
   ▼ [Pass 2] 内联 _0x5c11 花指令 + 折叠常量/死分支
   │          把 _0x5c11["pFlow"] 变成 "3|0|4|1|5|2"，把 0x10+0x10 变成 32，删掉死 if
   ▼ [Pass 3] 中括号转点号
   │          把 "3|0|4|1|5|2"["split"]("|") 变成 "3|0|4|1|5|2".split("|")
   ▼ [Pass 4] 反控制流平坦化
   │          现在分发数组已经是清晰字面量，直接把 while-switch 拉平成线性代码！
   ▼ [Pass 5] 作用域引用扫描 + 死代码清理
              _0x3a91 / _0x4f20 / _0x2b18 / _0x5c11 引用数归零，安全整块移除
```

> **新手避坑提示**：千万不要用正则表达式强行替换混淆代码！一旦遇到嵌套括号 `_0x5c11["kAdd"](_0x5c11["kAdd"](a, b), c)` 或运算符优先级，正则必然翻车；而 Babel AST 操作的是语法树节点，能自动补全括号并保证语法 100% 合法。

---

## 4. 一键运行与预期输出

在仓库根目录执行：

```powershell
# 1) 直接运行混淆靶标，查看原始输出
node 02_js_reverse/cases/L9_ob_ast_deobfuscation_lab/obfuscated_target.js

# 2) 运行 5-Pass Babel AST 还原流水线（内存中处理，不污染仓库目录）
node 02_js_reverse/cases/L9_ob_ast_deobfuscation_lab/deobf_pipeline.js

# 3) 运行 Python 自动验收脚本（AST 还原到临时目录 + 4 组参数 100% 逐字节等价验算）
.venv\Scripts\python.exe 02_js_reverse/cases/L9_ob_ast_deobfuscation_lab/demo.py
```

**预期输出示例**：

```text
[L9 OB 混淆 + 控制流平坦化 AST 还原实战] PASS
  规模压缩   : 代码行数 190 -> 41 | AST 节点 551 -> 193
  5-Pass统计 : 字符串解码=18 | 代理内联=22 | 常量折叠=7 | 点号化=11 | 平坦化还原=1 | 死代码清理=8
  等价性验算 : 4/4 组多形态参数 100% 逐字节一致 (orig == deobf)
  首条签名例 : sig_ecbe3b98e47385eaa95233fa017943c8 | canonical=keyword=python&page=1&ts=1700000000 | label=安全签名
  中文参数例 : sig_851b50cb43ec7969e2357ace08bb02a7 | checksum=124
```

---

## 5. 本关文件说明与进阶联动

- [`obfuscated_target.js`](./obfuscated_target.js)：含 5 层典型 OB 混淆与 `while-switch` 控制流平坦化的可运行签名靶标。
- [`deobf_pipeline.js`](./deobf_pipeline.js)：基于 `@babel/parser` + `@babel/traverse` + `@babel/generator` + `vm` 的 5-Pass 自动反混淆流水线。
- [`demo.py`](./demo.py)：通过 [`toolkit/node_runner.py`](../../toolkit/node_runner.py) 驱动还原并完成 4 组样本 100% 逐字节一致性验收。
- **AI 提效联动**：遇到真实商业站的变体 OB 混淆时，可直接参考 [JS 逆向分场景 AI 实战案例集](../../../03_prompts/03_JS逆向分场景AI实战案例集.md) 中的 OB AST 还原对话脚本让 AI 帮写定制 Pass！
- **下一关**：前往 [L10 补环境与原型链检测实战](../L10_proxy_env_patch_lab/README.md)，看看当加密代码不混淆但暗中检测浏览器 DOM/原型链并返回“假签名”时怎么用 `Proxy` 一秒定位！
