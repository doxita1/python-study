# L38 实战案例：进阶混淆 —— `Proxy` 动态键名陷阱 + 逗号表达式 (`SequenceExpression`) AST 还原

> **难度**：★★★★☆（常见于 Terser/Uglify 极限压缩 + 自定义轻量商业保护，对应 [新手逐行读代码精讲集](../../docs/12_新手逐行读代码精讲集_5段真实混淆签名源码拆解.md)）  
> **运行环境**：100% 本地自闭环（Node Babel AST + Python `NodeRunner` + 临时目录自动销毁）  
> **核心技能**：10 秒看懂逗号表达式返回值规则 -> 识别 `Proxy` 藏密钥 -> 写 Babel `SequenceExpression` 展开 Visitor 将 `N -> 0`  
> **前置案例**：[L9 OB 混淆多 Pass AST 还原](../L9_ob_ast_deobfuscation_lab/README.md) ｜ **上一关**：[L37 ECDH + ChaCha20-Poly1305 实战](../L37_ecdh_chacha20_poly1305_lab/README.md)

---

## 1. 压缩/混淆 JS 里最让小白抓狂的两个“非 OB”套路

### 套路 1：`Proxy` 动态键名藏密钥（全局搜不到字符串！）

```js
// 源码里看不到 "PRX_SALT_2026"，只看得到 _cfg._s0 和 _cfg["_k1"]！
const _cfg = new Proxy(_rawVault, {
  get(target, prop) { return decodeXor(target[prop]); }
});
```

**解法**：在 AST Pass 1 中，加载只读 `_cfg` 代理对象，遇到 `MemberExpression` (`_cfg.xxx` / `_cfg["xxx"]`) 直接求值替换为真正的 `StringLiteral` / `NumericLiteral`！

### 套路 2：嵌套逗号表达式 (`SequenceExpression`)

JS 的逗号运算符 **`(表达式1, 表达式2, 表达式3)`** 会**按从左到右顺序全部执行**，并把**最后一个表达式的值**当作整个括号的返回值！  
Terser 压缩器和混淆器极爱把 `return` 和三元条件全塞进一坨逗号表达式：

```js
// 展开前（1 行套娃）
return (u = fmt(uid), p > 3 ? (tier = "deep", p = p * 2) : (tier = "head", p = p + 10), sign(u, p));

// Babel AST 展开后（SequenceExpression: N -> 0，瞬间变人话！）
u = fmt(uid);
if (p > 3) {
  tier = "deep";
  p = p * 2;
} else {
  tier = "head";
  p = p + 10;
}
return sign(u, p);
```

---

## 2. 运行方式与预期输出

在仓库根目录执行：

```powershell
# 1) 独立运行原始 Proxy + 逗号表达式混淆目标
node 02_js_reverse/cases/L38_proxy_and_comma_obf_lab/comma_proxy_target.js

# 2) 运行 Babel AST 联合展开器（Proxy 常量化 + 逗号表达式归零 + 内存验证一致）
node 02_js_reverse/cases/L38_proxy_and_comma_obf_lab/ast_comma_unroller.js

# 3) Python 端跨 3 组载荷验证展开前后 100% 逐字节等价（零仓库临时文件）
.venv\Scripts\python.exe 02_js_reverse/cases/L38_proxy_and_comma_obf_lab/demo.py
```

**预期输出示例**：

```text
[L38 Proxy 动态键名 + 逗号表达式 AST 还原实战 | Python -> Node] 验证 PASS
  AST 指标   : SequenceExpression 3 -> 0 | Proxy 动态属性常量化 4 处
  隐藏密钥显形: 已自动还原明文盐 'PRX_SALT_2026' 与密钥 'COMMA_KEY_V38' (0 仓库脏文件)
  等价性验算 : 3/3 组载荷(含 head/deep 双分支) 100% 逐字节一致:
    1. uid=User_007    | page=2  | tier=head -> px38....
    2. uid=VIP_888     | page=5  | tier=deep -> px38....
    3. uid=Crawler_Pro | page=10 | tier=deep -> px38....
```

---

## 3. 本关文件说明

- [`comma_proxy_target.js`](./comma_proxy_target.js)：含 `Proxy` 动态解码与嵌套逗号表达式的混淆签名目标。
- [`ast_comma_unroller.js`](./ast_comma_unroller.js)：3-Pass Babel AST 还原管道（Proxy 常量内联 -> `SequenceExpression` 归零 -> 死代码剔除）。
- [`demo.py`](./demo.py)：`NodeRunner` + 临时目录跨 3 组载荷双分支等价性验证脚本。
- 下一关：前往 [L39 加密不透明游标 (`next_cursor`) 与断点续采 Checkpoint 实战](../L39_encrypted_cursor_checkpoint_lab/README.md)！
