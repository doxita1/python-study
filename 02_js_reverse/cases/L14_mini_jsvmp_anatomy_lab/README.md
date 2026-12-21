# L14 实战案例：JSVMP（虚拟机保护）零恐惧入门与插桩日志还原

> **难度**：★★★★★（高阶进阶认知：看懂 JSVMP 怎么回事 + 学会“插桩看数据流” + 商业止损决策，对应课程第 32–33 讲）  
> **运行环境**：100% 本地自闭环（Node.js 零第三方依赖 + Python `NodeRunner` 对比验证）  
> **核心技能**：一眼识别 JSVMP -> 在分发器循环挂 Logpoint/插桩日志 -> 从栈顶数据流 30 秒还原隐藏算法 -> 何时该切补环境/RPC 止损  
> **深度阅读**：[混淆反混淆与补环境深度指南](../../docs/05_混淆反混淆与补环境深度指南.md) ｜ **上一关**：[L13 多 Chunk 异步 Webpack 自动模块收集器](../L13_async_webpack_chunk_lab/README.md)

---

## 1. 什么是 JSVMP？小白怎么 3 秒认出它？

普通混淆（如 [L9](../L9_ob_ast_deobfuscation_lab/README.md)）只是把 JS 代码“化了浓妆”，本质还是 JS 语法，所以 Babel AST 可以把它洗回原样。  
而 **JSVMP（JavaScript Virtual Machine Protection）** 更狠一步——它干脆**自己发明了一套“暗号指令表”**：

```mermaid
flowchart LR
    A["原本 5 行明文签名代码"] --> B["编译成一串整数数组<br/>[1, 0, 2, 0, 3, 4, 8, ...]"]
    B --> C["塞进自建 while + switch<br/>栈式虚拟机解释器"]
    C --> D["运行时逐条弹栈/运算<br/>输出最终签名"]
    C -. 插桩日志 Logpoint .-> E["直接打印每步栈顶数据变化<br/>30 秒看穿隐藏公式！"]
```

**在 F12 里 3 秒认出 JSVMP 的 3 大特征**：
1. 有一大段超长的整数数组或奇怪编码字符串（字节码）+ 常量数组；
2. 找不到任何 `CryptoJS` / `md5` / `token` 业务拼接逻辑，堆栈永远停在同一个巨大的 **`while (...) { switch (opcode) { ... } }`** 里；
3. 大量出现 `stack.push(...)`、`stack.pop()`、`registers[i]`、`pc++` 等寄存器/栈操作！

---

## 2. 破局绝招：为什么“插桩打日志”比手撕反编译快 10 倍？

很多同学一看到字节码数组就想把 100 个 `case` 全翻译成汇编指令——其实**大可不必**！  
真实逆向中，算法无论藏在多深的虚拟机里，**核心明文、哈希摘要、分段切片、异或结果都必须以普通 JS 字符串/数字的形式经过虚拟机栈顶！**

只要在分发器 `switch` 结束后打一个 **Logpoint（日志点）** 打印 `stack[stack.length - 1]`（见 [`opcode_tracer.js`](./opcode_tracer.js)），控制台瞬间就会吐出完整数据流：

1. `vmp_v1:/api/v3/report|1|1700000000|JSVMP_KEY_2026`（哈希前明文现形！）
2. `64 位十六进制 SHA-256`（标准摘要现形！）
3. 截取前 16 位 `slice(0, 16)` + 后 16 位 `slice(16, 32)`
4. 对后 16 位字节做 `XOR 0x5a` 并转大写
5. 拼成 `vm1.<前段>.<异或大写后段>`！

**连字节码第 17 条是什么都不用背，5 行纯 Python 直接 100% 还原！**

---

## 3. 商业接单务实止损表：遇到真实大厂 JSVMP 什么时候该换招？

| JSVMP 复杂度 | 推荐打法 | 预计耗时 |
| :--- | :--- | :---: |
| 轻量/中度 JSVMP（标准算法套壳，指令数 < 1000 步） | **插桩日志看数据流 -> 纯 Python 还原**（本案例思路） | 1~3 小时 |
| 重度 JSVMP（数万步指令 + 自定义位运算，但只查普通浏览器环境） | **不要硬读指令！** 整段扣出来走 **Proxy 补环境**（见 [L10](../L10_proxy_env_patch_lab/README.md)） | 半天~1 天 |
| 超重度 JSVMP + 强 Canvas/WebGL 指纹（中小数据量单） | **直接走本地 WebSocket RPC**（见 [L11](../L11_local_rpc_ws_lab/README.md)）或浏览器监听 | 30 分钟 |
| 伴随人机验证码 / 瑞数 / Akamai 强 WAF 拦截 | **红灯禁区：立即止损拒单**（合规底线） | 0 分钟 |

---

## 4. 运行方式与预期输出

在仓库根目录执行：

```powershell
# 1) 独立运行黑盒 Mini-JSVMP 虚拟机目标
node 02_js_reverse/cases/L14_mini_jsvmp_anatomy_lab/mini_jsvmp_target.js

# 2) 运行插桩日志追踪器，亲眼看 6 个核心数据流里程碑如何揭开公式
node 02_js_reverse/cases/L14_mini_jsvmp_anatomy_lab/opcode_tracer.js

# 3) Python 端验证：黑盒 JSVMP == 5 行纯 Python 还原公式（3 组载荷 100% 一致！）
.venv\Scripts\python.exe 02_js_reverse/cases/L14_mini_jsvmp_anatomy_lab/demo.py
```

**预期输出示例**：

```text
[L14 Mini-JSVMP 字节码解剖与插桩还原 | Python -> Node] 验证 PASS
  插桩追踪统计 : 共 34 步 VM 指令，提炼 6 个关键数据流节点:
    - 1. 哈希前明文拼接完成: vmp_v1:/api/v3/report|1|1700000000|JSVMP_KEY...
    - 2. SHA-256 摘要输出: ...
    - 3. 截取前段 slice(0, 16): ...
    - 4. 截取后段 slice(16, 32): ...
    - 5. 字节异或 XOR(0x5a): ...
    - 6. 最终组装返回: vm1....
  纯Python验证 : 3/3 组跨参数测试 JSVMP == 纯Python(5行) 100% 一致 (基准=vm1....)
```

---

## 5. 本关文件说明

- [`mini_jsvmp_target.js`](./mini_jsvmp_target.js)：~100 行紧凑可运行的栈式 Mini-JSVMP 字节码虚拟机目标。
- [`opcode_tracer.js`](./opcode_tracer.js)：分发器插桩追踪与 6 步核心数据流提炼脚本。
- [`demo.py`](./demo.py)：Python `NodeRunner` 调用黑盒 JSVMP + 插桩追踪 + 5 行纯 Python 还原一致性验证。
- 下一关：前往 [L15 商业接单端到端闭环实战（逆向 + 脚手架 + 交付 Excel）](../L15_commercial_order_e2e_lab/README.md)！
