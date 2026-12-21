# L17 实战案例：魔改算法识别与降维应对（自定义 Base64 码表 + 魔改初始向量 MD5）

> **难度**：★★★★☆（新手排坑必学关，还原商业站“看着像标准算法但 Python 永远算不对”的真相）  
> **运行模式**：100% 本地自闭环（纯 JS 魔改算法靶标 + Python `maketrans` / `NodeRunner` + `diff_debugger`，零网络依赖）  
> **核心技能**：用 10 秒基准测试 + `diff_debugger` 秒辨“是否魔改” -> 掌握自定义 Base64 3 行 `str.maketrans` 秒杀法 -> 掌握魔改哈希“直接扣 JS 跑 Node”的工程止损法则  
> **前置阅读**：[加密算法识别与参数定位实战手册](../../docs/04_加密算法识别与参数定位实战手册.md) · [3 分钟联调排错助手 `diff_debugger.py`](../../toolkit/diff_debugger.py)

---

## 1. 为什么你写出的标准 Python 算法，死活和浏览器结果对不上？

很多商业网站（例如第 14 讲吉林产权等高频案例）为了提高逆向门槛，并不会重新发明一套密码学，而是只给标准算法做**“微创魔改”**：

1. **自定义 Base64 码表（改字典）**：
   - 标准 Base64 码表：`ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/`
   - 本关魔改码表：`zyxwvutsrqponmlkjihgfedcba9876543210ZYXWVUTSRQPONMLKJIHGFEDCBA-_`
   - 抓包看起来像 Base64，末尾甚至还有 `=`，但 `base64.b64decode()` 解出来全是乱码！
2. **魔改 MD5 初始魔数（改 IV）**：
   - 标准 MD5 四个初始寄存器：`0x67452301`, `0xefcdab89`, `0x98badcfe`, `0x10325476`
   - 本关把第一个魔数 `A` 悄悄改成 **`0x13579bdf`**（只改了 1 个十六进制常量！）
   - 算出来照样是 **32 位小写十六进制**，但无论你怎么折腾入参，`hashlib.md5()` 永远不可能算出一样的值！

---

## 2. 2 分钟排查公式：怎么一眼确诊“对方改了标准算法”？

当你核对过入参完全一字不差（也跑过 [`toolkit/diff_debugger.py`](../../toolkit/diff_debugger.py) 排除了大小写、空格、时间戳精度、Hex/Base64 混用），结果却还是**长度相同、从第 0 个字符就开始完全不同**时，立刻做 **10 秒“黄金基准值”测试**：

1. 在 Chrome DevTools Console 里，直接把固定测试串 **`"123456"`** 喂给目标网站的加密函数：
   - 标准 `MD5("123456")` **永远等于** `e10adc3949ba59abbe56e057f20f883e`（详见 [`algorithms/02_hash_md5_sha_hmac.py`](../../algorithms/02_hash_md5_sha_hmac.py)）；
   - 如果目标站函数对 `"123456"` 吐出的不是这串值 -> **100% 实锤魔改（或内部偷偷拼接了隐藏盐值）！**
2. 顺手扫一眼加密函数源码：
   - 看到 64 字符长字符串紧挨着 `>> 2`、`<< 4`、`& 63` -> **自定义 Base64 码表**；
   - 看到 `0xefcdab89`、`0x98badcfe`、`0x10325476` 都在，唯独少了 `0x67452301`（换成了陌生十六进制数）-> **魔改初始向量 MD5**！

---

## 3. 商业接单降维打击口诀：改码表手写，改底层直接扣 JS！

| 魔改类型 | 推荐策略 | 本关实现位置 | 为什么这样选？ |
| --- | --- | --- | --- |
| **自定义 Base64 码表** | **3 行纯 Python `str.maketrans`** 映射标准库 | [`solution.py`](./solution.py) 的 `custom_b64_encode/decode` | 只换了字符映射表，底层位运算 100% 标准，3 行代码零开销且比调 Node 快百倍 |
| **魔改 MD5 / SHA / AES 底层常量或轮函数** | **直接扣出目标 JS，用 `NodeRunner` 原样运行** | [`solution.py`](./solution.py) 的 `node_modified_md5` | 手改 Python 位运算极易在有符号/无符号 32 位溢出处翻车；原样扣 JS 5 分钟 100% 精准落地！ |

---

## 4. 一键运行与预期输出

在仓库根目录执行：

```powershell
# 1) 独立运行魔改靶标 JS（对比标准 MD5("123456") 与魔改 IV 结果）
node 02_js_reverse/cases/L17_custom_base64_and_mod_hash_lab/custom_algo_target.js

# 2) 独立运行双策略解法自检（maketrans + diff_debugger 确诊 + NodeRunner 一致性）
.venv\Scripts\python.exe 02_js_reverse/cases/L17_custom_base64_and_mod_hash_lab/solution.py

# 3) 运行本地全链路靶场（标准库 403 -> diff_debugger 确诊 -> 混合策略抓 2 页 HTTP 200）
.venv\Scripts\python.exe 02_js_reverse/cases/L17_custom_base64_and_mod_hash_lab/mock_server_and_client.py
```

---

## 5. 本关文件说明与通关毕业指南

- [`custom_algo_target.js`](./custom_algo_target.js)：同时内置“自定义 64 位 Base64 码表”与“魔改初始向量 `0x13579bdf` 的纯 JS MD5”。
- [`solution.py`](./solution.py)：并排展示 `str.maketrans` 纯 Python 还原与 `diff_debugger` + `NodeRunner` 降维调用两大工程策略。
- [`mock_server_and_client.py`](./mock_server_and_client.py)：本地闭环验证靶场，证明标准库吃 `403`、混合降维方案连拿 2 页 `200`。
- **毕业实战挑战**：恭喜打通 L1–L17 全阶梯实战关！下一步可以前往 [新手排错互动闯关营（5 道真实 Bug 挑战）](../../challenges/README.md) 亲自上手修 Bug 检验真本事，并配合 [AI 提示词速查卡与报错急救手册](../../../03_prompts/04_JS逆向AI提示词速查卡与报错急救手册.md) 开启商业接单！
