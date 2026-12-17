# JS 逆向实战与算法库（`02_js_reverse`）

> 本模块用于系统沉淀 **Web 前端 JS 逆向笔记、常见加解密标准实现（Python / Node.js 对照）以及网站签名/响应解密实战案例**。成熟可用的加解密模块可直接复用到 `../01_crawler_starter/utils/` 中服务商业接单。

---

## 一、子目录组织规范

```text
02_js_reverse/
├── README.md                  # 本模块使用规范与逆向工作流
├── notes/                     # 逆向方法论笔记（DevTools 断点、调用栈追踪、AST/OB 混淆识别、补环境清单）
├── algorithms/                # 标准算法 Python & Node.js 对照模板（MD5 / HMAC / AES / DES / RSA / SM2 / SM4 等）
└── cases/                     # 实战案例归档（每个案例独立子目录）
    └── <站点简名>/
        ├── README.md          # 抓包现象、参数位置、加密链路分析与验证结果
        ├── sign.js            # 扣取/精简后的纯 JS 签名或解密脚本（如用 Node 调用）
        └── demo.py            # 可直接复跑验证的 Python 脚本
```

---

## 二、Node.js 逆向辅助环境准备（按需安装）

当某些非标准 JS 加密逻辑不适合纯 Python 改写时，推荐通过 Python `subprocess` 调用本机 `Node.js` 执行精简 JS 文件（比已停止维护的 `PyExecJS` 更稳定且无编码乱码）。

```powershell
# 在 02_js_reverse/ 目录下按需初始化 Node 依赖（node_modules/ 已被根目录 .gitignore 忽略）
cd 02_js_reverse
npm init -y
npm install crypto-js jsdom
```

---

## 三、AI 辅助 JS 逆向标准 4 步工作流

1. **人工浏览器定位（AI 替代不了这一步）**：
   - 在 Chrome DevTools（F12）中通过 `Ctrl+Shift+F` 搜索签名字段名（如 `sign` / `token` / `x-bogus`）或下 **XHR/fetch 断点**，顺着 **Call Stack** 找到真正做加密/解密的函数片段与关键变量值。
2. **喂给 AI 做算法分析与还原**：
   - 使用 [`../03_prompts/01_全场景接单提示词模板库.md`](../03_prompts/01_全场景接单提示词模板库.md) 中的 **JS 逆向还原提示词**，把抓包入参、密文样本与定位到的 JS 代码段提供给 AI。
3. **优先纯 Python，其次 Node 子进程**：
   - 标准算法（MD5 / SHA / HMAC / AES / RSA / Base64）优先用 Python `hashlib` / `hmac` / `pycryptodome` 直接实现（性能高、零跨进程开销）；
   - 魔改算法或强混淆片段先扣出最小 JS，用 `node` 验证输入输出与浏览器 100% 一致，再封装进 Python。
4. **沉淀与复用**：
   - 将验证通过的案例归档到 `cases/<站点简名>/`，通用工具函数抽离到 `../01_crawler_starter/utils/crypto_<模块名>.py`。

> **合规边界提醒**：本模块仅用于公开接口参数签名学习、响应编解码分析与合法授权项目开发，**不收纳、不编写任何验证码破解或绕过人机校验/权限控制的脚本**。
