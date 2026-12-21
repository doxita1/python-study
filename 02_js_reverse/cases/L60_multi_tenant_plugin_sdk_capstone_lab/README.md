# L60 第 60 关架构压轴：多站点插件化逆向签名 SDK（`SignerRegistry`）三租户统一路由实战

> **难度**：★★★★★（60 关全套体系终极软件工程压轴关！）  
> **运行模式**：100% 本地自闭环（统一插件注册表 + 3 套异构加密租户 + 常驻 `PersistentNodeWorker`，零外部网络、零残留进程）  
> **核心技能**：从“写 1 个一次性脚本”跃迁为“用插件化 SDK 优雅维护 10+ 客户站点” -> 统一 `sign_request` / `decrypt_response` 抽象协议 -> 自动化常驻 Node Worker 生命周期回收  
> **前置阅读**：[盲测解密与高阶专题（JWE / scrypt / SVG / 插件化架构）](../../docs/16_盲测解密与高阶专题_JWE与scrypt与SVG数据与插件化架构.md) · [全套 60 关实战案例索引与速查矩阵](../../docs/10_全套29个实战案例索引与按需求速查矩阵.md)

---

## 1. 为什么接单超过 3 个客户后，必须升级成 `SignerRegistry` 插件架构？

如果每个客户站都复制粘贴一份 `spider_xxx.py`，很快就会陷入“请求层、加密层、解密层、进程清理代码全糊成一团”的维护噩梦。

本关示范专业自由职业者与爬虫架构师的标准做法——**把“业务采集调度”与“站点加解密细节”彻底解耦**：

```text
统一业务采集循环（永远只需 3 行代码，增减站点零改动！）
   with SignerRegistry.session() as reg:
       signer = reg.get(tenant_id)
       resp   = post(signer.sign_request(params, ts))
       items  = signer.decrypt_response(resp)
                 │
                 ├──> @register("alpha") : 纯 Python 规范串 HMAC-SHA256 + AES-128-CBC
                 ├──> @register("beta")  : 纯 Python AES-256-GCM 双向认证加密 (AAD)
                 └──> @register("gamma") : 懒加载常驻 PersistentNodeWorker (魔改多轮签名 + RC4)
                                           -> 退出 with 块自动 close() 零进程残留！
```

---

## 2. 一键运行与预期输出

在仓库根目录执行：

```powershell
# 1) 独立自测租户 Gamma 的 Node 签名与 RC4 引擎
node 02_js_reverse/cases/L60_multi_tenant_plugin_sdk_capstone_lab/tenant_gamma_signer.js

# 2) 独立自测 SignerRegistry 插件注册表与资源回收
.venv\Scripts\python.exe 02_js_reverse/cases/L60_multi_tenant_plugin_sdk_capstone_lab/signer_registry.py

# 3) 运行三租户统一路由压轴靶场（隔离 403 拦截 + 统一循环采回 9 条 + Worker 零残留回收）
.venv\Scripts\python.exe 02_js_reverse/cases/L60_multi_tenant_plugin_sdk_capstone_lab/mock_server_and_client.py
```

---

## 3. 本关文件说明与 60 关大师库终极联动

- [`tenant_gamma_signer.js`](./tenant_gamma_signer.js)：租户 Gamma 的魔改多轮混合签名 + RC4 解密引擎。
- [`signer_registry.py`](./signer_registry.py)：`@SignerRegistry.register` 插件注册表、`BaseTenantSigner` 统一接口与 `session()` 生命周期托管实现。
- [`mock_server_and_client.py`](./mock_server_and_client.py)：三租户多协议本地模拟网关与统一主循环回归脚本。
- **60 关全套工具联动**：
  - 遇到未知密文先跑 [`toolkit/cipher_trial.py`](../../toolkit/cipher_trial.py) 1 秒盲测解密配方；
  - 接新整站单先跑 [`toolkit/har_analyzer.py`](../../toolkit/har_analyzer.py) 过滤脱敏出 Handoff Card；
  - 用 [AI 逆向盲测解密与插件化多站交付提示词指南](../../../03_prompts/12_AI逆向盲测解密与插件化多站交付提示词指南.md) 的 **模板 S5** 一键把你手头的零散脚本重构为插件化 SDK，并随时用 [30 道互动排错闯关营（`C01`–`C30`）](../../challenges/README.md) 保持顶尖手感！
