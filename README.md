# Python 爬虫、JS 逆向与商业接单工具库（`python-study`）

> 本仓库采用**多模块分层架构**，集中沉淀个人 Python 商业爬虫接单脚手架、JS 逆向实战模块、AI 辅助做单提示词武器库以及全流程接单教程，支持任意新电脑 `git clone` 后开箱即用。

---

## 一、仓库模块总览

| 模块目录 | 模块定位 | 当前状态 | 核心内容与入口 |
| :--- | :--- | :---: | :--- |
| **[`01_crawler_starter/`](./01_crawler_starter/)** | **商业爬虫接单脚手架 v2.0** | ✅ 已就绪 | 三引擎基类（`curl_cffi` / `aiohttp` / `DrissionPage`）、断点续爬、美化 Excel/CSV/质量报告、一键建单与安全打包、B站初音手办实战与 `scrape.center` 全测脚本（[查看详情](./01_crawler_starter/README.md)） |
| **[`02_js_reverse/`](./02_js_reverse/)** | **JS 逆向实战与算法库** | 🚧 持续沉淀 | 逆向笔记（`notes/`）、标准加解密 Python/Node 对照模板（`algorithms/`）、网站逆向实战案例（`cases/`）（[查看详情](./02_js_reverse/README.md)） |
| **[`03_prompts/`](./03_prompts/)** | **AI 辅助接单提示词武器库** | ✅ 已就绪 | [AI 做单总指南与绿/黄/红灯适用边界](./03_prompts/00_AI辅助做单总指南与适用边界.md)、[全场景接单提示词模板库](./03_prompts/01_全场景接单提示词模板库.md) |
| **[`04_docs/`](./04_docs/)** | **课程总结与接单全流程教程** | ✅ 已就绪 | [总览导航](./04_docs/00_总览与快速导航.md)、[25 讲课程体系全景总结](./04_docs/01_课程体系全景总结.md)、[开发环境准备清单](./04_docs/02_接单开发环境准备清单.md)、[接单与交付 SOP](./04_docs/03_爬虫接单与交付全流程SOP.md) |
| **[`SESSION_HANDOFF.md`](./SESSION_HANDOFF.md)** | **跨设备 / 新会话交接清单** | ✅ 实时维护 | 项目结构、硬约束、踩坑备忘、高 ROI 看课清单与新会话开场提示词 |

---

## 二、目录结构树

```text
python-study/
├── README.md                                  # 本仓库总导航
├── SESSION_HANDOFF.md                         # 新电脑 / 新会话一键导入上下文
├── .gitignore                                 # 统一忽略 .venv / .env / node_modules / output / logs
│
├── 01_crawler_starter/                        # 【模块 01】商业爬虫接单脚手架（可独立打包交付）
│   ├── README.md                              # 脚手架使用手册与靶场练手指南
│   ├── main.py                                # 统一 CLI 启动入口
│   ├── config.py / check_env.py               # .env 配置加载 & 21 核心库一键体检
│   ├── docker-compose.yml / requirements.txt  # 本地三库容器编排 & 完整依赖清单
│   ├── .env.example                           # 敏感配置模板
│   ├── spiders/                               # 三引擎基类 + demo_ssr1 / demo_spa1 / order_bili_miku
│   ├── utils/                                 # http / async / browser / proxy / cleaners / storage / logger
│   ├── tools/                                 # new_order.py（5秒建单）& package_delivery.py（脱敏打包）
│   └── scrape_center_benchmark/               # scrape.center 54 案例全量实测脚本
│
├── 02_js_reverse/                             # 【模块 02】JS 逆向专项模块（后续重点扩展）
│   ├── README.md                              # 逆向目录规范、Node 环境配置与 Python 对接流程
│   ├── notes/                                 # DevTools 断点、混淆识别、补环境笔记
│   ├── algorithms/                            # MD5 / HMAC / AES / RSA / SM4 等 Python & Node 对照实现
│   └── cases/                                 # 按站点归档的实战逆向案例（附抓包说明与还原脚本）
│
├── 03_prompts/                                # 【模块 03】AI 辅助接单提示词武器库
│   ├── 00_AI辅助做单总指南与适用边界.md
│   └── 01_全场景接单提示词模板库.md
│
└── 04_docs/                                   # 【模块 04】爬虫课程总结与商业接单 SOP
    ├── 00_总览与快速导航.md
    ├── 01_课程体系全景总结.md
    ├── 02_接单开发环境准备清单.md
    └── 03_爬虫接单与交付全流程SOP.md
```

---

## 三、新电脑 1 分钟快速启动

> 建议将本仓库克隆到**纯英文路径**下（例如 `python-study/`），在仓库根目录建一个共享 `.venv` 即可同时运行所有模块。

```powershell
# 1. 克隆仓库并进入目录
git clone https://github.com/doxita1/python-study.git
cd python-study

# 2. 创建共享 Python 3.12 虚拟环境并安装核心依赖
uv venv .venv --python 3.12
uv pip install --python .venv/Scripts/python.exe -r 01_crawler_starter/requirements.txt
# （macOS / Linux 路径为 .venv/bin/python）

# 3. 初始化脚手架配置文件（真实 .env 不会被 Git 提交）
copy 01_crawler_starter\.env.example 01_crawler_starter\.env

# 4. 环境一键体检 & 跑通演示单
.venv/Scripts/python.exe 01_crawler_starter/check_env.py
cd 01_crawler_starter
..\.venv\Scripts\python.exe main.py --spider ssr1 --pages 2
```

---

## 四、后续模块扩展约定

以后新增学习方向或专项工具，按统一编号继续挂在根目录即可，保持各模块职责清晰、互不污染：

- `01_crawler_starter/`：接单脚手架与通用爬虫工程代码（对外交付源码时直接用其内部 `tools/package_delivery.py` 脱敏打包）
- `02_js_reverse/`：JS 逆向笔记、加解密算法对照库、站点还原案例（纯 Node 依赖统一由 `.gitignore` 忽略 `node_modules/`）
- `03_prompts/`：AI 协同做单提示词与场景边界
- `04_docs/`：体系化教程、环境清单与接单 SOP
- `05_.../`（预留）：后续可按需扩展 App 抓包逆向、自动化工具箱、数据分析交付模板等模块
