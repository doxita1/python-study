# L59 实战案例：可视化图表与样式防爬（`SVG <path>` 折线图反算 + CSS Sprite 图标偏移映射）

> **难度**：★★★☆☆（行情分时图 / 历史价格走势 / 商家星级评分高频非加密反爬关）  
> **运行模式**：100% 本地自闭环（纯 Python 标准库 `xml.etree.ElementTree` + `re`，零额外依赖）  
> **核心技能**：破解 HTML 正文里根本找不到价格数字与星级文字的视觉反爬 -> 掌握 SVG 坐标系（`y=0` 在顶部）线性反算公式 -> 解析 `M`/`L`/`H`/`V` 路径指令与动态 CSS Sprite 偏移坐标  
> **前置阅读**：[盲测解密与高阶专题（JWE / scrypt / SVG / 插件化架构）](../../docs/16_盲测解密与高阶专题_JWE与scrypt与SVG数据与插件化架构.md) · [L24 动态字体与 CSS 偏移实战](../L24_font_woff_and_css_offset_lab/README.md)

---

## 1. 为什么网页上清清楚楚画着价格折线和五星评分，爬虫抓回来的文本却是空的？

很多比价网、股票分时图和点评类网站根本不返回明文 JSON，而是直接把数值“画”在 DOM 里：
1. **SVG `<path d="M 40,140 L 144,100 H 248 V 60 ..."/>`**：历史价格直接变成了一串像素坐标！且不同页面/每次刷新 Y 轴量程（`y_min` / `y_max`）还会动态变化；
2. **CSS Sprite 雪碧图偏移**：评分徽章在 HTML 里只是空壳 `<span class="ico-badge" style="background-position: -64px -32px"></span>`，全靠不同像素偏移切出不同星级图标！

---

## 2. SVG 坐标反算核心公式（务必记住 `y=0` 在最上方！）

```text
y = plot_top    (像素值最小，例如 y=20)  <--->  最大值 y_max (例如 340.00)
      │
      │   y_px 越大，代表价格越低！
      ▼
y = plot_bottom (像素值最大，例如 y=180) <--->  最小值 y_min (例如 180.00)

反算公式：
  value = y_max - ((y_px - plot_top) / (plot_bottom - plot_top)) * (y_max - y_min)
```

- **解析 `<path d="...">` 4 大指令**：
  - `M x,y`：移动到起点 `(x, y)`；
  - `L x,y`：画直线到 `(x, y)`；
  - `H x`：保持当前 `y` 不变，水平移动到 `x`（代表价格持平！）；
  - `V y`：保持当前 `x` 不变，垂直跳变到 `y`（代表同刻度盘中跳变！）。

---

## 3. 一键运行与预期输出

在仓库根目录执行：

```powershell
# 1) 独立自测 SVG M/L/H/V 路径解析与坐标反算函数
.venv\Scripts\python.exe 02_js_reverse/cases/L59_svg_path_and_css_sprite_data_lab/svg_sprite_parser.py

# 2) 运行两轮动态量程 + 动态 CSS Sprite 靶场（常规文本提取 0 命中 -> 动态反算误差 < 0.01）
.venv\Scripts\python.exe 02_js_reverse/cases/L59_svg_path_and_css_sprite_data_lab/mock_server_and_client.py
```

---

## 4. 本关文件说明与第 60 关架构压轴

- [`svg_sprite_parser.py`](./svg_sprite_parser.py)：纯标准库 SVG `<path>` 状态机解析器、Y 轴线性反算函数与 CSS Sprite 偏移查表器。
- [`mock_server_and_client.py`](./mock_server_and_client.py)：两轮动态量程靶场，验证 14 个价位点误差 `< 0.01` 与 6 个评分徽章 100% 精确还原。
- **第 60 关终极架构压轴**：前往 [L60 多站点插件化逆向签名 SDK（`SignerRegistry`）三租户统一路由实战](../L60_multi_tenant_plugin_sdk_capstone_lab/README.md)！
