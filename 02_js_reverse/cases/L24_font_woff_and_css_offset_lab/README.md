# L24 实战案例：动态 PUA 字体映射 (`&#xe601;`) + CSS 坐标偏移还原

> **难度**：★★★☆☆（电商价格 / 招聘薪资 / 房产均价 / 影视评分最高频视觉反爬！）  
> **运行环境**：100% 本地自闭环靶场（纯 Python 标准库，零外部依赖）  
> **核心技能**：识别私用区 PUA 码点 -> 理解字体 `cmap + glyf` 字形轮廓指纹匹配 -> CSS `style="left: XXpx"` 坐标排序还原  
> **配套案例**：[01_crawler_starter `antispider3`/`antispider4` 实测](../../../01_crawler_starter/scrape_center_benchmark/run_all_cases.py) ｜ **上一关**：[L23 反调试防御机制认知与安全观测](../L23_anti_debug_study_lab/README.md)

---

## 1. 抓包看到 `&#xe603;&#xe607;` 方框乱码或错乱数字，怎么破？

### 反爬套路 A：动态自定义字体（WOFF / WOFF2 / TTF + PUA 码点）

很多招聘、电商、房产站会在页面里偷偷塞一个 `@font-face` 自定义字体文件，把数字 `0~9` 放到 Unicode 私用区（`U+E000`–`U+F8FF`，比如 `&#xe601;`），并且**每次刷新都重新随机打乱码点！**

```mermaid
flowchart LR
    A["下载本次响应随带的动态字体文件"] --> B["解析 cmap 表<br/>拿到 codepoint -> glyph_id"]
    B --> C["读取 glyf 表矢量轮廓坐标点<br/>计算每个字形的轮廓 Hash 指纹"]
    C --> D["比对提前标好的 0~9 基准轮廓库<br/>实时还原 {码点: 真实数字}"]
    D --> E["把网页里的 \\ue603\\ue607 精准替换成真数字！"]
```

> **真实 WOFF/TTF 站点实战代码速查（`fontTools`）**：  
> 面对线上真实 `.woff` / `.ttf` 文件时，安装 `fonttools` 后，核心流程与本案例 [`font_generator.py`](./font_generator.py) 完全一致：
> ```python
> from fontTools.ttLib import TTFont
> font = TTFont("dynamic.woff")
> cmap = font.getBestCmap()                  # {0xe601: "uniE601", ...}
> glyf = font["glyf"]
> for cp, glyph_name in cmap.items():
>     coords = list(glyf[glyph_name].coordinates)  # 提取轮廓坐标 -> 哈希匹配 0~9！
> ```

### 反爬套路 B：CSS 坐标像素偏移

网页源码里故意把 `"2980"` 的 DOM 顺序写乱成 `8`、`0`、`2`、`9`，再靠 CSS `style="left: 28px"` 把它们在屏幕上摆回正确视觉位置：

```html
<span class="price-box">
  <i class="d" style="left: 28px">8</i>
  <i class="d" style="left: 42px">0</i>
  <i class="d" style="left: 0px">2</i>
  <i class="d" style="left: 14px">9</i>
</span>
```

**解法极简**：提取所有 `(left_px, char)`，按 `float(left_px)` 从小到大排序再拼接，立刻恢复 `"2980"`！

---

## 2. 运行方式与预期输出

在仓库根目录执行：

```powershell
# 1) 独立运行字体生成与轮廓指纹自测
.venv\Scripts\python.exe 02_js_reverse/cases/L24_font_woff_and_css_offset_lab/font_generator.py

# 2) 运行本地双轮随机字体 + CSS 偏移靶场
.venv\Scripts\python.exe 02_js_reverse/cases/L24_font_woff_and_css_offset_lab/mock_server_and_client.py
```

**预期输出示例**：

```text
[L24 动态PUA字体映射 + CSS坐标偏移靶场] 两轮随机字体还原 PASS
  字体动态验证 : Round1 != Round2 码点表 (硬套旧表会误读 '...' 而非 '18k-25k')
  肉眼/正则踩坑: 首条原始 PUA=\ue60... | DOM乱序假价格=¥...
  动态还原结果 : 2 轮共 6 条全部 100% 精准匹配真值，样本:
    1. [JOB-01] Python 爬虫数据工程师 | 薪资 18k-25k | 课程价 ¥2980
    2. [JOB-02] 逆向安全研发助理 | 薪资 22k-35k | 课程价 ¥18500
    3. [JOB-03] 数据清洗与自动化专家 | 薪资 15k-20k | 课程价 ¥6420
```

---

## 3. 本关文件说明

- [`font_generator.py`](./font_generator.py)：动态 `MFNT` 二进制字体表（`cmap + glyf` 轮廓坐标）生成/解析器 + CSS `left` 偏移编解码器。
- [`mock_server_and_client.py`](./mock_server_and_client.py)：本地两轮随机字体靶场，演示旧表失效与轮廓指纹动态还原。
- 下一关：前往 [L25 Canvas 切片混淆内容图 + JS 种子洗牌算法逆向重组实战](../L25_canvas_tile_descramble_lab/README.md)！
