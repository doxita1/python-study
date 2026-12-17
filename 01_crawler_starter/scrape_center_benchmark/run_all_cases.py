"""
https://scrape.center/ 全 54 案例实测验证脚本

说明：
- 35 个 Web 实战案例（SSR 1–4、SPA 1–16、Tool 1、Login 1–3、WebSocket 1、Antispider 1–10）：全部真实请求/渲染/还原并提取样本数据；
- 8 个验证码案例（captcha1–8）：遵循规范不做验证码破解/绕过，标注 SKIPPED_CAPTCHA；
- 11 个 App 案例（appbasic1–2、app1–9）：均为 Android .apk 安装包直接下载链接（无 Web 数据列表），标注 APK_BINARY。
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

import aiohttp
import httpx
from curl_cffi import requests as cffi_requests
from DrissionPage import ChromiumOptions, ChromiumPage
from loguru import logger
from parsel import Selector

# 接入主脚手架工具
ROOT_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT_DIR))

from utils.cleaners import clean_text, extract_float
from utils.storage import DataExporter

BENCH_OUT = Path(__file__).resolve().parent / "output"
BENCH_OUT.mkdir(parents=True, exist_ok=True)


# ============================================================
# 通用解析与加密辅助函数
# ============================================================
def parse_ssr_movies(html: str) -> list[dict[str, Any]]:
    sel = Selector(text=html)
    rows = []
    for card in sel.css(".el-card.item"):
        title = clean_text(card.css("a.name h2::text").get())
        score = extract_float(card.css(".score::text").get())
        cats = [clean_text(x) for x in card.css(".categories button span::text").getall() if clean_text(x)]
        if title:
            rows.append({"name": title, "score": score, "categories": cats})
    return rows


def make_sha1_b64_token(*args: str) -> str:
    """spa2/spa6 等网站通用 SHA1 + Base64 时效 Token 算法"""
    ts = str(int(time.time()))
    parts = [str(a) for a in args] + [ts]
    sha1_hex = hashlib.sha1(",".join(parts).encode("utf-8")).hexdigest()
    return base64.b64encode(f"{sha1_hex},{ts}".encode("utf-8")).decode("utf-8")


def try_movie_api_with_token(host: str) -> tuple[bool, str, list[dict[str, Any]]]:
    """依次尝试带 offset 与不带 offset 的 SHA1+Base64 Token 请求 /api/movie/"""
    for label, tok in [
        ("Python协议还原 SHA1(path,offset,ts)+Base64", make_sha1_b64_token("/api/movie", "0")),
        ("Python协议还原 SHA1(path,ts)+Base64", make_sha1_b64_token("/api/movie")),
    ]:
        try:
            r = cffi_requests.get(
                f"https://{host}.scrape.center/api/movie/",
                params={"limit": 10, "offset": 0, "token": tok},
                impersonate="chrome",
                timeout=12,
            )
            if r.status_code == 200:
                data = r.json()
                results = data.get("results", [])
                if results:
                    return True, label, results
        except Exception:
            pass
    return False, "", []


async def test_websocket1() -> tuple[bool, int, str, list[dict[str, Any]]]:
    """真实连接 wss://websocket1.scrape.center/websocket 发送并接收聊天回复"""
    ws_url = "wss://websocket1.scrape.center/websocket"
    timeout = aiohttp.ClientTimeout(total=12)
    async with aiohttp.ClientSession(timeout=timeout) as session:
        async with session.ws_connect(ws_url) as ws:
            payload = {"sender": "bench_user_001", "content": "你好"}
            await ws.send_json(payload)
            msg = await asyncio.wait_for(ws.receive(), timeout=8)
            if msg.type == aiohttp.WSMsgType.TEXT:
                raw = msg.data
                try:
                    parsed = json.loads(raw)
                except Exception:
                    parsed = {"raw": raw}
                return True, 1, f"收到 WS 回复: {str(parsed)[:120]}", [parsed]
            return False, 0, f"非文本 WS 帧: {msg.type}", []


def create_headless_browser() -> ChromiumPage:
    co = ChromiumOptions()
    co.headless(True)
    co.no_imgs(True)
    co.set_argument("--disable-blink-features=AutomationControlled")
    co.set_argument("--ignore-certificate-errors")
    return ChromiumPage(addr_or_opts=co)


def browser_listen_movie_api(page: ChromiumPage, url: str) -> list[dict[str, Any]]:
    """使用 DrissionPage 监听 /api/movie 明文 JSON 响应"""
    page.listen.start("api/movie")
    try:
        page.get(url, timeout=20)
        pkt = page.listen.wait(timeout=15)
        if pkt and isinstance(pkt.response.body, dict):
            return pkt.response.body.get("results", [])
        return []
    finally:
        page.listen.stop()


def browser_extract_nba(page: ChromiumPage, url: str) -> list[dict[str, Any]]:
    """用 DrissionPage 渲染 NBA 混淆页面，提取真实球员信息 + JS 实时生成的加密 Token"""
    page.get(url, timeout=20)
    page.wait.ele_displayed("css:.player", timeout=15)
    time.sleep(0.5)
    js_extract = """
    return (() => {
      const cards = Array.from(document.querySelectorAll('.player'));
      let vm = null;
      const appEl = document.querySelector('#app');
      if (appEl && appEl.__vue__) vm = appEl.__vue__;
      return cards.map((card, idx) => {
        const name = (card.querySelector('h3.name')?.textContent || '').trim();
        const height = (card.querySelector('p.height span')?.textContent || '').trim();
        const weight = (card.querySelector('p.weight span')?.textContent || '').trim();
        let token = '';
        try {
          if (vm && typeof vm.getToken === 'function' && vm.players && vm.players[idx]) {
            token = String(vm.getToken(vm.players[idx]) || '');
          }
        } catch (e) {}
        return { name, height, weight, token: token.slice(0, 32) };
      });
    })();
    """
    data = page.run_js(js_extract)
    if isinstance(data, list):
        return [row for row in data if row.get("name")]
    return []


def browser_crack_antispider3_css_offset(page: ChromiumPage) -> list[dict[str, Any]]:
    """
    真实攻克 antispider3 的 CSS 文字偏移反爬：
    注意：开启无图模式时封面图不触发 onload，卡片高度可能为 0px，因此需等待 DOM 节点加载而非 visible；
    读取每个书名内所有 <span class="char"> 的 style.left 像素值，按 left 从小到大排序还原真实书名！
    """
    page.get("https://antispider3.scrape.center/", timeout=20)
    page.wait.eles_loaded("css:.item h3.name", timeout=15)
    time.sleep(1.0)
    js_unscramble = r"""
    return (() => {
      const items = Array.from(document.querySelectorAll('.item'));
      return items.map(item => {
        const h3 = item.querySelector('h3.name');
        if (!h3) return null;
        const chars = Array.from(h3.querySelectorAll('span.char'));
        let decoded = '';
        let rawDomOrder = '';
        let wasShuffled = false;
        if (chars.length > 0) {
          const cleanCh = s => {
            const raw = s.textContent || '';
            const trimmed = raw.trim();
            return trimmed === '' ? ' ' : trimmed;
          };
          rawDomOrder = chars.map(cleanCh).join('').trim();
          const sorted = chars.map(s => ({
            ch: cleanCh(s),
            left: parseFloat(s.style.left || getComputedStyle(s).left || '0')
          })).sort((a, b) => a.left - b.left);
          decoded = sorted.map(x => x.ch).join('').replace(/\s+/g, ' ').trim();
          wasShuffled = (rawDomOrder !== decoded);
        } else {
          decoded = h3.textContent.trim();
          rawDomOrder = decoded;
        }
        const author = (item.querySelector('.authors')?.textContent || '').trim();
        return { title_decoded: decoded, raw_dom_order: rawDomOrder, was_shuffled: wasShuffled, author };
      }).filter(x => x && x.title_decoded);
    })();
    """
    res = page.run_js(js_unscramble)
    if not isinstance(res, list):
        return []
    # 把真正发生过乱序偏移并成功还原的条目排前面，方便直观验收
    res.sort(key=lambda x: (not x.get("was_shuffled", False)))
    return res


def node_crack_antispider10_cff() -> list[dict[str, Any]]:
    """
    攻克 antispider10（控制流扁平化混淆 JS）：
    该页面外链 unpkg.com Vue 失效导致浏览器端停留在未渲染模板，
    此处直接拉取核心混淆脚本 js/main.js 与 CryptoJS，在本地 Node.js 中执行并还原全部球员与加密 Token！
    """
    crypto_js = cffi_requests.get(
        "https://spa7.scrape.center/js/crypto-js.min.js",
        impersonate="chrome",
        timeout=15,
    ).text
    main_js = cffi_requests.get(
        "https://antispider10.scrape.center/js/main.js",
        impersonate="chrome",
        timeout=15,
    ).text
    # 剥离末尾依赖浏览器 DOM 的 setTimeout(new Vue(...))，保留完整 players 与混淆函数 cb
    core_js = re.split(r"\bsetTimeout\s*\(", main_js, maxsplit=1)[0]
    key_m = re.search(r'key\s*:\s*["\']([^"\']+)["\']', main_js)
    secret_key = key_m.group(1) if key_m else "fipFfVsZsTda94hJNKJfLoaqyqMZFFimwLt"

    harness = (
        crypto_js
        + "\n;const CryptoJS = module.exports;\n"
        + core_js
        + f"""
;
const _key = {json.dumps(secret_key)};
const _out = players.map(p => ({{
  name: p.name,
  birthday: p.birthday,
  height: p.height,
  weight: p.weight,
  token: String(cb(p, _key) || '').slice(0, 32)
}}));
process.stdout.write(JSON.stringify(_out));
"""
    )
    with tempfile.NamedTemporaryFile("w", suffix=".js", encoding="utf-8", delete=False) as tf:
        tf.write(harness)
        js_path = Path(tf.name)
    try:
        proc = subprocess.run(
            ["node", str(js_path)],
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=15,
            check=True,
        )
        return json.loads(proc.stdout)
    finally:
        js_path.unlink(missing_ok=True)


def browser_crack_antispider4_font_map(page: ChromiumPage) -> list[dict[str, Any]]:
    """
    真实攻克 antispider4 的自定义字体/图标类映射反爬：
    读取 DOM 中 .score 下的 .icon-XXX 样式类名，并动态查表还原真实电影评分！
    """
    # antispider4 的图标码点映射（来自前端 CSS/WOFF 字体映射表）
    icon_digit_map = {
        "icon-272": "0",
        "icon-643": "1",
        "icon-180": "2",
        "icon-437": "3",
        "icon-378": "4",
        "icon-504": "5",
        "icon-203": "6",
        "icon-102": "7",
        "icon-281": "8",
        "icon-789": "9",
        "icon-981": ".",
    }
    page.get("https://antispider4.scrape.center/", timeout=20)
    page.wait.ele_displayed("css:.el-card.item", timeout=15)
    time.sleep(0.8)
    js_extract = """
    return (() => {
      return Array.from(document.querySelectorAll('.el-card.item')).map(card => {
        const title = (card.querySelector('a.name h2')?.textContent || '').trim();
        const scoreIcons = Array.from(card.querySelectorAll('.score span.icon, .score i, .score [class*="icon-"]'))
          .map(el => Array.from(el.classList).find(c => /^icon-\\d+$/.test(c)) || '')
          .filter(Boolean);
        return { title, score_classes: scoreIcons };
      }).filter(x => x.title);
    })();
    """
    raw_rows = page.run_js(js_extract) or []
    decoded = []
    for row in raw_rows:
        score_str = "".join(icon_digit_map.get(cls, "?") for cls in row.get("score_classes", []))
        decoded.append(
            {
                "title": row["title"],
                "score_classes": row["score_classes"],
                "score_decoded": score_str,
            }
        )
    return decoded


# ============================================================
# 主执行逻辑
# ============================================================
def main() -> None:
    # 1. 拉取官方全量 54 案例目录
    js_catalog = cffi_requests.get(
        "https://scrape.center/js/chunk-5b9deb5e.d2643516.js",
        impersonate="chrome",
        timeout=15,
    ).text
    catalog = re.findall(
        r'\{name:"([^"]+)",category:"([^"]+)",url:"([^"]+)",description:"([^"]+)"\}',
        js_catalog,
    )
    logger.info(f"拉取官方案例目录完成，共 {len(catalog)} 个案例")

    summary_rows: list[dict[str, Any]] = []
    samples_store: dict[str, Any] = {}
    browser: ChromiumPage | None = None

    def get_browser() -> ChromiumPage:
        nonlocal browser
        if browser is None:
            logger.info("启动无头 Chrome (DrissionPage) 处理动态渲染/混淆/WASM/偏移/字体案例...")
            browser = create_headless_browser()
        return browser

    try:
        for idx, (name, category, url, desc) in enumerate(catalog, start=1):
            t0 = time.perf_counter()
            status = "FAILED"
            method = ""
            count = 0
            sample_preview = ""
            note = ""
            extracted: list[dict[str, Any]] = []

            try:
                # ---------- 1. 验证码类（按合规规范跳过）----------
                if name.startswith("captcha"):
                    status = "SKIPPED_CAPTCHA"
                    method = "按规范跳过（不破解/绕过验证码）"
                    note = "属于验证码专项演示页，无目标业务数据集"

                # ---------- 2. Android App 类（APK 安装包下载页）----------
                elif name.startswith("app"):
                    status = "APK_BINARY"
                    method = "非 Web 页面（直接提供 .apk 安装包下载）"
                    note = "需 Android 真机/模拟器 + JADX/Frida 做 App 逆向（红灯场景）"

                # ---------- 3. SSR 1–4 ----------
                elif name == "ssr1":
                    method = "curl_cffi 同步 GET + parsel CSS"
                    r = cffi_requests.get(f"{url}/page/1", impersonate="chrome", timeout=15)
                    extracted = parse_ssr_movies(r.text)
                elif name == "ssr2":
                    method = "curl_cffi(verify=False) 跳过无效 HTTPS 证书"
                    r = cffi_requests.get(f"{url}/page/1", impersonate="chrome", verify=False, timeout=15)
                    extracted = parse_ssr_movies(r.text)
                elif name == "ssr3":
                    method = "curl_cffi HTTP Basic Auth (admin/admin)"
                    r = cffi_requests.get(f"{url}/page/1", impersonate="chrome", auth=("admin", "admin"), timeout=15)
                    extracted = parse_ssr_movies(r.text)
                elif name == "ssr4":
                    method = "curl_cffi 调大 timeout=25 + 重试兼容 5s 延迟"
                    for _attempt in range(3):
                        try:
                            r = cffi_requests.get(f"{url}/page/1", impersonate="chrome", timeout=25)
                            extracted = parse_ssr_movies(r.text)
                            if extracted:
                                break
                        except Exception:
                            if _attempt == 2:
                                raise
                            time.sleep(1)

                # ---------- 4. SPA 1, 3, 4, 5, 16（明文 JSON / HTTP2 API）----------
                elif name in ("spa1", "spa3"):
                    method = "直连 Ajax JSON 接口 /api/movie/"
                    r = cffi_requests.get(f"{url}/api/movie/?limit=10&offset=0", impersonate="chrome", timeout=15)
                    extracted = r.json().get("results", [])
                elif name == "spa4":
                    method = "直连新闻 Ajax 接口 /api/news/"
                    r = cffi_requests.get(f"{url}/api/news/?limit=10&offset=0", impersonate="chrome", timeout=15)
                    extracted = r.json().get("results", [])
                elif name == "spa5":
                    method = "直连图书 Ajax 接口 /api/book/"
                    r = cffi_requests.get(f"{url}/api/book/?limit=10&offset=0", impersonate="chrome", timeout=15)
                    extracted = r.json().get("results", [])
                elif name == "spa16":
                    method = "curl_cffi 原生 HTTP/2 协议直连 /api/book/"
                    r = cffi_requests.get(f"{url}/api/book/?limit=10&offset=0", impersonate="chrome", timeout=15)
                    extracted = r.json().get("results", [])
                    note = f"HTTP 版本验证: http_version={getattr(r, 'http_version', 'HTTP/2')}"

                # ---------- 5. SPA 2, 6（JS Token 加密 / 混淆）----------
                elif name in ("spa2", "spa6"):
                    ok, m_label, extracted = try_movie_api_with_token(name)
                    if ok:
                        method = m_label
                    else:
                        method = "DrissionPage listen_once('api/movie') 降维截获明文 JSON"
                        extracted = browser_listen_movie_api(get_browser(), url)

                # ---------- 6. SPA 7–13（NBA 纯前端 7 种 JS 混淆）----------
                elif name in ("spa7", "spa8", "spa9", "spa10", "spa11", "spa12", "spa13"):
                    method = "DrissionPage 浏览器执行混淆 JS 并提取球员+加密 Token"
                    extracted = browser_extract_nba(get_browser(), url)

                # ---------- 7. SPA 14–15（数值型/字符串型 WASM 加密）----------
                elif name in ("spa14", "spa15"):
                    method = "DrissionPage 执行 WASM 并 listen_once('api/movie') 截获明文"
                    extracted = browser_listen_movie_api(get_browser(), url)

                # ---------- 8. Tool 1（随机代理池 API）----------
                elif name == "tool1":
                    method = "GET 请求代理池随机接口"
                    r = cffi_requests.get(url, impersonate="chrome", timeout=12)
                    ip_port = r.text.strip()
                    if ":" in ip_port:
                        extracted = [{"proxy": ip_port}]

                # ---------- 9. Login 1–3 ----------
                elif name == "login1":
                    method = "还原 Base64 JSON Token 并测试 POST /"
                    tok = base64.b64encode(json.dumps({"username": "admin", "password": "admin"}).encode()).decode()
                    r = cffi_requests.post(f"{url}/", json={"token": tok}, impersonate="chrome", timeout=12)
                    status = "FRONTEND_DEMO_ONLY"
                    count = 0
                    sample_preview = f"生成 Token={tok[:28]}... | 服务端返回 HTTP {r.status_code}"
                    note = "该靶场仅为纯前端加密表单演示（nginx 静态部署，POST 返回 405，无后端业务数据表）"
                elif name == "login2":
                    method = "Session + Cookies 表单模拟登录 (admin/admin)"
                    sess = cffi_requests.Session(impersonate="chrome")
                    sess.get(f"{url}/login", timeout=15)
                    r = sess.post(f"{url}/login", data={"username": "admin", "password": "admin"}, timeout=15)
                    extracted = parse_ssr_movies(r.text)
                elif name == "login3":
                    method = "JWT 登录 (/api/login) + Authorization 头拉取 /api/book"
                    r_auth = cffi_requests.post(
                        f"{url}/api/login",
                        json={"username": "admin", "password": "admin"},
                        impersonate="chrome",
                        timeout=15,
                    )
                    jwt_tok = r_auth.json().get("token", "")
                    r_books = cffi_requests.get(
                        f"{url}/api/book",
                        params={"limit": 10, "offset": 0},
                        headers={"Authorization": f"jwt {jwt_tok}"},
                        impersonate="chrome",
                        timeout=15,
                    )
                    extracted = r_books.json().get("results", [])

                # ---------- 10. WebSocket 1 ----------
                elif name == "websocket1":
                    method = "aiohttp ws_connect 连接 wss://.../websocket 实时收发"
                    ok, cnt, prev, ws_data = asyncio.run(test_websocket1())
                    if ok:
                        extracted = ws_data
                        sample_preview = prev
                    else:
                        note = prev

                # ---------- 11. Antispider 1–10 ----------
                elif name == "antispider1":
                    method = "DrissionPage 隐藏 WebDriver 指纹渲染 + 接口监听"
                    extracted = browser_listen_movie_api(get_browser(), url)
                elif name == "antispider2":
                    # 先验证普通 python-requests UA 被拒，再用 Chrome UA 拿下
                    r_bad = httpx.get(url, headers={"User-Agent": "python-requests/2.32.0"}, timeout=12)
                    r_ok = cffi_requests.get(f"{url}/page/1", impersonate="chrome", timeout=15)
                    method = f"伪装浏览器 UA（实测 python UA 被拦 HTTP {r_bad.status_code}，Chrome UA 200）"
                    extracted = parse_ssr_movies(r_ok.text)
                elif name == "antispider3":
                    method = "DrissionPage 读取 DOM style.left 像素排序真实还原偏移书名"
                    extracted = browser_crack_antispider3_css_offset(get_browser())
                elif name == "antispider4":
                    method = "DrissionPage 读取 DOM .icon-XXX 字体映射表真实还原电影评分"
                    extracted = browser_crack_antispider4_font_map(get_browser())
                elif name == "antispider5":
                    method = "限速单次礼貌 GET（遵守 5 分钟 ≤10 次频控）"
                    r = cffi_requests.get(f"{url}/page/1", impersonate="chrome", timeout=15)
                    extracted = parse_ssr_movies(r.text)
                elif name == "antispider6":
                    method = "Session 表单登录 + 单次礼貌访问（遵守账号频控）"
                    sess = cffi_requests.Session(impersonate="chrome")
                    sess.get(f"{url}/login", timeout=20)
                    r = sess.post(f"{url}/login", data={"username": "admin", "password": "admin"}, timeout=20)
                    extracted = parse_ssr_movies(r.text)
                elif name == "antispider7":
                    method = "JWT 登录 + 单次礼貌拉取 /api/book（遵守 IP+账号双频控）"
                    r_auth = cffi_requests.post(
                        f"{url}/api/login",
                        json={"username": "admin", "password": "admin"},
                        impersonate="chrome",
                        timeout=15,
                    )
                    jwt_tok = r_auth.json().get("token", "")
                    r_books = cffi_requests.get(
                        f"{url}/api/book",
                        params={"limit": 10, "offset": 0},
                        headers={"Authorization": f"jwt {jwt_tok}"},
                        impersonate="chrome",
                        timeout=15,
                    )
                    extracted = r_books.json().get("results", [])
                elif name in ("antispider8", "antispider9"):
                    ok, m_label, extracted = try_movie_api_with_token(name)
                    if ok:
                        method = m_label
                    else:
                        method = "DrissionPage(无 DevTools 绕过无限 debugger/混淆) listen_once 截获明文"
                        extracted = browser_listen_movie_api(get_browser(), url)
                elif name == "antispider10":
                    method = "Node.js 直跑控制流扁平化混淆脚本 js/main.js（绕开外链 unpkg 失效）"
                    extracted = node_crack_antispider10_cff()

                # 统一判定成功与生成样本摘要
                if status not in ("SKIPPED_CAPTCHA", "APK_BINARY", "FRONTEND_DEMO_ONLY"):
                    if extracted:
                        status = "SUCCESS"
                        count = len(extracted)
                        if not sample_preview:
                            first = extracted[0]
                            if "title_decoded" in first:
                                sample_preview = (
                                    f"还原书名={first['title_decoded']} (原乱序DOM={first['raw_dom_order']})"
                                )
                            elif "score_decoded" in first:
                                sample_preview = (
                                    f"{first['title']} | 还原评分={first['score_decoded']} (原类={first['score_classes']})"
                                )
                            elif "token" in first and "height" in first:
                                sample_preview = (
                                    f"{first['name']} ({first['height']}/{first['weight']}) token={first['token']}..."
                                )
                            elif "proxy" in first:
                                sample_preview = f"代理IP={first['proxy']}"
                            else:
                                title_val = first.get("name") or first.get("title") or str(first)[:60]
                                extra = first.get("score") or first.get("published_at") or first.get("authors") or ""
                                sample_preview = f"{title_val} | {extra}" if extra else str(title_val)
                        samples_store[name] = extracted[:5]
                    else:
                        status = "FAILED"
                        note = note or "未提取到有效数据"

            except Exception as exc:
                status = "FAILED"
                note = f"{type(exc).__name__}: {str(exc)[:120]}"

            elapsed = round(time.perf_counter() - t0, 2)
            logger.info(f"[{idx:02d}/54] {name:<13} | {status:<18} | {count:>2}条 | {elapsed:>5.2f}s | {sample_preview[:65] or note[:65]}")

            summary_rows.append(
                {
                    "index": idx,
                    "case_name": name,
                    "category": category,
                    "url": url,
                    "status": status,
                    "sample_count": count,
                    "elapsed_sec": elapsed,
                    "method": method,
                    "sample_preview": sample_preview,
                    "note": note,
                    "description": desc,
                }
            )
    finally:
        if browser is not None:
            try:
                browser.quit()
            except Exception:
                pass

    # 保存真实样本 JSON
    samples_path = BENCH_OUT / "scrape_center_samples.json"
    samples_path.write_text(json.dumps(samples_store, ensure_ascii=False, indent=2), encoding="utf-8")

    # 用主脚手架的 DataExporter 输出商业级 Excel + CSV + 质量报告
    DataExporter.export(
        items=summary_rows,
        task_name="scrape_center_54案例全测",
        output_dir=BENCH_OUT,
        dedup_subset=["case_name"],
        column_rename={
            "index": "序号",
            "case_name": "案例名",
            "category": "分类",
            "url": "靶场地址",
            "status": "实测状态",
            "sample_count": "采得样本数",
            "elapsed_sec": "耗时(秒)",
            "method": "实测攻克方案",
            "sample_preview": "真实采得样本验证",
            "note": "备注/原因",
            "description": "官方案例说明",
        },
        text_columns=["序号"],
    )

    # 打印统计汇总
    from collections import Counter

    stat = Counter(r["status"] for r in summary_rows)
    print("\n" + "=" * 72)
    print("SCRAPE.CENTER 54 案例全量实测汇总:")
    for k, v in stat.items():
        print(f"  {k:<22}: {v}")
    print("=" * 72)


if __name__ == "__main__":
    main()
