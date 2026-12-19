"""
抖音博主作品通用采集模板（基于本项目 01_crawler_starter 脚手架底座）

工作机制说明：
  1. 支持输入任意形式的目标：精选弹窗链接(?modal_id=...) / 单条视频链接(/video/...) /
     博主主页链接(/user/...) / 纯 sec_uid；
  2. 使用 DrissionPage 驱动真实 Chrome 在网络层拦截抖音官方结构化 JSON 接口：
     - 若传入单条视频链接，自动拦截 /aweme/v1/web/aweme/detail/ 提取博主 sec_uid；
     - 打开博主主页拦截 /aweme/v1/web/user/profile/other/ 与 /aweme/v1/web/aweme/post/；
     - 自动温和滚动翻页直到 has_more=0 或达到指定条数 limit；
  3. 严格遵守合规边界：绝不绕过或破解滑块/旋转验证码，若页面出现可见验证码会立刻暂停
     交由人工处理或安全停止并导出已落盘数据。
"""

from __future__ import annotations

import asyncio
import datetime as dt
import json
import os
import random
import re
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Any, Optional
from urllib.parse import parse_qs, urlparse

# 便携式相对路径挂载 01_crawler_starter 公共底座（不硬编码任何盘符）
DOUYIN_DIR = Path(__file__).resolve().parent
REPO_ROOT = DOUYIN_DIR.parent
STARTER_DIR = REPO_ROOT / "01_crawler_starter"
if str(STARTER_DIR) not in sys.path:
    sys.path.insert(0, str(STARTER_DIR))

from loguru import logger  # noqa: E402

import config as starter_config  # noqa: E402  # 顺带加载 01_crawler_starter/.env
from utils.async_client import AsyncHttpClient  # noqa: E402
from utils.browser_client import BrowserClient  # noqa: E402
from utils.cleaners import clean_text, safe_filename  # noqa: E402
from utils.storage import DataExporter, JsonlCheckpointStorage  # noqa: E402

DOUYIN_OUTPUT_DIR = DOUYIN_DIR / "output"

# 全部可选导出字段注册表（共 20 个字段：英文键 -> Excel/CSV 中文表头）
AVAILABLE_FIELDS: dict[str, str] = {
    "aweme_id": "作品ID",
    "author_name": "博主昵称",
    "author_douyin_id": "抖音号",
    "title": "作品文案",
    "media_type": "作品类型",
    "publish_time": "发布时间",
    "duration_sec": "时长(秒)",
    "duration_str": "时长(分:秒)",
    "digg_count": "点赞量",
    "comment_count": "评论量",
    "collect_count": "收藏量",
    "share_count": "分享量",
    "recommend_count": "推荐数",
    "is_top": "是否置顶",
    "tags": "话题标签",
    "mix_name": "所属合集",
    "video_page_url": "作品主页链接",
    "video_play_url": "视频直链(带时效)",
    "cover_url": "封面图链接",
    "local_cover": "本地封面文件",
}

DEFAULT_FIELDS: list[str] = [
    "aweme_id",
    "author_name",
    "title",
    "media_type",
    "publish_time",
    "duration_str",
    "digg_count",
    "comment_count",
    "collect_count",
    "share_count",
    "recommend_count",
    "is_top",
    "tags",
    "video_page_url",
    "video_play_url",
    "cover_url",
    "local_cover",
]

SORT_OUTPUT_CHOICES = (
    "none",
    "time_desc",
    "time_asc",
    "likes_desc",
    "shares_desc",
    "comments_desc",
    "collects_desc",
)


def resolve_default_profile_dir() -> Path:
    """统一通过 01_crawler_starter/config.py 解析持久化浏览器目录（隔离在 output/ 之外）"""
    return starter_config.get_browser_profile_dir("dy_profile")


def parse_douyin_target(target: str) -> tuple[str, str]:
    """
    自动识别用户输入的目标类型，返回 (kind, value)：
      - ("sec_uid", "MS4wLjABAAAA...")
      - ("aweme_id", "7710476202879847707")
    """
    raw = clean_text(target)
    if not raw:
        raise ValueError("target（目标链接或 sec_uid）不能为空")

    # 1. 纯 sec_uid
    if raw.startswith("MS4wLjAB"):
        return "sec_uid", raw.split("?")[0].strip("/")

    # 2. 纯数字作品 ID
    if raw.isdigit() and len(raw) >= 15:
        return "aweme_id", raw

    # 3. 完整 URL 解析
    parsed = urlparse(raw)
    qs = parse_qs(parsed.query)
    if qs.get("modal_id"):
        mid = qs["modal_id"][0].strip()
        if mid.isdigit():
            return "aweme_id", mid

    m_user = re.search(r"/user/([A-Za-z0-9_-]+)", parsed.path)
    if m_user:
        return "sec_uid", m_user.group(1)

    m_video = re.search(r"/(?:video|note)/(\d+)", parsed.path)
    if m_video:
        return "aweme_id", m_video.group(1)

    raise ValueError(
        f"无法识别的抖音目标格式: {target}\n"
        "请提供抖音精选链接(?modal_id=...)、视频链接(/video/...)、博主主页链接(/user/...)或 sec_uid。"
    )


def format_timestamp(ts: Any) -> str:
    try:
        val = int(ts)
        if val <= 0:
            return ""
        return dt.datetime.fromtimestamp(val).strftime("%Y-%m-%d %H:%M:%S")
    except Exception:
        return ""


def format_duration(duration_ms: Any) -> tuple[Optional[float], str]:
    try:
        ms = int(duration_ms or 0)
        if ms <= 0:
            return None, ""
        sec = round(ms / 1000.0, 1)
        total_int = int(round(ms / 1000.0))
        mins, rem = divmod(total_int, 60)
        hours, mins = divmod(mins, 60)
        if hours > 0:
            return sec, f"{hours:02d}:{mins:02d}:{rem:02d}"
        return sec, f"{mins:02d}:{rem:02d}"
    except Exception:
        return None, ""


@dataclass
class DouyinTaskConfig:
    """抖音博主作品采集任务配置（可从 JSON 加载或由 CLI 参数覆盖）"""

    target: str                                                 # 视频链接 / 精选 modal_id 链接 / 主页链接 / sec_uid
    task_name: str = ""
    limit: int = 0                                              # 最多采集条数（0 表示采完该博主全部作品）
    max_scrolls: int = 80                                       # 最大滚动加载次数上限
    fields: list[str] = field(default_factory=lambda: list(DEFAULT_FIELDS))

    # 内容与互动数据筛选条件
    media_type: str = "all"                                     # all | video | note
    include_keywords: list[str] = field(default_factory=list)   # 文案/标签必须包含任一词
    exclude_keywords: list[str] = field(default_factory=list)   # 文案排除词
    min_likes: Optional[int] = None                             # 最低点赞量
    min_shares: Optional[int] = None                            # 最低分享量
    min_comments: Optional[int] = None                          # 最低评论量
    min_collects: Optional[int] = None                          # 最低收藏量
    date_from: str = ""                                         # 起始日期 YYYY-MM-DD（含）
    date_to: str = ""                                           # 截止日期 YYYY-MM-DD（含）

    # 导出与媒体配置
    sort_output: str = "time_desc"                              # none | time_desc | time_asc | likes_desc | shares_desc | comments_desc | collects_desc
    download_covers: bool = True
    embed_thumbnails: bool = True
    export_json: bool = False
    image_concurrency: int = 8

    # 浏览器运行参数
    headless: bool = False
    local_port: int = 9523
    delay_min: float = 2.0
    delay_max: float = 4.0
    profile_dir: str = ""
    fresh: bool = False

    def finalize(self) -> "DouyinTaskConfig":
        kind, val = parse_douyin_target(self.target)
        if not self.task_name:
            short = val[-12:] if len(val) > 12 else val
            self.task_name = safe_filename(f"dy_{kind}_{short}", max_len=48)
        if self.media_type not in ("all", "video", "note"):
            raise ValueError("media_type 仅支持 all / video / note")
        if self.sort_output not in SORT_OUTPUT_CHOICES:
            raise ValueError(f"不支持的 sort_output='{self.sort_output}'，可选: {', '.join(SORT_OUTPUT_CHOICES)}")
        if not self.fields:
            self.fields = list(DEFAULT_FIELDS)
        invalid = [f for f in self.fields if f not in AVAILABLE_FIELDS]
        if invalid:
            raise ValueError(f"存在不支持的字段: {invalid}；可用字段: {list(AVAILABLE_FIELDS.keys())}")
        return self

    @classmethod
    def from_json(cls, path: Path) -> "DouyinTaskConfig":
        raw = json.loads(path.read_text(encoding="utf-8"))
        valid_keys = cls.__dataclass_fields__.keys()
        return cls(**{k: v for k, v in raw.items() if k in valid_keys})


class UniversalDouyinSpider:
    """抖音博主作品通用采集器（网络协议拦截 + 多维筛选 + 自由选列导出）"""

    def __init__(self, cfg: DouyinTaskConfig) -> None:
        self.cfg = cfg.finalize()
        self.output_dir = DOUYIN_OUTPUT_DIR / self.cfg.task_name
        self.output_dir.mkdir(parents=True, exist_ok=True)
        self.cover_dir = self.output_dir / f"{self.cfg.task_name}_covers"
        self.profile_info_path = self.output_dir / f"{self.cfg.task_name}_博主信息.json"
        self.profile_dir = Path(self.cfg.profile_dir) if self.cfg.profile_dir else resolve_default_profile_dir()

        if self.cfg.fresh:
            for name in (
                f"{self.cfg.task_name}_raw.jsonl",
                f"{self.cfg.task_name}_seen.txt",
                f"{self.cfg.task_name}_failed.txt",
            ):
                p = self.output_dir / name
                if p.exists():
                    p.unlink()
            logger.info(f"[{self.cfg.task_name}] --fresh 已清理历史断点，准备全新采集")

        self.storage = JsonlCheckpointStorage(self.cfg.task_name, output_dir=self.output_dir)
        self.author_profile: dict[str, Any] = {}

    @staticmethod
    def _has_visible_captcha(browser: BrowserClient) -> bool:
        try:
            return bool(
                browser.page.run_js(
                    """
                    return (() => {
                      const sels = ['#captcha_container', '.captcha_verify_container', 'iframe[src*="verify"]'];
                      for (const s of sels) {
                        const el = document.querySelector(s);
                        if (el) {
                          const r = el.getBoundingClientRect();
                          if (r.width > 40 && r.height > 40) return true;
                        }
                      }
                      return false;
                    })();
                    """
                )
            )
        except Exception:
            return False

    @staticmethod
    def _close_login_popup_if_present(browser: BrowserClient) -> None:
        """若未登录主页弹出可关闭的引导登录框（非验证码），尝试点关闭按钮避免遮挡滚屏"""
        try:
            close_btn = (
                browser.page.ele("css:.dy-account-close", timeout=1)
                or browser.page.ele("css:[class*='login'] [class*='close']", timeout=1)
            )
            if close_btn:
                close_btn.click(by_js=True)
                time.sleep(0.5)
        except Exception:
            pass

    @staticmethod
    def _prompt_human_if_blocked(reason: str) -> bool:
        """合规人机协同暂停点：遇到可见验证码或强制登录时绝不绕过，交由用户本人操作"""
        print("\n" + "=" * 68)
        print(f"[抖音提示需要人工处理 — 已自动暂停] {reason}")
        print("说明：遵循合规规范，脚本绝不自动绕过或破解验证码。")
        print("  - 请切换到弹出的 Chrome 窗口查看/处理后，回到本终端按【回车键】继续；")
        print("  - 或输入 q 回车安全结束，已落盘数据会自动导出。")
        print("=" * 68)
        try:
            return input("操作后按回车继续（输入 q 回车安全退出）> ").strip().lower() != "q"
        except EOFError:
            logger.warning("非交互式终端无法等待人工输入，安全结束采集")
            return False

    def _resolve_sec_uid(self, browser: BrowserClient) -> str:
        kind, val = parse_douyin_target(self.cfg.target)
        if kind == "sec_uid":
            return val

        video_url = f"https://www.douyin.com/video/{val}"
        logger.info(f"正在通过视频 {val} 解析博主 sec_uid...")

        while True:
            body = browser.listen_until(
                "/aweme/v1/web/aweme/detail/",
                action=lambda p: p.get(video_url, timeout=20),
                predicate=lambda b: isinstance(b, dict) and isinstance(b.get("aweme_detail"), dict),
                timeout=22.0,
                max_packets=8,
                unwrap_jsonp=True,
            )
            detail = (body or {}).get("aweme_detail") if isinstance(body, dict) else None
            if isinstance(detail, dict):
                author = detail.get("author") or {}
                sec_uid = str(author.get("sec_uid") or "").strip()
                if sec_uid:
                    self._record_author_profile(author)
                    logger.success(
                        f"已解析博主: {author.get('nickname', '')} | 抖音号: {author.get('unique_id') or author.get('short_id') or ''} | sec_uid={sec_uid[:20]}..."
                    )
                    return sec_uid

            reason = "页面出现可见人机验证" if self._has_visible_captcha(browser) else "未截获到 aweme/detail 响应"
            if not self._prompt_human_if_blocked(reason):
                raise RuntimeError(f"无法解析视频 {val} 所属博主：{reason}")

    def _record_author_profile(self, user: dict[str, Any]) -> None:
        if not isinstance(user, dict) or not user:
            return
        self.author_profile = {
            "nickname": clean_text(str(user.get("nickname") or "")),
            "douyin_id": clean_text(str(user.get("unique_id") or user.get("short_id") or "")),
            "sec_uid": clean_text(str(user.get("sec_uid") or "")),
            "uid": clean_text(str(user.get("uid") or "")),
            "aweme_count": user.get("aweme_count"),
            "follower_count": user.get("follower_count"),
            "following_count": user.get("following_count"),
            "total_favorited": user.get("total_favorited"),
            "signature": clean_text(str(user.get("signature") or "")),
            "homepage_url": f"https://www.douyin.com/user/{user.get('sec_uid', '')}",
        }
        self.profile_info_path.write_text(
            json.dumps(self.author_profile, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )

    def _parse_aweme(self, raw: dict[str, Any]) -> Optional[dict[str, Any]]:
        aweme_id = clean_text(str(raw.get("aweme_id") or ""))
        if not aweme_id:
            return None

        author = raw.get("author") or {}
        author_name = clean_text(str(author.get("nickname") or self.author_profile.get("nickname") or ""))
        author_douyin_id = clean_text(
            str(
                author.get("unique_id")
                or author.get("short_id")
                or self.author_profile.get("douyin_id")
                or ""
            )
        )

        title = clean_text(str(raw.get("desc") or raw.get("caption") or ""))
        aweme_type = raw.get("aweme_type")
        is_note = aweme_type == 68 or bool(raw.get("images"))
        media_type = "图文" if is_note else "视频"

        publish_time = format_timestamp(raw.get("create_time"))
        video = raw.get("video") or {}
        duration_sec, duration_str = format_duration(raw.get("duration") or video.get("duration"))

        stats = raw.get("statistics") or {}
        digg_count = int(stats.get("digg_count") or 0)
        comment_count = int(stats.get("comment_count") or 0)
        collect_count = int(stats.get("collect_count") or 0)
        share_count = int(stats.get("share_count") or 0)
        recommend_count = int(stats.get("recommend_count") or 0)

        is_top = "是" if int(raw.get("is_top") or 0) == 1 else "否"

        tags_list = [
            f"#{clean_text(str(t.get('hashtag_name')))}"
            for t in (raw.get("text_extra") or [])
            if isinstance(t, dict) and t.get("hashtag_name")
        ]
        # 去重保持顺序
        tags = " ".join(dict.fromkeys(tags_list))

        mix_info = raw.get("mix_info") if isinstance(raw.get("mix_info"), dict) else {}
        mix_name = clean_text(str(mix_info.get("mix_name") or ""))

        video_page_url = (
            f"https://www.douyin.com/note/{aweme_id}"
            if is_note
            else f"https://www.douyin.com/video/{aweme_id}"
        )

        play_urls = (video.get("play_addr") or {}).get("url_list") or []
        video_play_url = str(play_urls[0]).strip() if play_urls else ""

        cover_urls = (
            (video.get("cover") or {}).get("url_list")
            or (video.get("origin_cover") or {}).get("url_list")
            or []
        )
        if not cover_urls and isinstance(raw.get("images"), list) and raw["images"]:
            first_img = raw["images"][0]
            if isinstance(first_img, dict):
                cover_urls = first_img.get("url_list") or []
        cover_url = str(cover_urls[0]).strip() if cover_urls else ""

        ext = PurePosixPath(urlparse(cover_url).path).suffix.lower() if cover_url else ".jpeg"
        if ext not in (".jpg", ".jpeg", ".png", ".webp"):
            ext = ".jpg"
        cover_filename = f"{aweme_id}_{safe_filename(title or aweme_id, max_len=36)}{ext}"
        local_cover = f"{self.cover_dir.name}/{cover_filename}" if cover_url else ""

        return {
            "aweme_id": aweme_id,
            "author_name": author_name,
            "author_douyin_id": author_douyin_id,
            "title": title,
            "media_type": media_type,
            "publish_time": publish_time,
            "duration_sec": duration_sec,
            "duration_str": duration_str,
            "digg_count": digg_count,
            "comment_count": comment_count,
            "collect_count": collect_count,
            "share_count": share_count,
            "recommend_count": recommend_count,
            "is_top": is_top,
            "tags": tags,
            "mix_name": mix_name,
            "video_page_url": video_page_url,
            "video_play_url": video_play_url,
            "cover_url": cover_url,
            "local_cover": local_cover,
        }

    def matches_filters(self, item: dict[str, Any]) -> bool:
        """统一多维筛选（采集阶段与 --export-only 阶段共用）"""
        cfg = self.cfg
        if cfg.media_type == "video" and item.get("media_type") != "视频":
            return False
        if cfg.media_type == "note" and item.get("media_type") != "图文":
            return False

        haystack = f"{item.get('title') or ''} {item.get('tags') or ''}".lower()
        if cfg.include_keywords and not any(kw.lower() in haystack for kw in cfg.include_keywords):
            return False
        if cfg.exclude_keywords and any(kw.lower() in haystack for kw in cfg.exclude_keywords):
            return False

        if cfg.min_likes is not None and int(item.get("digg_count") or 0) < cfg.min_likes:
            return False
        if cfg.min_shares is not None and int(item.get("share_count") or 0) < cfg.min_shares:
            return False
        if cfg.min_comments is not None and int(item.get("comment_count") or 0) < cfg.min_comments:
            return False
        if cfg.min_collects is not None and int(item.get("collect_count") or 0) < cfg.min_collects:
            return False

        pub_date = str(item.get("publish_time") or "")[:10]
        if cfg.date_from and (not pub_date or pub_date < cfg.date_from):
            return False
        if cfg.date_to and (not pub_date or pub_date > cfg.date_to):
            return False
        return True

    def _consume_post_batch(self, batch: list[dict[str, Any]], existing_count: int, new_count: int) -> tuple[int, int, bool]:
        matched = 0
        saved = 0
        reached_limit = False
        for raw in batch:
            if not isinstance(raw, dict):
                continue
            item = self._parse_aweme(raw)
            if not item or not self.matches_filters(item):
                continue
            matched += 1
            if self.storage.save_item(item, unique_key=item["aweme_id"]):
                saved += 1
                if self.cfg.limit and (existing_count + new_count + saved) >= self.cfg.limit:
                    reached_limit = True
                    break
        return matched, saved, reached_limit

    def crawl(self) -> None:
        existing_count = len(self.storage.load_all_items())
        if self.cfg.limit and existing_count >= self.cfg.limit:
            logger.info(f"[{self.cfg.task_name}] 已有历史作品 {existing_count} 条，已达上限 {self.cfg.limit}，跳过采集")
            return

        new_count = 0
        batch_idx = 0

        with BrowserClient(
            headless=self.cfg.headless,
            no_imgs=False,
            user_data_dir=self.profile_dir,
            local_port=self.cfg.local_port,
        ) as browser:
            sec_uid = self._resolve_sec_uid(browser)
            user_url = f"https://www.douyin.com/user/{sec_uid}"
            logger.info(f"打开博主主页并监听作品列表接口: {user_url}")

            browser.page.listen.start("/aweme/v1/web/")
            try:
                browser.page.get(user_url, timeout=20)
                has_more = 1
                empty_scrolls = 0

                # 1. 等待首屏 profile 与首批 aweme/post 数据包
                deadline = time.monotonic() + 22.0
                got_first_batch = False
                while time.monotonic() < deadline:
                    pkt = browser.page.listen.wait(timeout=3.0)
                    if not pkt:
                        if got_first_batch:
                            break
                        continue
                    path = pkt.url.split("?")[0]
                    body = BrowserClient.parse_jsonp(pkt.response.body)
                    if not isinstance(body, dict):
                        continue

                    if "/user/profile/other" in path and isinstance(body.get("user"), dict):
                        self._record_author_profile(body["user"])
                        logger.info(
                            f"博主档案: {self.author_profile.get('nickname')} | "
                            f"作品总数: {self.author_profile.get('aweme_count')} | "
                            f"粉丝: {self.author_profile.get('follower_count')} | "
                            f"总获赞: {self.author_profile.get('total_favorited')}"
                        )

                    if "/aweme/post" in path:
                        awemes = body.get("aweme_list") or []
                        has_more = int(body.get("has_more") or 0)
                        batch_idx += 1
                        matched, saved, reached_limit = self._consume_post_batch(awemes, existing_count, new_count)
                        new_count += saved
                        got_first_batch = True
                        logger.info(
                            f"第 {batch_idx} 批完成 | 接口返回 {len(awemes)} 条 -> 符合筛选 {matched} 条 "
                            f"-> 本次新增 {saved} 条 | 累计 {existing_count + new_count} 条 | has_more={has_more}"
                        )
                        if reached_limit or has_more == 0:
                            break

                if not got_first_batch:
                    reason = "页面出现可见人机验证" if self._has_visible_captcha(browser) else "首屏未截获 /aweme/post 数据包"
                    if self._prompt_human_if_blocked(reason):
                        logger.info("人工处理完成，重新打开主页抓取...")
                        browser.page.get(user_url, timeout=20)
                    else:
                        self.storage.record_failure(user_url, reason)
                        return

                # 2. 若还有更多作品（has_more == 1），温和滚动翻页
                scroll_round = 0
                while has_more == 1 and scroll_round < self.cfg.max_scrolls:
                    if self.cfg.limit and (existing_count + new_count) >= self.cfg.limit:
                        logger.success(f"已精准达成目标采集量 {self.cfg.limit} 条，提前结束滚动！")
                        break

                    if self._has_visible_captcha(browser):
                        if not self._prompt_human_if_blocked("滚屏过程中触发抖音人机验证"):
                            self.storage.record_failure(f"scroll_{scroll_round}", "visible_captcha")
                            break

                    self._close_login_popup_if_present(browser)
                    scroll_round += 1
                    sleep_sec = random.uniform(self.cfg.delay_min, self.cfg.delay_max)
                    time.sleep(sleep_sec)
                    browser.scroll_to_bottom()

                    got_batch_this_scroll = False
                    scroll_deadline = time.monotonic() + 10.0
                    while time.monotonic() < scroll_deadline:
                        pkt = browser.page.listen.wait(timeout=2.5)
                        if not pkt:
                            break
                        if "/aweme/post" not in pkt.url.split("?")[0]:
                            continue
                        body = BrowserClient.parse_jsonp(pkt.response.body)
                        if not isinstance(body, dict):
                            continue
                        awemes = body.get("aweme_list") or []
                        has_more = int(body.get("has_more") or 0)
                        batch_idx += 1
                        matched, saved, reached_limit = self._consume_post_batch(awemes, existing_count, new_count)
                        new_count += saved
                        got_batch_this_scroll = True
                        empty_scrolls = 0
                        logger.info(
                            f"第 {batch_idx} 批完成 | 接口返回 {len(awemes)} 条 -> 符合筛选 {matched} 条 "
                            f"-> 本次新增 {saved} 条 | 累计 {existing_count + new_count} 条 | has_more={has_more}"
                        )
                        if reached_limit or has_more == 0:
                            break

                    if not got_batch_this_scroll:
                        empty_scrolls += 1
                        logger.debug(f"第 {scroll_round} 次滚动未触发新包（连续空滚 {empty_scrolls}/3）")
                        if empty_scrolls >= 3:
                            logger.info("连续 3 次滚动无新作品包（可能已到底或需登录后继续下拉），结束滚动")
                            break
            finally:
                browser.page.listen.stop()

        logger.info(
            f"采集结束 | 本次新增 {new_count} 条 | 累计留存 {len(self.storage.load_all_items())} 条"
        )

    async def _download_all_covers(self, items: list[dict[str, Any]]) -> tuple[int, int]:
        pairs: list[tuple[str, Path]] = []
        for it in items:
            url = it.get("cover_url") or ""
            rel_path = it.get("local_cover") or ""
            if url and rel_path:
                pairs.append((url, self.output_dir / rel_path))
        if not pairs:
            return 0, 0

        async with AsyncHttpClient(
            concurrency=self.cfg.image_concurrency,
            headers={"Referer": "https://www.douyin.com/"},
            delay_range=(0.04, 0.12),
        ) as async_client:
            return await async_client.download_files_batch(pairs, skip_existing=True)

    def _sort_items_for_export(self, items: list[dict[str, Any]]) -> list[dict[str, Any]]:
        mode = self.cfg.sort_output
        if mode == "time_desc":
            return sorted(items, key=lambda x: str(x.get("publish_time") or ""), reverse=True)
        if mode == "time_asc":
            return sorted(items, key=lambda x: str(x.get("publish_time") or ""))
        if mode == "likes_desc":
            return sorted(items, key=lambda x: int(x.get("digg_count") or 0), reverse=True)
        if mode == "shares_desc":
            return sorted(items, key=lambda x: int(x.get("share_count") or 0), reverse=True)
        if mode == "comments_desc":
            return sorted(items, key=lambda x: int(x.get("comment_count") or 0), reverse=True)
        if mode == "collects_desc":
            return sorted(items, key=lambda x: int(x.get("collect_count") or 0), reverse=True)
        return items

    def export_deliverables(self) -> Optional[tuple[Path, Path, Path]]:
        all_items = self.storage.load_all_items()
        if not all_items:
            logger.warning("暂无作品数据可导出")
            return None

        filtered = [it for it in all_items if self.matches_filters(it)]
        if not filtered:
            logger.warning("原始作品经当前筛选条件过滤后为空，请放宽条件后重跑 --export-only")
            return None

        filtered = self._sort_items_for_export(filtered)
        if self.cfg.limit and len(filtered) > self.cfg.limit:
            filtered = filtered[: self.cfg.limit]

        need_covers = self.cfg.download_covers and (
            self.cfg.embed_thumbnails or "local_cover" in self.cfg.fields or "cover_url" in self.cfg.fields
        )
        if need_covers:
            logger.info(f"开始异步批量下载 {len(filtered)} 张作品封面图...")
            asyncio.run(self._download_all_covers(filtered))

        selected_fields = list(self.cfg.fields)
        if self.cfg.embed_thumbnails and "local_cover" not in selected_fields:
            selected_fields.append("local_cover")

        projected_rows = [{k: row.get(k) for k in selected_fields} for row in filtered]
        column_rename = {k: AVAILABLE_FIELDS[k] for k in selected_fields}
        text_columns = [c for c in ("aweme_id", "author_douyin_id") if c in selected_fields]
        dedup_subset = ["aweme_id"] if "aweme_id" in selected_fields else None

        csv_path, xlsx_path, report_path = DataExporter.export(
            items=projected_rows,
            task_name=self.cfg.task_name,
            output_dir=self.output_dir,
            dedup_subset=dedup_subset,
            column_rename=column_rename,
            text_columns=text_columns,
            failed_count=self.storage.count_failures(),
        )

        if self.cfg.embed_thumbnails and self.cfg.download_covers:
            DataExporter.embed_thumbnails(
                xlsx_path=xlsx_path,
                image_col_name=AVAILABLE_FIELDS["local_cover"],
                preview_col_name="作品封面预览",
                base_dir=self.output_dir,
            )

        if self.cfg.export_json:
            json_path = self.output_dir / f"{self.cfg.task_name}_交付数据.json"
            json_path.write_text(json.dumps(projected_rows, ensure_ascii=False, indent=2), encoding="utf-8")
            logger.info(f"已额外导出 JSON: {json_path}")

        return csv_path, xlsx_path, report_path

    def run(self, export: bool = True, export_only: bool = False) -> None:
        if not export_only:
            self.crawl()
        if export:
            self.export_deliverables()


def login_and_persist(profile_dir: Optional[Path] = None, local_port: int = 9523) -> Path:
    """打开可见 Chrome 供用户扫码登录抖音，并将登录态持久化到统一浏览器目录（抓几百条大博主必备）"""
    target_dir = profile_dir or resolve_default_profile_dir()
    logger.info(f"启动抖音登录持久化窗口 | 目录: {target_dir}")
    with BrowserClient(headless=False, no_imgs=False, user_data_dir=target_dir, local_port=local_port) as browser:
        browser.page.get("https://www.douyin.com/", timeout=20)
        print("\n" + "=" * 68)
        print(f"[抖音持久化登录] 目录已指向: {target_dir}")
        print("  1. 请在弹出的 Chrome 窗口中用手机抖音扫码登录；")
        print("  2. 确认页面右上角已显示你的头像后，回到本终端按【回车键】安全关闭并保存登录态；")
        print("  3. 后续运行 run.py 抓几百/上千条作品的大博主时将自动复用本次登录态。")
        print("=" * 68)
        try:
            input("登录完成后按回车保存并退出 > ")
        except EOFError:
            pass
    logger.success(f"抖音登录态已持久化保存至: {target_dir}")
    return target_dir
