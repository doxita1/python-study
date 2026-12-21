"""
小白安卓（+iOS）逆向学习路线检索与 20 天每日打卡助手 CLI（android_study_tracker.py）

把 `05_android_reverse/` 全部 9 篇文档（`00`–`08`）、8 关离线仿真工作台（`playground/`）、30 个离线实战实验室（A1–A30）、
25 道排错闯关（AC01–AC25）、10 份只读 Frida 脚本与 `03_prompts/14..19` 六册 AI 提示词变成「1 秒直达」的私人学习导航！

用法示例：
  # 1. 按关键词秒查文档、案例、闯关、Frida 脚本与 AI 提示词
  .venv/Scripts/python.exe 05_android_reverse/tools/android_study_tracker.py --topic frida
  .venv/Scripts/python.exe 05_android_reverse/tools/android_study_tracker.py --topic rn
  .venv/Scripts/python.exe 05_android_reverse/tools/android_study_tracker.py --topic triage
  .venv/Scripts/python.exe 05_android_reverse/tools/android_study_tracker.py --topic cookiejar
  .venv/Scripts/python.exe 05_android_reverse/tools/android_study_tracker.py --topic playground

  # 2. 按阶段查看精选学习清单（beginner / intermediate / advanced / capstone）
  .venv/Scripts/python.exe 05_android_reverse/tools/android_study_tracker.py --level beginner

  # 3. 查看《安卓与 iOS 逆向 20 天打卡表》指定第 N 天（1~20）任务
  .venv/Scripts/python.exe 05_android_reverse/tools/android_study_tracker.py --day 1
  .venv/Scripts/python.exe 05_android_reverse/tools/android_study_tracker.py --day 20

  # 4. 运行内置全自动自测
  .venv/Scripts/python.exe 05_android_reverse/tools/android_study_tracker.py --self-test
"""

from __future__ import annotations

import argparse
import re
from pathlib import Path
from typing import Any

MODULE_ROOT = Path(__file__).resolve().parent.parent
REPO_ROOT = MODULE_ROOT.parent
DOCS_DIR = MODULE_ROOT / "docs"
NOTES_DIR = MODULE_ROOT / "notes"
PLAYGROUND_DIR = MODULE_ROOT / "playground"
CASES_DIR = MODULE_ROOT / "cases"
CHALLENGES_DIR = MODULE_ROOT / "challenges"
FRIDA_DIR = MODULE_ROOT / "toolkit" / "frida_scripts"
PROMPTS_DIR = REPO_ROOT / "03_prompts"
DAY_PLAN_FILE = DOCS_DIR / "06_安卓与iOS逆向20天打卡表与全套20案例速查总表.md"

CASE_RE = re.compile(r"^A(\d+)_", re.IGNORECASE)
CHAL_RE = re.compile(r"^challenge_(\d+)_", re.IGNORECASE)

TOPIC_SYNONYMS: dict[str, tuple[str, ...]] = {
    "frida": ("frida", "hook", "overload", "rpc", "interceptor", "objection"),
    "unidbg": ("unidbg", "abstractjni", "trace", "ollvm", "模拟执行"),
    "smali": ("smali", "jadx", "packed-switch", "dalvik", "dex", "byte"),
    "国密": ("国密", "sm2", "sm3", "sm4", "guomi", "c1c3c2"),
    "xposed": ("xposed", "lsposed", "xposedhelpers", "ixposedhookloadpackage"),
    "so": ("so", "native", "jni", "elf", "arm64", "registernatives", "dlopen"),
    "okhttp": ("okhttp", "okhttp3", "interceptor", "gzip", "protobuf", "formbody"),
    "rsa": ("rsa", "der", "encryptlong", "pkcs1", "keystore"),
    "ios": ("ios", "objc", "cccrypt", "cchmac", "vcsp", "swift", "cryptokit", "keychain"),
    "kotlin": ("kotlin", "coroutine", "invokesuspend", "gcm", "gson"),
    "webview": ("webview", "jsbridge", "javascriptinterface", "hybrid"),
    "sharedprefs": ("sharedprefs", "sharedpreferences", "sqlite", "device", "register"),
    "axml": ("axml", "manifest", "androidmanifest", "permission"),
    "redis": ("redis", "scrapy", "distributed", "并发", "队列"),
    "flutter": ("flutter", "dart", "dio", "libflutter", "libapp", "jsonencode"),
    "grpc": ("grpc", "http2", "trailer", "protobuf", "h2"),
    "websocket": ("websocket", "danmaku", "newwebsocket", "live", "弹幕"),
    "multidex": ("multidex", "classes2", "plugin", "dexclassloader", "inmemorydexclassloader"),
    "swift": ("swift", "cryptokit", "ecdh", "p256", "hkdf", "keychain", "sealedbox", "ios"),
    "whitebox": ("whitebox", "custom", "base64", "alphabet", "maketrans", "魔改", "md5"),
    "playground": ("playground", "仿真", "工作台", "8766", "drill", "android_sim_server"),
    "rn": ("rn", "react", "reactnative", "hermes", "jsbundle", "hbc"),
    "hermes": ("hermes", "rn", "react", "reactnative", "jsbundle", "hbc"),
    "unity": ("unity", "il2cpp", "metadata", "global-metadata", "fab11baf"),
    "triage": ("triage", "charles", "reqable", "har", "curl", "capture", "mobile_capture_triage", "脱敏"),
    "cookiejar": ("cookiejar", "authenticator", "jwt", "refresh", "nonce", "clock", "409", "retrofit"),
    "sdk": ("sdk", "registry", "polyglot", "appsignerregistry", "插件化", "30th"),
}

LEVEL_CURATION: dict[str, dict[str, Any]] = {
    "beginner": {
        "label": "入门筑基（Day 1–5：APK 体检 + JADX 静态 + OkHttp + 算法助手 + Frida RPC）",
        "case_range": (1, 4),
        "docs_prefixes": ("00_", "01_", "02_"),
        "challenge_ids": (1, 2, 3, 4),
    },
    "intermediate": {
        "label": "中级进阶（Day 6–10：Native SO / Unidbg / Xposed / iOS 对照 + 国密 / RSA / 纯 Smali）",
        "case_range": (5, 11),
        "docs_prefixes": ("03_", "04_"),
        "challenge_ids": (5, 6, 7, 10),
    },
    "advanced": {
        "label": "高阶攻坚（Day 11–16：OLLVM Trace / Hybrid WebView / iOS RPC / SharedPrefs / Gzip+PB / Kotlin GCM）",
        "case_range": (12, 17),
        "docs_prefixes": ("04_", "05_"),
        "challenge_ids": (8, 9, 11, 12, 13, 14),
    },
    "capstone": {
        "label": "架构毕业与全栈专题（Day 17–20 + 进阶：dlopen / 分布式 / Flutter / gRPC / MultiDex / Swift / RN / Unity / CookieJar / 30 关多 App SDK）",
        "case_range": (18, 30),
        "docs_prefixes": ("05_", "06_", "07_", "08_"),
        "challenge_ids": (8, 9, 10, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25),
    },
}


def _strip_md(text: str) -> str:
    cleaned = re.sub(r"\[([^\]]+)\]\([^)]+\)", r"\1", text)
    cleaned = cleaned.replace("**", "").replace("`", "")
    return cleaned.strip()


def _detect_case_runner(case_dir: Path) -> str:
    if (case_dir / "mock_server_and_client.py").exists():
        return "mock_server_and_client.py"
    if (case_dir / "demo.py").exists():
        return "demo.py"
    return "README.md"


def _expand_keywords(topic: str) -> list[str]:
    low = topic.strip().lower()
    terms = {low}
    for key, aliases in TOPIC_SYNONYMS.items():
        if low == key or low in aliases or key in low:
            terms.update(aliases)
    return sorted(terms)


def search_by_topic(topic: str) -> dict[str, list[dict[str, Any]]]:
    """按主题关键词检索安卓逆向文档、实战案例、闯关题、Frida 模板与 AI 提示词。"""
    keywords = _expand_keywords(topic)
    result: dict[str, list[dict[str, Any]]] = {
        "docs": [],
        "cases": [],
        "challenges": [],
        "frida_scripts": [],
        "prompts": [],
    }

    # 1. Docs, Notes & Offline Playground README
    doc_candidates = sorted(DOCS_DIR.glob("*.md")) + sorted(NOTES_DIR.glob("*.md"))
    playground_readme = PLAYGROUND_DIR / "README.md"
    if playground_readme.exists():
        doc_candidates.append(playground_readme)
    for p in doc_candidates:
        name_low = str(p.relative_to(MODULE_ROOT)).replace("\\", "/").lower()
        body_low = p.read_text(encoding="utf-8", errors="ignore").lower()
        score = sum(5 for kw in keywords if kw in name_low) + sum(1 for kw in keywords if kw in body_low)
        if score > 0:
            result["docs"].append(
                {"path": str(p.relative_to(REPO_ROOT)).replace("\\", "/"), "name": p.name, "score": score}
            )
    result["docs"].sort(key=lambda x: (-x["score"], x["path"]))

    # 2. Cases A1..AN
    if CASES_DIR.exists():
        case_dirs = sorted(
            [d for d in CASES_DIR.iterdir() if d.is_dir() and CASE_RE.match(d.name)],
            key=lambda d: int(CASE_RE.match(d.name).group(1)),  # type: ignore[union-attr]
        )
        for d in case_dirs:
            readme = d / "README.md"
            name_low = d.name.lower()
            body = readme.read_text(encoding="utf-8", errors="ignore") if readme.exists() else ""
            title_line = body.splitlines()[0].lstrip("# ").strip() if body.splitlines() else d.name
            score = sum(6 for kw in keywords if kw in name_low) + sum(3 for kw in keywords if kw in title_line.lower())
            if score == 0:
                score = sum(1 for kw in keywords if kw in body.lower())
            if score > 0:
                runner = _detect_case_runner(d)
                result["cases"].append(
                    {
                        "name": d.name,
                        "title": title_line,
                        "runner_cmd": f".venv/Scripts/python.exe 05_android_reverse/cases/{d.name}/{runner}",
                        "score": score,
                    }
                )
        result["cases"].sort(key=lambda x: (-x["score"], int(CASE_RE.match(x["name"]).group(1))))  # type: ignore[union-attr]

    # 3. Challenges AC01..ACN
    if CHALLENGES_DIR.exists():
        chal_files = sorted(
            [f for f in CHALLENGES_DIR.glob("challenge_*.py") if CHAL_RE.match(f.name)],
            key=lambda f: int(CHAL_RE.match(f.name).group(1)),  # type: ignore[union-attr]
        )
        for f in chal_files:
            cid = int(CHAL_RE.match(f.name).group(1))  # type: ignore[union-attr]
            text = f.read_text(encoding="utf-8", errors="ignore")
            title_m = re.search(r'^TITLE\s*=\s*"([^"]+)"', text, re.MULTILINE)
            title = title_m.group(1) if title_m else f.name
            low_all = (f.name + "\n" + text).lower()
            score = sum(5 for kw in keywords if kw in f.name.lower()) + sum(3 for kw in keywords if kw in title.lower())
            if score == 0 and any(kw in low_all for kw in keywords):
                score = 1
            if score > 0:
                result["challenges"].append(
                    {
                        "id": cid,
                        "name": f.name,
                        "title": title,
                        "cmd": f".venv/Scripts/python.exe 05_android_reverse/challenges/grade_android_challenges.py --challenge {cid} --mode=buggy --show-hint",
                        "score": score,
                    }
                )
        result["challenges"].sort(key=lambda x: (-x["score"], x["id"]))

    # 4. Frida scripts 01..10
    if FRIDA_DIR.exists():
        for jf in sorted(FRIDA_DIR.glob("*.js")):
            low_all = (jf.name + "\n" + jf.read_text(encoding="utf-8", errors="ignore")).lower()
            score = sum(5 for kw in keywords if kw in jf.name.lower()) + sum(1 for kw in keywords if kw in low_all)
            if score > 0:
                result["frida_scripts"].append(
                    {"path": str(jf.relative_to(REPO_ROOT)).replace("\\", "/"), "name": jf.name, "score": score}
                )
        result["frida_scripts"].sort(key=lambda x: (-x["score"], x["name"]))

    # 5. Android AI Prompts (03_prompts/14..19+)
    if PROMPTS_DIR.exists():
        android_prompts = sorted(
            p for p in PROMPTS_DIR.glob("*.md") if "安卓" in p.name or re.match(r"^(14|15|16|17|18|19)_", p.name)
        )
        for p in android_prompts:
            name_low = p.name.lower()
            body_low = p.read_text(encoding="utf-8", errors="ignore").lower()
            score = sum(5 for kw in keywords if kw in name_low) + sum(1 for kw in keywords if kw in body_low)
            if score > 0:
                result["prompts"].append(
                    {"path": str(p.relative_to(REPO_ROOT)).replace("\\", "/"), "name": p.name, "score": score}
                )
        result["prompts"].sort(key=lambda x: (-x["score"], x["name"]))

    return result


def get_level_plan(level: str) -> dict[str, Any]:
    """返回指定难度阶段（beginner/intermediate/advanced/capstone）的推荐清单。"""
    spec = LEVEL_CURATION[level]
    lo, hi = spec["case_range"]
    docs = [
        str(p.relative_to(REPO_ROOT)).replace("\\", "/")
        for p in sorted(DOCS_DIR.glob("*.md"))
        if p.name.startswith(spec["docs_prefixes"])
    ]
    cases: list[dict[str, str]] = []
    if CASES_DIR.exists():
        for d in sorted(
            [d for d in CASES_DIR.iterdir() if d.is_dir() and CASE_RE.match(d.name)],
            key=lambda d: int(CASE_RE.match(d.name).group(1)),  # type: ignore[union-attr]
        ):
            num = int(CASE_RE.match(d.name).group(1))  # type: ignore[union-attr]
            if lo <= num <= hi:
                runner = _detect_case_runner(d)
                cases.append(
                    {
                        "level": f"A{num}",
                        "name": d.name,
                        "cmd": f".venv/Scripts/python.exe 05_android_reverse/cases/{d.name}/{runner}",
                    }
                )

    challenges: list[dict[str, Any]] = []
    for cid in spec["challenge_ids"]:
        matches = list(CHALLENGES_DIR.glob(f"challenge_{cid:02d}_*.py"))
        if matches:
            f = matches[0]
            text = f.read_text(encoding="utf-8", errors="ignore")
            title_m = re.search(r'^TITLE\s*=\s*"([^"]+)"', text, re.MULTILINE)
            challenges.append(
                {
                    "id": cid,
                    "title": title_m.group(1) if title_m else f.name,
                    "cmd": f".venv/Scripts/python.exe 05_android_reverse/challenges/grade_android_challenges.py --challenge {cid} --mode=buggy",
                }
            )
    return {
        "level": level,
        "label": spec["label"],
        "docs": docs,
        "cases": cases,
        "challenges": challenges,
    }


def get_day_plan(day: int) -> dict[str, str]:
    """从 docs/06_安卓与iOS逆向20天打卡表与全套20案例速查总表.md 解析第 1..20 天任务。"""
    if not (1 <= day <= 20):
        raise ValueError("day 必须在 1 到 20 之间。")
    if not DAY_PLAN_FILE.exists():
        raise FileNotFoundError(f"未找到 20 天打卡表文档: {DAY_PLAN_FILE}")

    text = DAY_PLAN_FILE.read_text(encoding="utf-8")
    current_stage = ""
    day_pat = re.compile(rf"^\|\s*\*{{0,2}}Day\s*0?{day}\*{{0,2}}\s*\|", re.IGNORECASE)

    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("### "):
            current_stage = stripped.lstrip("# ").strip()
            continue
        if day_pat.match(stripped):
            cols = [_strip_md(c) for c in stripped.strip("|").split("|")]
            if len(cols) >= 5:
                # 兼容 5 列（Day | 主题 | 阅读看课 | 实操案例/闯关 | 通关标准）与 6 列（含阶段列）
                if len(cols) >= 6:
                    return {
                        "day": f"Day {day:02d}",
                        "stage": current_stage or cols[1],
                        "theme": cols[2],
                        "reading": cols[3],
                        "practice": cols[4],
                        "goal": cols[5],
                    }
                return {
                    "day": f"Day {day:02d}",
                    "stage": current_stage,
                    "theme": cols[1],
                    "reading": cols[2],
                    "practice": cols[3],
                    "goal": cols[4],
                }
            if len(cols) == 4:
                return {
                    "day": f"Day {day:02d}",
                    "stage": current_stage,
                    "theme": cols[1],
                    "reading": cols[2],
                    "practice": cols[3],
                    "goal": "跑通当日案例并通过对应闯关验算",
                }

    raise LookupError(f"未在 20 天打卡表中找到 Day {day:02d} 的记录。")


def run_self_test() -> None:
    print("=" * 78)
    print("android_study_tracker.py — 安卓/iOS 学习检索 / 阶段路线 / 20 天打卡自测")
    print("=" * 78)
    for kw, expect_sub in (("frida", "frida"), ("unidbg", "unidbg"), ("smali", "smali"), ("国密", "guomi")):
        res = search_by_topic(kw)
        assert res["docs"] and res["cases"] and res["prompts"], f"关键词 {kw!r} 检索不完整"
        assert any(expect_sub in c["name"].lower() for c in res["cases"]), f"关键词 {kw!r} 未命中 {expect_sub!r} 案例"
        print(
            f"  [PASS] --topic {kw:<8} -> docs={len(res['docs'])}, cases={len(res['cases'])}, "
            f"challenges={len(res['challenges'])}, frida={len(res['frida_scripts'])}, prompts={len(res['prompts'])}"
        )

    for kw in ("playground", "flutter", "swift", "rn", "triage", "cookiejar"):
        res = search_by_topic(kw)
        assert res["docs"] and res["prompts"], f"进阶关键词 {kw!r} 未命中文档或提示词"
        print(
            f"  [PASS] --topic {kw:<8} -> docs={len(res['docs'])}, cases={len(res['cases'])}, "
            f"challenges={len(res['challenges'])}, prompts={len(res['prompts'])}"
        )

    for lv in ("beginner", "intermediate", "advanced", "capstone"):
        plan = get_level_plan(lv)
        assert plan["docs"] and plan["cases"] and plan["challenges"], f"阶段 {lv} 清单为空"
        print(
            f"  [PASS] --level {lv:<12} -> docs={len(plan['docs'])}, cases={len(plan['cases'])}, challenges={len(plan['challenges'])}"
        )

    for d in range(1, 21):
        item = get_day_plan(d)
        assert item["theme"] and item["practice"], f"Day {d} 字段缺失"
    d1, d20 = get_day_plan(1), get_day_plan(20)
    print(f"  [PASS] --day 1..20      -> 全部 20 天打卡解析成功 (Day01={d1['theme'][:14]}... | Day20={d20['theme'][:14]}...)")
    print("=" * 78)
    print("android_study_tracker.py 全部自测通过！")


def main() -> None:
    parser = argparse.ArgumentParser(description="小白安卓/iOS 逆向学习路线检索与 20 天打卡推荐 CLI")
    parser.add_argument("--topic", "-t", help="按技术关键词检索（如 frida / unidbg / smali / 国密 / ios）")
    parser.add_argument(
        "--level",
        "-l",
        choices=["beginner", "intermediate", "advanced", "capstone"],
        help="按难度阶段展示精选路线",
    )
    parser.add_argument("--day", "-d", type=int, help="查看《20 天打卡表》指定天数（1~20）")
    parser.add_argument("--self-test", action="store_true", help="运行内置检索与 20 天打卡解析自测")
    args = parser.parse_args()

    if args.self_test:
        run_self_test()
        return

    if args.topic:
        res = search_by_topic(args.topic)
        print("=" * 82)
        print(f"Android Study Tracker — 关键词检索: {args.topic!r}")
        print("=" * 82)
        print(f"[推荐文档] (Top {min(4, len(res['docs']))} / 共 {len(res['docs'])} 篇)")
        for d in res["docs"][:4]:
            print(f"  - {d['path']}")
        print(f"\n[推荐离线实战案例] (Top {min(6, len(res['cases']))} / 共 {len(res['cases'])} 个)")
        for c in res["cases"][:6]:
            print(f"  - {c['name']}\n      运行: {c['runner_cmd']}")
        print(f"\n[推荐排错闯关] (Top {min(4, len(res['challenges']))} / 共 {len(res['challenges'])} 关)")
        for ch in res["challenges"][:4]:
            print(f"  - AC{ch['id']:02d}: {ch['title']}\n      运行: {ch['cmd']}")
        if res["frida_scripts"]:
            print(f"\n[推荐只读 Frida 模板] (Top {min(3, len(res['frida_scripts']))} / 共 {len(res['frida_scripts'])} 份)")
            for fs in res["frida_scripts"][:3]:
                print(f"  - {fs['path']}")
        print(f"\n[推荐 AI 提示词手册] (Top {min(3, len(res['prompts']))} / 共 {len(res['prompts'])} 篇)")
        for p in res["prompts"][:3]:
            print(f"  - {p['path']}")
        print("=" * 82)
        return

    if args.level:
        plan = get_level_plan(args.level)
        print("=" * 82)
        print(f"Android Study Tracker — 阶段路线 [{plan['level']}]")
        print(f"定位: {plan['label']}")
        print("=" * 82)
        print("[本阶段必读文档]")
        for d in plan["docs"]:
            print(f"  - {d}")
        print(f"\n[本阶段实战案例 ({len(plan['cases'])} 个)]")
        for c in plan["cases"]:
            print(f"  - {c['name']:<44} | {c['cmd']}")
        print(f"\n[本阶段推荐闯关 ({len(plan['challenges'])} 关)]")
        for ch in plan["challenges"]:
            print(f"  - AC{ch['id']:02d}: {ch['title']}")
        print("=" * 82)
        return

    if args.day is not None:
        item = get_day_plan(args.day)
        print("=" * 82)
        print(f"Android Study Tracker — 20 天成长打卡 [{item['day']}]")
        if item["stage"]:
            print(f"所属阶段: {item['stage']}")
        print("=" * 82)
        print(f"  今日主题 : {item['theme']}")
        print(f"  阅读看课 : {item['reading']}")
        print(f"  动手实操 : {item['practice']}")
        print(f"  通关标准 : {item['goal']}")
        print("=" * 82)
        return

    parser.print_help()


if __name__ == "__main__":
    main()
