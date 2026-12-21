"""
小白学习路线检索与每日任务推荐 CLI（study_tracker.py）

把仓库里庞大的教程、65 个实战案例、30 道排错闯关和 14 份 AI 提示词手册变成「1 秒直达」的私人学习助手！

用法示例：
  # 1. 按关键词秒查相关教程、案例、闯关题、AI 提示词与可直接运行的命令
  .venv/Scripts/python.exe 02_js_reverse/tools/study_tracker.py --topic 国密
  .venv/Scripts/python.exe 02_js_reverse/tools/study_tracker.py --topic webpack
  .venv/Scripts/python.exe 02_js_reverse/tools/study_tracker.py --topic vite

  # 2. 按阶段查看精选学习清单（beginner / intermediate / advanced / capstone）
  .venv/Scripts/python.exe 02_js_reverse/tools/study_tracker.py --level beginner

  # 3. 查看《30天新手成长打卡表》指定第 N 天的学习任务
  .venv/Scripts/python.exe 02_js_reverse/tools/study_tracker.py --day 1
  .venv/Scripts/python.exe 02_js_reverse/tools/study_tracker.py --day 15

  # 4. 运行内置自测
  .venv/Scripts/python.exe 02_js_reverse/tools/study_tracker.py --self-test
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path
from typing import Any

MODULE_ROOT = Path(__file__).resolve().parent.parent
REPO_ROOT = MODULE_ROOT.parent
DOCS_DIR = MODULE_ROOT / "docs"
NOTES_DIR = MODULE_ROOT / "notes"
CASES_DIR = MODULE_ROOT / "cases"
CHALLENGES_DIR = MODULE_ROOT / "challenges"
PROMPTS_DIR = REPO_ROOT / "03_prompts"
DAY_PLAN_FILE = DOCS_DIR / "08_JS逆向30天新手成长打卡表与自测题库.md"

LEVEL_RE = re.compile(r"^L(\d+)_", re.IGNORECASE)
CHAL_RE = re.compile(r"^challenge_(\d+)_", re.IGNORECASE)

# 常见中英文同义词扩展，让小白搜中文或英文都能精准命中
TOPIC_SYNONYMS: dict[str, tuple[str, ...]] = {
    "国密": ("国密", "sm2", "sm3", "sm4", "guomi"),
    "补环境": ("补环境", "proxy", "env_patch", "prototype", "原型链"),
    "webpack": ("webpack", "chunk", "加载器"),
    "vite": ("vite", "esm", ".mjs", "rollup"),
    "ast": ("ast", "babel", "反混淆", "ob", "平坦化", "comma"),
    "wasm": ("wasm", "webassembly"),
    "graphql": ("graphql", "operationname", "persisted"),
    "cookie": ("cookie", "httponly"),
    "rpc": ("rpc", "sekiro", "websocket"),
    "protobuf": ("protobuf", "proto", "varint", "websocket"),
    "rsa": ("rsa", "encryptlong", "oaep", "公钥"),
    "gcm": ("gcm", "webcrypto", "crypto.subtle", "authtag"),
    "cursor": ("cursor", "游标", "checkpoint"),
    "worker": ("worker", "web_worker", "postmessage", "worker_threads"),
    "ecdh": ("ecdh", "hkdf", "chacha20"),
    "sse": ("sse", "event-stream", "last-event-id"),
    "msgpack": ("msgpack", "messagepack"),
    "storage": ("storage", "localstorage", "sessionstorage"),
    "字体": ("字体", "woff", "pua", "font"),
    "canvas": ("canvas", "tile", "切片"),
    "jsonp": ("jsonp", "aes-ctr", "ctr"),
    "grpc": ("grpc", "grpc-web", "trailer", "protobuf"),
    "xxtea": ("xxtea", "0x9e3779b9", "rc4", "legacy"),
    "rc4": ("rc4", "ksa", "prga", "xxtea"),
    "sigv4": ("sigv4", "tc3", "aws", "canonical"),
    "ecdsa": ("ecdsa", "p-256", "p1363", "der"),
    "crc32": ("crc32", "xor", "binary_frame"),
    "ndjson": ("ndjson", "chunked", "stream"),
    "fingerprint": ("fingerprint", "指纹", "canvas", "proxy"),
    "har": ("har", "har_analyzer", "整站", "抓包"),
    "oauth": ("oauth", "oauth2", "pkce", "s256", "code_verifier"),
    "ed25519": ("ed25519", "detached", "非对称"),
    "cfb": ("cfb", "ofb", "zeropadding", "segment_size"),
    "sourcemap": ("sourcemap", "vlq", ".js.map", "diff", "改版"),
    "zigzag": ("zigzag", "sint32", "repeated", "protobuf"),
    "jwe": ("jwe", "rfc7516", "aad", "a256gcm"),
    "scrypt": ("scrypt", "argon2", "kdf", "maxmem"),
    "svg": ("svg", "sprite", "path", "图表"),
    "plugin": ("plugin", "registry", "sdk", "多站点"),
    "盲测": ("盲测", "cipher_trial", "trial_decrypt"),
    "sha3": ("sha3", "blake2", "blake2s", "sha3-256"),
    "etm": ("etm", "encrypt-then-mac", "hmac", "cbc"),
    "deflate": ("deflate", "wbits", "pako", "zlib", "raw"),
    "digest": ("digest", "rfc7616", "www-authenticate", "401"),
    "workbench": ("workbench", "ast_workbench", "pass", "babel"),
}

LEVEL_CURATION: dict[str, dict[str, Any]] = {
    "beginner": {
        "label": "入门筑基（零基础 Week 1–2：F12 调试 + 摘要/对称/RSA/国密）",
        "case_range": (1, 8),
        "docs_prefixes": ("00_", "01_", "02_", "03_", "04_"),
        "challenge_ids": (1, 2, 3, 4, 8, 11, 13, 19, 20, 25, 27, 30),
    },
    "intermediate": {
        "label": "中级进阶（Week 2–3：AST 反混淆 + 补环境 + RPC + WS/Protobuf + JSVMP + 接单闭环）",
        "case_range": (9, 18),
        "docs_prefixes": ("05_", "06_", "09_"),
        "challenge_ids": (5, 7, 9),
    },
    "advanced": {
        "label": "现代前沿（Week 4：WebCrypto + 二进制流 + GraphQL + 字体/Canvas + Vite/SSE/MsgPack/Storage）",
        "case_range": (19, 35),
        "docs_prefixes": ("07_", "11_"),
        "challenge_ids": (6, 10, 12, 14, 15, 18),
    },
    "capstone": {
        "label": "高阶大满贯（Worker / ECDH / gRPC-Web / JWE / SVG / SHA3 / EtM / RawDeflate / Digest / 回归质检 65 关）",
        "case_range": (36, 65),
        "docs_prefixes": ("08_", "10_", "12_", "13_", "14_", "15_", "16_", "17_"),
        "challenge_ids": (16, 17, 21, 22, 23, 24, 26, 28, 29),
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
    """按主题关键词检索全仓库文档、实战案例、排错闯关与 AI 提示词。"""
    keywords = _expand_keywords(topic)
    result: dict[str, list[dict[str, Any]]] = {
        "docs": [],
        "cases": [],
        "challenges": [],
        "prompts": [],
    }

    # 1. Docs & Notes
    doc_candidates = sorted(DOCS_DIR.glob("*.md")) + sorted(NOTES_DIR.glob("*.md"))
    for p in doc_candidates:
        name_low = p.name.lower()
        body_low = p.read_text(encoding="utf-8", errors="ignore").lower()
        score = sum(5 for kw in keywords if kw in name_low) + sum(1 for kw in keywords if kw in body_low)
        if score > 0:
            result["docs"].append(
                {"path": str(p.relative_to(REPO_ROOT)).replace("\\", "/"), "name": p.name, "score": score}
            )
    result["docs"].sort(key=lambda x: (-x["score"], x["name"]))

    # 2. Cases L1..LN
    case_dirs = sorted(
        [d for d in CASES_DIR.iterdir() if d.is_dir() and LEVEL_RE.match(d.name)],
        key=lambda d: int(LEVEL_RE.match(d.name).group(1)),  # type: ignore[union-attr]
    )
    for d in case_dirs:
        readme = d / "README.md"
        name_low = d.name.lower()
        body_low = readme.read_text(encoding="utf-8", errors="ignore").lower() if readme.exists() else ""
        title_line = ""
        if readme.exists():
            first = readme.read_text(encoding="utf-8", errors="ignore").splitlines()
            title_line = first[0].lstrip("# ").strip() if first else d.name
        score = sum(6 for kw in keywords if kw in name_low) + sum(3 for kw in keywords if kw in title_line.lower())
        if score == 0:
            score = sum(1 for kw in keywords if kw in body_low)
        if score > 0:
            runner = _detect_case_runner(d)
            result["cases"].append(
                {
                    "name": d.name,
                    "title": title_line or d.name,
                    "runner_cmd": f".venv/Scripts/python.exe 02_js_reverse/cases/{d.name}/{runner}",
                    "score": score,
                }
            )
    result["cases"].sort(key=lambda x: (-x["score"], int(LEVEL_RE.match(x["name"]).group(1))))  # type: ignore[union-attr]

    # 3. Challenges C01..CN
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
                    "cmd": f".venv/Scripts/python.exe 02_js_reverse/challenges/grade_challenges.py --challenge {cid} --mode=buggy --show-hint",
                    "score": score,
                }
            )
    result["challenges"].sort(key=lambda x: (-x["score"], x["id"]))

    # 4. Prompts 03_prompts/<NN>_*.md
    for p in sorted(p for p in PROMPTS_DIR.glob("*.md") if re.match(r"^\d+_", p.name)):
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
    """返回指定难度阶段（beginner/intermediate/advanced/capstone）的推荐文档、案例与闯关。"""
    spec = LEVEL_CURATION[level]
    lo, hi = spec["case_range"]

    docs = [
        str(p.relative_to(REPO_ROOT)).replace("\\", "/")
        for p in sorted(DOCS_DIR.glob("*.md"))
        if p.name.startswith(spec["docs_prefixes"])
    ]
    cases: list[dict[str, str]] = []
    for d in sorted(
        [d for d in CASES_DIR.iterdir() if d.is_dir() and LEVEL_RE.match(d.name)],
        key=lambda d: int(LEVEL_RE.match(d.name).group(1)),  # type: ignore[union-attr]
    ):
        num = int(LEVEL_RE.match(d.name).group(1))  # type: ignore[union-attr]
        if lo <= num <= hi:
            runner = _detect_case_runner(d)
            cases.append(
                {
                    "level": f"L{num}",
                    "name": d.name,
                    "cmd": f".venv/Scripts/python.exe 02_js_reverse/cases/{d.name}/{runner}",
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
                    "cmd": f".venv/Scripts/python.exe 02_js_reverse/challenges/grade_challenges.py --challenge {cid} --mode=buggy",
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
    """从 docs/08_JS逆向30天新手成长打卡表与自测题库.md 提取第 1..30 天的打卡任务。"""
    if not (1 <= day <= 30):
        raise ValueError("day 必须在 1 到 30 之间。")
    if not DAY_PLAN_FILE.exists():
        raise FileNotFoundError(f"未找到 30 天打卡表文档: {DAY_PLAN_FILE}")

    text = DAY_PLAN_FILE.read_text(encoding="utf-8")
    current_week = ""
    day_pat = re.compile(rf"^\|\s*\*\*Day\s*0?{day}\*\*\s*\|")

    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("### Week"):
            current_week = stripped.lstrip("# ").strip()
            continue
        if day_pat.match(stripped):
            cols = [c.strip() for c in stripped.strip("|").split("|")]
            if len(cols) >= 6:
                return {
                    "day": f"Day {day:02d}",
                    "week": current_week,
                    "theme": _strip_md(cols[2]),
                    "reading": _strip_md(cols[3]),
                    "practice": _strip_md(cols[4]),
                    "goal": _strip_md(cols[5]),
                }

    raise LookupError(f"未在 30 天打卡表中找到 Day {day:02d} 的记录。")


def print_topic_result(topic: str, res: dict[str, list[dict[str, Any]]]) -> None:
    print("=" * 82)
    print(f"Study Tracker — 关键词检索: {topic!r}")
    print("=" * 82)
    print(f"[推荐文档] (Top {min(4, len(res['docs']))} / 共 {len(res['docs'])} 篇)")
    for d in res["docs"][:4]:
        print(f"  - {d['path']}")

    print(f"\n[推荐可运行实战案例] (Top {min(6, len(res['cases']))} / 共 {len(res['cases'])} 个)")
    for c in res["cases"][:6]:
        print(f"  - {c['name']}")
        print(f"      运行: {c['runner_cmd']}")

    print(f"\n[推荐排错闯关题] (Top {min(4, len(res['challenges']))} / 共 {len(res['challenges'])} 关)")
    for ch in res["challenges"][:4]:
        print(f"  - C{ch['id']:02d}: {ch['title']}")
        print(f"      运行: {ch['cmd']}")

    print(f"\n[推荐 AI 提示词手册] (Top {min(3, len(res['prompts']))} / 共 {len(res['prompts'])} 篇)")
    for p in res["prompts"][:3]:
        print(f"  - {p['path']}")
    print("=" * 82)


def print_level_result(plan: dict[str, Any]) -> None:
    print("=" * 82)
    print(f"Study Tracker — 阶段路线 [{plan['level']}]")
    print(f"定位: {plan['label']}")
    print("=" * 82)
    print("[本阶段必读文档]")
    for d in plan["docs"]:
        print(f"  - {d}")
    print(f"\n[本阶段实战案例 ({len(plan['cases'])} 个)]")
    for c in plan["cases"]:
        print(f"  - {c['name']:<38} | {c['cmd']}")
    print(f"\n[本阶段推荐闯关 ({len(plan['challenges'])} 关)]")
    for ch in plan["challenges"]:
        print(f"  - C{ch['id']:02d}: {ch['title']}")
    print("=" * 82)


def print_day_result(item: dict[str, str]) -> None:
    print("=" * 82)
    print(f"Study Tracker — 30 天新手成长打卡 [{item['day']}]")
    if item["week"]:
        print(f"所属阶段: {item['week']}")
    print("=" * 82)
    print(f"  今日主题 : {item['theme']}")
    print(f"  阅读看课 : {item['reading']}")
    print(f"  动手实操 : {item['practice']}")
    print(f"  通关标准 : {item['goal']}")
    print("=" * 82)


def run_self_test() -> None:
    print("=" * 76)
    print("study_tracker.py — 关键词检索 / 阶段路线 / 30 天打卡内置自测")
    print("=" * 76)

    for kw, expect_case_sub in (("国密", "guomi"), ("webpack", "webpack"), ("vite", "vite")):
        res = search_by_topic(kw)
        assert res["docs"] and res["cases"] and res["challenges"] and res["prompts"], (
            f"关键词 {kw!r} 检索结果不完整: { {k: len(v) for k, v in res.items()} }"
        )
        assert any(expect_case_sub in c["name"].lower() for c in res["cases"]), (
            f"关键词 {kw!r} 未命中包含 {expect_case_sub!r} 的案例"
        )
        print(
            f"  [PASS] --topic {kw:<8} -> docs={len(res['docs'])}, cases={len(res['cases'])}, "
            f"challenges={len(res['challenges'])}, prompts={len(res['prompts'])}"
        )

    for lv in ("beginner", "intermediate", "advanced", "capstone"):
        plan = get_level_plan(lv)
        assert plan["docs"] and plan["cases"] and plan["challenges"], f"阶段 {lv} 列表为空"
        print(
            f"  [PASS] --level {lv:<12} -> docs={len(plan['docs'])}, "
            f"cases={len(plan['cases'])}, challenges={len(plan['challenges'])}"
        )

    for d in range(1, 31):
        day_item = get_day_plan(d)
        assert day_item["theme"] and day_item["practice"] and day_item["goal"], f"Day {d} 字段缺失"
    d1, d30 = get_day_plan(1), get_day_plan(30)
    print(f"  [PASS] --day 1..30      -> 全部 30 天打卡解析成功 (Day01={d1['theme'][:14]}... | Day30={d30['theme'][:14]}...)")
    print("=" * 76)
    print("study_tracker.py 全部自测通过！")


def main() -> None:
    parser = argparse.ArgumentParser(description="小白 JS 逆向学习路线检索与每日任务推荐 CLI")
    parser.add_argument("--topic", "-t", help="按技术关键词检索文档、案例、闯关与提示词（如 国密 / webpack / vite / ast）")
    parser.add_argument(
        "--level",
        "-l",
        choices=["beginner", "intermediate", "advanced", "capstone"],
        help="按难度阶段展示精选学习路线",
    )
    parser.add_argument("--day", "-d", type=int, help="查看《30 天新手成长打卡表》指定天数（1~30）")
    parser.add_argument("--self-test", action="store_true", help="运行内置检索与打卡解析自测")
    args = parser.parse_args()

    if args.self_test:
        run_self_test()
        return
    if args.topic:
        print_topic_result(args.topic, search_by_topic(args.topic))
        return
    if args.level:
        print_level_result(get_level_plan(args.level))
        return
    if args.day is not None:
        print_day_result(get_day_plan(args.day))
        return

    parser.print_help()
    print("\n快速体验:")
    print("  .venv/Scripts/python.exe 02_js_reverse/tools/study_tracker.py --topic 国密")
    print("  .venv/Scripts/python.exe 02_js_reverse/tools/study_tracker.py --day 1")


if __name__ == "__main__":
    main()
