"""
一键安全打包客户交付物工具（杜绝误把 .env 密钥、.venv、日志打包泄露给客户！）

用法示例：
  # 1. 纯数据单交付（自动打包 Excel + CSV + 数据质量自检报告）
  python tools/package_delivery.py --mode data --task demo_ssr1_movies

  # 2. 源码单交付（自动打包纯净源码 + requirements.txt + .env.example + README，严格排除 .env/.venv/logs）
  python tools/package_delivery.py --mode source --task demo_ssr1_movies
"""

from __future__ import annotations

import argparse
import datetime as dt
import zipfile
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
OUTPUT_DIR = PROJECT_ROOT / "output"

# 源码交付时绝对禁止打包的敏感/垃圾/内部接单资产目录与文件
EXCLUDE_DIRS = {
    ".venv", "__pycache__", ".idea", ".vscode", ".git",
    "logs", "output", "data", "dist", "build", "prompts",
    "scrape_center_benchmark", "docs",
}
EXCLUDE_FILES = {".env", "SESSION_HANDOFF.md"}


def package_data(task_name: str) -> Path:
    candidates = [
        OUTPUT_DIR / f"{task_name}_交付数据.xlsx",
        OUTPUT_DIR / f"{task_name}_交付数据.csv",
        OUTPUT_DIR / f"{task_name}_数据质量报告.txt",
    ]
    existing = [p for p in candidates if p.exists()]
    if not existing:
        raise SystemExit(f"未在 output/ 中找到任务 [{task_name}] 的交付文件，请先运行采集导出！")

    date_tag = dt.datetime.now().strftime("%Y%m%d")
    zip_path = OUTPUT_DIR / f"交付包_数据_{task_name}_{date_tag}.zip"
    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for fpath in existing:
            zf.write(fpath, arcname=fpath.name)
    print(f"[OK] 数据交付包已生成: {zip_path} ({zip_path.stat().st_size / 1024:.1f} KB)")
    for fpath in existing:
        print(f"     + {fpath.name}")
    return zip_path


def package_source(task_name: str) -> Path:
    date_tag = dt.datetime.now().strftime("%Y%m%d")
    zip_path = OUTPUT_DIR / f"交付包_源码_{task_name}_{date_tag}.zip"
    root_folder = f"src_{task_name}_{date_tag}"

    included_files: list[Path] = []
    for path in sorted(PROJECT_ROOT.rglob("*")):
        if path.is_dir():
            continue
        rel = path.relative_to(PROJECT_ROOT)
        if any(part in EXCLUDE_DIRS for part in rel.parts):
            continue
        if path.name in EXCLUDE_FILES or path.suffix in {".pyc", ".pyo"}:
            continue
        included_files.append(path)

    sample_xlsx = OUTPUT_DIR / f"{task_name}_交付数据.xlsx"
    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for fpath in included_files:
            rel = fpath.relative_to(PROJECT_ROOT)
            zf.write(fpath, arcname=f"{root_folder}/{rel.as_posix()}")
        if sample_xlsx.exists():
            zf.write(sample_xlsx, arcname=f"{root_folder}/sample/{sample_xlsx.name}")

    print(f"[OK] 纯净源码交付包已生成: {zip_path} ({zip_path.stat().st_size / 1024:.1f} KB)")
    print(f"     共打包 {len(included_files)} 个源码/配置文件（已自动剔除 .env、.venv、logs 与原始缓存）")
    return zip_path


def main() -> None:
    parser = argparse.ArgumentParser(description="一键生成安全、专业的客户交付压缩包")
    parser.add_argument("--mode", choices=["data", "source", "both"], default="data", help="打包模式")
    parser.add_argument("--task", required=True, help="任务名称 TASK_NAME，例如 demo_ssr1_movies")
    args = parser.parse_args()

    if args.mode in ("data", "both"):
        package_data(args.task)
    if args.mode in ("source", "both"):
        package_source(args.task)


if __name__ == "__main__":
    main()
