"""
Node.js 子进程调用封装（替代已停止维护的 PyExecJS）

核心优势：
1. 纯标准库 subprocess + UTF-8 JSON 双向通信，彻底杜绝 Windows 中文乱码与命令行参数转义坑；
2. 自动注入 `02_js_reverse/node_modules` 到 NODE_PATH，在任意目录下运行都能直接 require("crypto-js") 等库；
3. 自动隔离被调用 JS 里的 console.log 调试输出，不会破坏返回值 JSON 解析；
4. 内置超时控制与面向小白的中文错误提示。

常用调用示例：
    from toolkit.node_runner import NodeRunner, call_js_func, eval_js

    # 方式 1：面向单个 sign.js 复用调用
    runner = NodeRunner("cases/demo/sign.js")
    token = runner.call("sign", {"page": 1, "ts": 1700000000})

    # 方式 2：一次性函数调用
    token = call_js_func("cases/demo/sign.js", "sign", {"page": 1})

    # 方式 3：快速执行一小段 JS 表达式
    res = eval_js("1 + 2 * 3")
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path
from typing import Any

# 当前模块所在目录：02_js_reverse/toolkit/ -> 上级即 02_js_reverse/
MODULE_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_NODE_MODULES = MODULE_ROOT / "node_modules"

_RESULT_MARKER = "__NODE_RUNNER_RESULT__:"

# 内置桥接脚本：从 stdin 读取 {filePath, funcName, args}，加载目标模块并调用指定导出函数
_BRIDGE_JS = r"""
const fs = require("fs");
const path = require("path");

const MARKER = "__NODE_RUNNER_RESULT__:";

function readStdin() {
  return fs.readFileSync(0, "utf8");
}

function resolveTarget(exported, funcName) {
  if (!funcName || funcName === "default") {
    if (typeof exported === "function") return { fn: exported, ctx: null };
    if (exported && typeof exported.default === "function") {
      return { fn: exported.default, ctx: exported };
    }
  }
  const parts = String(funcName).split(".");
  let ctx = null;
  let cur = exported;
  for (const part of parts) {
    if (cur == null || !(part in cur)) {
      return { fn: null, ctx: null };
    }
    ctx = cur;
    cur = cur[part];
  }
  return { fn: typeof cur === "function" ? cur : null, ctx };
}

async function main() {
  const raw = readStdin();
  const payload = JSON.parse(raw || "{}");
  const absPath = path.resolve(payload.filePath);
  const funcName = payload.funcName;
  const args = Array.isArray(payload.args) ? payload.args : [];

  const mod = require(absPath);
  const { fn, ctx } = resolveTarget(mod, funcName);
  if (typeof fn !== "function") {
    const keys = mod && typeof mod === "object" ? Object.keys(mod) : [typeof mod];
    throw new Error(
      `Function "${funcName}" not found in ${path.basename(absPath)}. Available exports: ${JSON.stringify(keys)}`
    );
  }

  const result = await fn.apply(ctx, args);
  process.stdout.write("\n" + MARKER + JSON.stringify({ ok: true, result }) + "\n");
}

main().catch((err) => {
  const msg = err && err.stack ? err.stack : String(err);
  process.stderr.write(msg + "\n");
  process.exit(1);
});
"""

_EVAL_BRIDGE_JS = r"""
const fs = require("fs");
const MARKER = "__NODE_RUNNER_RESULT__:";

async function main() {
  const raw = fs.readFileSync(0, "utf8");
  const payload = JSON.parse(raw || "{}");
  const code = String(payload.code || "");
  const AsyncFunction = Object.getPrototypeOf(async function () {}).constructor;
  let fn;
  try {
    fn = new AsyncFunction("return (\n" + code + "\n);");
  } catch (_) {
    fn = new AsyncFunction(code);
  }
  const result = await fn();
  process.stdout.write("\n" + MARKER + JSON.stringify({ ok: true, result }) + "\n");
}

main().catch((err) => {
  const msg = err && err.stack ? err.stack : String(err);
  process.stderr.write(msg + "\n");
  process.exit(1);
});
"""


class NodeRunnerError(RuntimeError):
    """Node.js 执行异常，附带上下文信息便于排错。"""

    def __init__(
        self,
        message: str,
        *,
        js_file: str | Path | None = None,
        func_name: str | None = None,
        returncode: int | None = None,
        stderr: str = "",
        stdout: str = "",
    ) -> None:
        self.js_file = str(js_file) if js_file is not None else None
        self.func_name = func_name
        self.returncode = returncode
        self.stderr = stderr
        self.stdout = stdout
        super().__init__(message)


def _find_node_bin(node_bin: str | None = None) -> str:
    candidate = node_bin or os.getenv("NODE_BIN") or shutil.which("node")
    if not candidate:
        raise NodeRunnerError(
            "未检测到 Node.js 可执行文件！请先安装 Node.js（建议 LTS v18+）并确保 `node` 在系统 PATH 中。"
        )
    return candidate


def _build_env(extra_env: dict[str, str] | None = None) -> dict[str, str]:
    env = os.environ.copy()
    existing_node_path = env.get("NODE_PATH", "")
    paths: list[str] = []
    if DEFAULT_NODE_MODULES.exists():
        paths.append(str(DEFAULT_NODE_MODULES))
    if existing_node_path:
        paths.append(existing_node_path)
    if paths:
        env["NODE_PATH"] = os.pathsep.join(paths)
    if extra_env:
        env.update(extra_env)
    return env


def _extract_marked_result(stdout: str, *, js_file: Path | None = None, func_name: str | None = None) -> Any:
    for line in reversed(stdout.splitlines()):
        if line.startswith(_RESULT_MARKER):
            raw_json = line[len(_RESULT_MARKER):].strip()
            try:
                data = json.loads(raw_json)
            except json.JSONDecodeError as exc:
                raise NodeRunnerError(
                    f"解析 Node.js 返回 JSON 失败: {exc}",
                    js_file=js_file,
                    func_name=func_name,
                    stdout=stdout,
                ) from exc
            return data.get("result")
    raise NodeRunnerError(
        "未在 Node.js 输出中找到结果标记，请检查 JS 代码是否提前调用了 process.exit()。",
        js_file=js_file,
        func_name=func_name,
        stdout=stdout,
    )


class NodeRunner:
    """绑定单个 JS 文件的 Node.js 调用器（适合在爬虫循环中反复调用）。"""

    def __init__(
        self,
        js_file: str | Path,
        *,
        cwd: str | Path | None = None,
        timeout: float = 15.0,
        node_bin: str | None = None,
        env: dict[str, str] | None = None,
    ) -> None:
        self.js_file = Path(js_file).resolve()
        if not self.js_file.exists():
            raise FileNotFoundError(f"目标 JS 文件不存在: {self.js_file}")
        self.cwd = Path(cwd).resolve() if cwd is not None else self.js_file.parent
        self.timeout = timeout
        self.node_bin = _find_node_bin(node_bin)
        self.extra_env = env

    def call(self, func_name: str, *args: Any, timeout: float | None = None) -> Any:
        """
        调用目标 JS 文件中通过 `module.exports` 导出的函数（支持同步与 async 函数）。

        参数:
            func_name: 导出的函数名，支持点号路径（如 "sign" 或 "CryptoHelper.encrypt"）；
                       若 JS 直接 `module.exports = function(...) {}`，可传 "default"。
            *args:     传给 JS 函数的参数（必须可 JSON 序列化）。
            timeout:   单次调用超时秒数，默认沿用实例配置。
        """
        payload = json.dumps(
            {
                "filePath": str(self.js_file),
                "funcName": func_name,
                "args": list(args),
            },
            ensure_ascii=False,
        )
        effective_timeout = self.timeout if timeout is None else timeout
        try:
            proc = subprocess.run(
                [self.node_bin, "-e", _BRIDGE_JS],
                input=payload,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                cwd=str(self.cwd),
                env=_build_env(self.extra_env),
                timeout=effective_timeout,
            )
        except subprocess.TimeoutExpired as exc:
            raise NodeRunnerError(
                f"调用 JS 函数超时（>{effective_timeout}s）: {self.js_file.name}::{func_name}。"
                "排查建议：检查 JS 中是否有未关闭的 setInterval / Promise / 死循环。",
                js_file=self.js_file,
                func_name=func_name,
            ) from exc

        if proc.returncode != 0:
            err_tail = (proc.stderr or proc.stdout).strip()[-800:]
            raise NodeRunnerError(
                f"执行 JS 函数失败 [{self.js_file.name}::{func_name}] (exit={proc.returncode}):\n{err_tail}",
                js_file=self.js_file,
                func_name=func_name,
                returncode=proc.returncode,
                stderr=proc.stderr,
                stdout=proc.stdout,
            )

        return _extract_marked_result(proc.stdout, js_file=self.js_file, func_name=func_name)

    def run_script(
        self,
        *cli_args: str,
        stdin_data: Any = None,
        timeout: float | None = None,
    ) -> str:
        """直接运行 `node <js_file> [cli_args...]` 并返回 stdout 文本。"""
        stdin_text: str | None = None
        if stdin_data is not None:
            stdin_text = (
                stdin_data
                if isinstance(stdin_data, str)
                else json.dumps(stdin_data, ensure_ascii=False)
            )
        effective_timeout = self.timeout if timeout is None else timeout
        try:
            proc = subprocess.run(
                [self.node_bin, str(self.js_file), *[str(a) for a in cli_args]],
                input=stdin_text,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                cwd=str(self.cwd),
                env=_build_env(self.extra_env),
                timeout=effective_timeout,
            )
        except subprocess.TimeoutExpired as exc:
            raise NodeRunnerError(
                f"运行 JS 脚本超时（>{effective_timeout}s）: {self.js_file.name}",
                js_file=self.js_file,
            ) from exc

        if proc.returncode != 0:
            err_tail = (proc.stderr or proc.stdout).strip()[-800:]
            raise NodeRunnerError(
                f"运行 JS 脚本失败 [{self.js_file.name}] (exit={proc.returncode}):\n{err_tail}",
                js_file=self.js_file,
                returncode=proc.returncode,
                stderr=proc.stderr,
                stdout=proc.stdout,
            )
        return proc.stdout

    def run_json(
        self,
        *cli_args: str,
        stdin_data: Any = None,
        timeout: float | None = None,
    ) -> Any:
        """直接运行 JS 脚本并将标准输出解析为 JSON 对象。"""
        out = self.run_script(*cli_args, stdin_data=stdin_data, timeout=timeout).strip()
        try:
            return json.loads(out)
        except json.JSONDecodeError as exc:
            raise NodeRunnerError(
                f"JS 脚本输出不是合法 JSON [{self.js_file.name}]: {exc}\n输出片段: {out[:300]}",
                js_file=self.js_file,
                stdout=out,
            ) from exc


def call_js_func(
    js_file: str | Path,
    func_name: str,
    *args: Any,
    timeout: float = 15.0,
    cwd: str | Path | None = None,
    node_bin: str | None = None,
) -> Any:
    """一次性调用指定 JS 文件中的导出函数。"""
    runner = NodeRunner(js_file, cwd=cwd, timeout=timeout, node_bin=node_bin)
    return runner.call(func_name, *args)


def run_js_file(
    js_file: str | Path,
    *cli_args: str,
    stdin_data: Any = None,
    parse_json: bool = False,
    timeout: float = 15.0,
    cwd: str | Path | None = None,
    node_bin: str | None = None,
) -> Any:
    """一次性运行指定 JS 文件（支持命令行参数、JSON stdin 及自动 JSON 解析 stdout）。"""
    runner = NodeRunner(js_file, cwd=cwd, timeout=timeout, node_bin=node_bin)
    if parse_json:
        return runner.run_json(*cli_args, stdin_data=stdin_data)
    return runner.run_script(*cli_args, stdin_data=stdin_data)


def eval_js(
    js_code: str,
    *,
    timeout: float = 10.0,
    cwd: str | Path | None = None,
    node_bin: str | None = None,
) -> Any:
    """在 Node.js 中执行简短 JS 表达式或代码块，并返回 JSON 序列化后的结果。"""
    node_exe = _find_node_bin(node_bin)
    work_dir = str(Path(cwd).resolve()) if cwd is not None else str(MODULE_ROOT)
    payload = json.dumps({"code": js_code}, ensure_ascii=False)
    try:
        proc = subprocess.run(
            [node_exe, "-e", _EVAL_BRIDGE_JS],
            input=payload,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            cwd=work_dir,
            env=_build_env(),
            timeout=timeout,
        )
    except subprocess.TimeoutExpired as exc:
        raise NodeRunnerError(f"eval_js 超时（>{timeout}s）") from exc

    if proc.returncode != 0:
        err_tail = (proc.stderr or proc.stdout).strip()[-800:]
        raise NodeRunnerError(
            f"eval_js 执行失败 (exit={proc.returncode}):\n{err_tail}",
            returncode=proc.returncode,
            stderr=proc.stderr,
            stdout=proc.stdout,
        )
    return _extract_marked_result(proc.stdout)


if __name__ == "__main__":
    print("=== node_runner 自检测试 ===")
    sample = eval_js("({ ok: true, sum: 21 + 21, greeting: '你好 Node.js' })")
    print("eval_js 输出:", sample)
    assert sample["ok"] is True and sample["sum"] == 42 and sample["greeting"] == "你好 Node.js"
    print("[OK] node_runner UTF-8 JSON 双向通信正常！")
