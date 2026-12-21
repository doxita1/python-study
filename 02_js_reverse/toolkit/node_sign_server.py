"""
高性能持久 Node.js 签名管道执行器（node_sign_server.py）

为什么需要 PersistentNodeWorker？
  `toolkit/node_runner.py` 每次调用都会启动一个新的 Node.js 进程（单次约 40–100ms）；
  爬 50 页无所谓，但如果商业订单要爬 5,000 页，进程冷启动本身就会白白耗掉几分钟！

工作原理（NDJSON 持久管道）：
  1. 启动 **1 个常驻 Node.js 子进程**，一次性 `require(js_file)` 加载加密模块与依赖进内存；
  2. 通过 stdin / stdout 的单行 JSON（NDJSON）循环收发请求与结果，单次调用耗时降至 ~0.3–1ms（提速 30–100 倍）；
  3. 自动把目标 JS 里的 `console.log` 重定向到 `stderr`，确保 `stdout` 永远是纯净 JSON 行；
  4. 内置线程锁、Windows 安全超时控制、子进程意外崩溃自动重启，以及 `with` 退出自动回收零残留进程！

使用示例：
    from toolkit.node_sign_server import PersistentNodeWorker

    with PersistentNodeWorker("02_js_reverse/toolkit/webpack_loader_template.js") as worker:
        for page in range(1, 101):
            res = worker.call("signDemo", {"page": page, "ts": 1700000000})

运行内置性能基准与自测：
    .venv/Scripts/python.exe 02_js_reverse/toolkit/node_sign_server.py --self-test
"""

from __future__ import annotations

import argparse
import atexit
import collections
import json
import queue
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any

MODULE_ROOT = Path(__file__).resolve().parent.parent
if str(MODULE_ROOT) not in sys.path:
    sys.path.insert(0, str(MODULE_ROOT))

from toolkit.node_runner import (  # noqa: E402
    NodeRunner,
    NodeRunnerError,
    _build_env,
    _find_node_bin,
)

# 常驻 Node.js 端 NDJSON 工作循环（stdout 仅用于协议帧，业务 console.log 全部改道 stderr）
_WORKER_JS = r"""
const path = require("path");
const readline = require("readline");

// 保护 stdout 协议通道：把业务代码中的 console.log 等重定向到 stderr
const origStdoutWrite = process.stdout.write.bind(process.stdout);
function sendFrame(obj) {
  origStdoutWrite(JSON.stringify(obj) + "\n");
}
const redirectToStderr = (...args) => {
  const line = args.map((a) => (typeof a === "string" ? a : JSON.stringify(a))).join(" ");
  process.stderr.write("[js-log] " + line + "\n");
};
console.log = redirectToStderr;
console.info = redirectToStderr;
console.debug = redirectToStderr;
console.warn = redirectToStderr;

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

const targetPath = path.resolve(process.argv[1]);
let targetModule;
try {
  targetModule = require(targetPath);
} catch (err) {
  sendFrame({ ready: false, error: err && err.stack ? err.stack : String(err) });
  process.exit(1);
}

sendFrame({ ready: true, pid: process.pid });

const rl = readline.createInterface({
  input: process.stdin,
  crlfDelay: Infinity,
});

// 串行处理请求队列，保证并发/异步 Promise 响应不乱序
let chain = Promise.resolve();

rl.on("line", (line) => {
  const trimmed = line.trim();
  if (!trimmed) return;
  chain = chain.then(async () => {
    let req;
    try {
      req = JSON.parse(trimmed);
    } catch (err) {
      sendFrame({ id: null, ok: false, error: "Invalid JSON request: " + String(err) });
      return;
    }

    if (req.cmd === "__shutdown__") {
      sendFrame({ id: req.id, ok: true, result: "bye" });
      rl.close();
      process.exit(0);
    }

    const id = req.id;
    const funcName = req.func;
    const args = Array.isArray(req.args) ? req.args : [];
    try {
      const { fn, ctx } = resolveTarget(targetModule, funcName);
      if (typeof fn !== "function") {
        const keys =
          targetModule && typeof targetModule === "object"
            ? Object.keys(targetModule)
            : [typeof targetModule];
        throw new Error(
          `Function "${funcName}" not found in ${path.basename(targetPath)}. Available exports: ${JSON.stringify(keys)}`
        );
      }
      const result = await fn.apply(ctx, args);
      sendFrame({ id, ok: true, result });
    } catch (err) {
      sendFrame({
        id,
        ok: false,
        error: err && err.stack ? err.stack : String(err),
      });
    }
  });
});

rl.on("close", () => {
  chain.finally(() => process.exit(0));
});
"""


class PersistentNodeWorker:
    """
    持久常驻的 Node.js 签名管道执行器（线程安全、支持 async/Promise、崩溃自动重启）。

    推荐始终搭配 `with` 上下文管理器使用，确保退出时立刻回收 Node 子进程：
        with PersistentNodeWorker("sign.js") as worker:
            token = worker.call("sign", {"page": 1})
    """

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

        self._lock = threading.RLock()
        self._proc: subprocess.Popen[str] | None = None
        self._stdout_queue: queue.Queue[str | None] = queue.Queue()
        self._stderr_tail: collections.deque[str] = collections.deque(maxlen=40)
        self._req_id = 0
        self._closed = False
        atexit.register(self._safe_atexit_close)

    def _safe_atexit_close(self) -> None:
        try:
            self.close()
        except Exception:
            pass

    def is_alive(self) -> bool:
        """返回底层 Node 子进程是否仍在运行。"""
        return self._proc is not None and self._proc.poll() is None

    @property
    def pid(self) -> int | None:
        return self._proc.pid if self.is_alive() and self._proc is not None else None

    def _start_readers(self, proc: subprocess.Popen[str]) -> None:
        q = self._stdout_queue
        err_tail = self._stderr_tail

        def _read_stdout() -> None:
            assert proc.stdout is not None
            try:
                for line in proc.stdout:
                    q.put(line)
            finally:
                q.put(None)

        def _read_stderr() -> None:
            assert proc.stderr is not None
            try:
                for line in proc.stderr:
                    err_tail.append(line.rstrip())
            except Exception:
                pass

        threading.Thread(target=_read_stdout, name="node-worker-stdout", daemon=True).start()
        threading.Thread(target=_read_stderr, name="node-worker-stderr", daemon=True).start()

    def _terminate_proc(self) -> None:
        proc = self._proc
        self._proc = None
        if proc is None:
            return
        try:
            if proc.stdin and not proc.stdin.closed:
                proc.stdin.close()
        except Exception:
            pass
        if proc.poll() is None:
            try:
                proc.terminate()
                proc.wait(timeout=1.5)
            except Exception:
                try:
                    proc.kill()
                    proc.wait(timeout=1.5)
                except Exception:
                    pass
        for stream in (proc.stdout, proc.stderr):
            try:
                if stream and not stream.closed:
                    stream.close()
            except Exception:
                pass

    def start(self) -> PersistentNodeWorker:
        """启动常驻 Node 子进程并等待目标 JS 模块加载完成。"""
        with self._lock:
            if self.is_alive():
                return self
            self._closed = False
            self._stdout_queue = queue.Queue()
            self._stderr_tail.clear()

            proc = subprocess.Popen(
                [self.node_bin, "-e", _WORKER_JS, str(self.js_file)],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                encoding="utf-8",
                errors="replace",
                bufsize=1,
                cwd=str(self.cwd),
                env=_build_env(self.extra_env),
            )
            self._proc = proc
            self._start_readers(proc)

            try:
                ready_line = self._stdout_queue.get(timeout=self.timeout)
            except queue.Empty as exc:
                self._terminate_proc()
                raise NodeRunnerError(
                    f"启动持久 Node 进程超时（>{self.timeout}s）: {self.js_file.name}",
                    js_file=self.js_file,
                ) from exc

            if ready_line is None:
                stderr_msg = "\n".join(self._stderr_tail)
                self._terminate_proc()
                raise NodeRunnerError(
                    f"持久 Node 进程启动即退出 [{self.js_file.name}]:\n{stderr_msg[-600:]}",
                    js_file=self.js_file,
                    stderr=stderr_msg,
                )

            try:
                ready_data = json.loads(ready_line)
            except json.JSONDecodeError as exc:
                stderr_msg = "\n".join(self._stderr_tail)
                self._terminate_proc()
                raise NodeRunnerError(
                    f"持久 Node 启动握手协议异常 [{self.js_file.name}]: {ready_line[:200]}",
                    js_file=self.js_file,
                    stderr=stderr_msg,
                ) from exc

            if not ready_data.get("ready"):
                err_text = str(ready_data.get("error", "unknown startup error"))
                self._terminate_proc()
                raise NodeRunnerError(
                    f"加载 JS 模块失败 [{self.js_file.name}]:\n{err_text[-800:]}",
                    js_file=self.js_file,
                    stderr=err_text,
                )
            return self

    def call(self, func_name: str, *args: Any, timeout: float | None = None) -> Any:
        """
        向常驻 Node 进程发送一次函数调用请求（支持同步与 async 函数，支持点号对象路径）。
        若底层子进程曾意外崩溃，会自动拉起新进程重试一次！
        """
        effective_timeout = self.timeout if timeout is None else timeout
        with self._lock:
            if self._closed:
                raise NodeRunnerError(
                    "PersistentNodeWorker 已关闭，请重新调用 .start() 或新建上下文。",
                    js_file=self.js_file,
                    func_name=func_name,
                )

            last_exc: Exception | None = None
            for attempt in range(2):
                if not self.is_alive():
                    self.start()

                assert self._proc is not None and self._proc.stdin is not None
                self._req_id += 1
                req_id = self._req_id
                frame = json.dumps(
                    {"id": req_id, "func": func_name, "args": list(args)},
                    ensure_ascii=False,
                )

                try:
                    self._proc.stdin.write(frame + "\n")
                    self._proc.stdin.flush()
                except (BrokenPipeError, OSError) as exc:
                    self._terminate_proc()
                    last_exc = exc
                    if attempt == 0:
                        continue
                    raise NodeRunnerError(
                        f"写入持久 Node 管道失败 [{self.js_file.name}::{func_name}]: {exc}",
                        js_file=self.js_file,
                        func_name=func_name,
                    ) from exc

                try:
                    resp_line = self._stdout_queue.get(timeout=effective_timeout)
                except queue.Empty as exc:
                    self._terminate_proc()
                    raise NodeRunnerError(
                        f"持久 Node 调用超时（>{effective_timeout}s）: {self.js_file.name}::{func_name}",
                        js_file=self.js_file,
                        func_name=func_name,
                    ) from exc

                if resp_line is None:
                    stderr_msg = "\n".join(self._stderr_tail)
                    self._terminate_proc()
                    last_exc = NodeRunnerError(
                        f"持久 Node 进程在执行期间意外崩溃 [{self.js_file.name}::{func_name}]:\n{stderr_msg[-600:]}",
                        js_file=self.js_file,
                        func_name=func_name,
                        stderr=stderr_msg,
                    )
                    if attempt == 0:
                        continue
                    raise last_exc

                try:
                    resp = json.loads(resp_line)
                except json.JSONDecodeError as exc:
                    self._terminate_proc()
                    raise NodeRunnerError(
                        f"解析持久 Node 返回 JSON 失败: {exc} | 原始行: {resp_line[:200]}",
                        js_file=self.js_file,
                        func_name=func_name,
                    ) from exc

                if resp.get("id") != req_id:
                    self._terminate_proc()
                    raise NodeRunnerError(
                        f"NDJSON 请求/响应 ID 不匹配 (expect={req_id}, got={resp.get('id')})",
                        js_file=self.js_file,
                        func_name=func_name,
                    )

                if not resp.get("ok"):
                    err_text = str(resp.get("error", "unknown error"))
                    raise NodeRunnerError(
                        f"执行 JS 函数失败 [{self.js_file.name}::{func_name}]:\n{err_text[-800:]}",
                        js_file=self.js_file,
                        func_name=func_name,
                        stderr=err_text,
                    )
                return resp.get("result")

            raise NodeRunnerError(
                f"持久 Node 调用失败: {last_exc}",
                js_file=self.js_file,
                func_name=func_name,
            )

    def close(self) -> None:
        """优雅关闭常驻 Node 子进程，保证零残留 PID。"""
        with self._lock:
            self._closed = True
            proc = self._proc
            if proc is not None and proc.poll() is None and proc.stdin and not proc.stdin.closed:
                try:
                    self._req_id += 1
                    proc.stdin.write(
                        json.dumps({"id": self._req_id, "cmd": "__shutdown__"}) + "\n"
                    )
                    proc.stdin.flush()
                    proc.wait(timeout=1.0)
                except Exception:
                    pass
            self._terminate_proc()

    def __enter__(self) -> PersistentNodeWorker:
        return self.start()

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()


def run_self_test(iterations: int = 15) -> None:
    """对比单次 NodeRunner vs 持久管道 PersistentNodeWorker（输出一致 + 提速 + 崩溃自愈 + 零残留）。"""
    webpack_js = MODULE_ROOT / "toolkit" / "webpack_loader_template.js"
    payloads = [{"page": i + 1, "ts": 1700000000 + i} for i in range(iterations)]

    print("=" * 76)
    print(f"node_sign_server.py — PersistentNodeWorker 性能基准与自测 ({iterations} 次调用)")
    print("=" * 76)

    # 1. 基线：传统单次子进程 NodeRunner
    runner = NodeRunner(webpack_js)
    t0 = time.perf_counter()
    baseline_results = [runner.call("signDemo", p) for p in payloads]
    t_runner = time.perf_counter() - t0

    # 2. 持久管道：PersistentNodeWorker
    worker = PersistentNodeWorker(webpack_js)
    with worker:
        t1 = time.perf_counter()
        worker_results = [worker.call("signDemo", p) for p in payloads]
        t_worker = time.perf_counter() - t1

        # 3. 崩溃自动恢复验证：主动杀掉底层子进程，确认下次 call 自动拉起新进程成功
        old_pid = worker.pid
        assert old_pid is not None and worker._proc is not None
        worker._proc.kill()
        worker._proc.wait(timeout=2.0)
        recovered = worker.call("signDemo", payloads[0])
        new_pid = worker.pid
        assert recovered == baseline_results[0], "崩溃自愈后输出不一致！"
        assert new_pid is not None and new_pid != old_pid, "崩溃自愈未切换新子进程！"

    assert not worker.is_alive(), "with 块退出后 Node 子进程未回收！"
    assert worker_results == baseline_results, "PersistentNodeWorker 与 NodeRunner 输出不一致！"

    speedup = t_runner / max(t_worker, 1e-6)
    print(f"  [PASS] 输出一致性   : {iterations}/{iterations} 次调用与 NodeRunner 100% 逐字节一致")
    print(f"  [PASS] 传统 NodeRunner : {t_runner * 1000:7.1f} ms ({t_runner * 1000 / iterations:.2f} ms/次)")
    print(f"  [PASS] 持久管道 Worker : {t_worker * 1000:7.1f} ms ({t_worker * 1000 / iterations:.2f} ms/次) | 提速 {speedup:.1f}x")
    print(f"  [PASS] 崩溃自动恢复 : PID {old_pid} -> 自动拉起新 PID {new_pid} 并正常返回")
    print("  [PASS] 退出进程回收 : worker.is_alive() == False（零残留 Node 进程）")
    print("=" * 76)
    print("PersistentNodeWorker 全部自测通过！")


def main() -> None:
    parser = argparse.ArgumentParser(description="高性能持久 Node.js 签名管道执行器 (NDJSON)")
    parser.add_argument("--self-test", action="store_true", help="运行 15 次调用性能基准与崩溃自愈自测")
    parser.add_argument("--iterations", type=int, default=15, help="自测调用次数（默认 15）")
    args = parser.parse_args()

    if args.self_test:
        run_self_test(iterations=max(3, args.iterations))
        return

    parser.print_help()
    print("\n快速自测: python 02_js_reverse/toolkit/node_sign_server.py --self-test")


if __name__ == "__main__":
    main()
