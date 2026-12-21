/**
 * L18 实战案例：零依赖本地 Node.js HTTP 签名微服务（sign_http_service.js）
 *
 * 对应课程第 07 讲「Node/Express 本地签名服务」工程化思路（本例用 Node 原生 `http` 零额外依赖实现）：
 *   - `GET  /health`   -> 健康检查 `{"ok": true}`
 *   - `POST /sign`     -> 接收 `{"page": 1, "ts": ..., "nonce": ...}`，毫秒级返回签名 JSON
 *   - `POST /shutdown` -> 优雅关闭服务，防止残留僵尸子进程！
 *
 * 运行模式：
 *   1) 直接独立运行（默认跑自测并立即退出，绝不卡死终端）：
 *      node 02_js_reverse/cases/L18_high_concurrency_sign_pool_lab/sign_http_service.js
 *   2) 常驻微服务模式（供 Python 并发爬虫连接，绑定空闲端口后向 stdout 打印 READY:<port>）：
 *      node 02_js_reverse/cases/L18_high_concurrency_sign_pool_lab/sign_http_service.js --serve --port 0
 */

"use strict";

const http = require("http");
const { signRequest } = require("./sign_logic");

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      try {
        const raw = Buffer.concat(chunks).toString("utf8");
        resolve(raw ? JSON.parse(raw) : {});
      } catch (err) {
        reject(err);
      }
    });
    req.on("error", reject);
  });
}

function sendJson(res, status, obj) {
  const payload = Buffer.from(JSON.stringify(obj), "utf8");
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Content-Length": String(payload.length),
  });
  res.end(payload);
}

function createSignServer() {
  const server = http.createServer(async (req, res) => {
    try {
      if (req.method === "GET" && req.url === "/health") {
        return sendJson(res, 200, { ok: true, pid: process.pid });
      }
      if (req.method === "POST" && req.url === "/sign") {
        const body = await readJsonBody(req);
        const signed = signRequest(body.page, body.ts, body.nonce);
        return sendJson(res, 200, signed);
      }
      if (req.method === "POST" && req.url === "/shutdown") {
        sendJson(res, 200, { ok: true, closing: true });
        setImmediate(() => server.close(() => process.exit(0)));
        return;
      }
      return sendJson(res, 404, { error: "not_found" });
    } catch (err) {
      return sendJson(res, 400, { error: String(err.message || err) });
    }
  });
  return server;
}

async function runSelfTest() {
  const server = createSignServer();
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address();
  const baseUrl = `http://127.0.0.1:${port}`;
  try {
    const health = await fetch(`${baseUrl}/health`).then((r) => r.json());
    const signed = await fetch(`${baseUrl}/sign`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ page: 3, ts: 1700000000, nonce: "selfcheck01" }),
    }).then((r) => r.json());

    if (!health.ok || !signed.sign) {
      throw new Error("本地 HTTP 签名服务自测返回异常");
    }
    console.log("[L18 本地Node签名微服务 | Node.js] 自测 PASS（启动 -> /health -> /sign -> 优雅退出）");
    console.log(`  临时端口 : 127.0.0.1:${port} | /health ok=${health.ok}`);
    console.log(`  签名响应 : page=${signed.page} -> sign=${signed.sign.slice(0, 42)}...`);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
}

function startServeMode(portArg) {
  const server = createSignServer();
  const listenPort = Number.isFinite(portArg) ? portArg : 0;

  // 若父进程意外退出导致 stdin 管道关闭，自动优雅退出以防僵尸进程
  process.stdin.resume();
  process.stdin.on("end", () => {
    server.close(() => process.exit(0));
  });
  process.on("SIGTERM", () => server.close(() => process.exit(0)));
  process.on("SIGINT", () => server.close(() => process.exit(0)));

  server.listen(listenPort, "127.0.0.1", () => {
    const actualPort = server.address().port;
    process.stdout.write(`READY:${actualPort}\n`);
  });
}

module.exports = { createSignServer };

if (require.main === module) {
  const args = process.argv.slice(2);
  if (args.includes("--serve")) {
    const portIdx = args.indexOf("--port");
    const portVal = portIdx !== -1 ? parseInt(args[portIdx + 1], 10) : 0;
    startServeMode(portVal);
  } else {
    runSelfTest().catch((err) => {
      console.error(`[L18 sign_http_service] 自测失败: ${err.message}`);
      process.exit(1);
    });
  }
}
