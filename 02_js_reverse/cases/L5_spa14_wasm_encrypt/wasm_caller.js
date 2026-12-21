/**
 * L5 实战案例（spa14.scrape.center）：WebAssembly (.wasm) 黑盒直调脚本（Node.js 零依赖版）
 *
 * 目标站点：https://spa14.scrape.center/
 * 公开 WASM：https://spa14.scrape.center/js/Wasm.wasm（仅 232 字节）
 * 前端调用点（chunk-67143ceb.*.js -> onFetchData）：
 *   var n = (this.page - 1) * this.limit;
 *   var e = this.$wasm.asm.encrypt(n, parseInt(Math.round((new Date).getTime() / 1e3).toString()));
 *   this.$axios.get("/api/movie", { params: { limit: 10, offset: n, sign: e } });
 *
 * 核心逆向思维（降维打击）：
 *   不用手撕反编译后的 WAT 汇编！直接用 Node.js 原生 WebAssembly.instantiate() 加载 .wasm 文件，
 *   把它的导出函数 instance.exports.encrypt(offset, ts) 当成现成黑盒函数直接调用！
 *
 * 独立运行：
 *   node 02_js_reverse/cases/L5_spa14_wasm_encrypt/wasm_caller.js
 *   node 02_js_reverse/cases/L5_spa14_wasm_encrypt/wasm_caller.js --offset 0 --ts 1700000000 --json
 */

"use strict";

const fs = require("fs");
const os = require("os");
const path = require("path");

const WASM_URL = "https://spa14.scrape.center/js/Wasm.wasm";
const DEFAULT_CACHE_PATH = path.join(os.tmpdir(), "spa14_scrape_center_Wasm.wasm");

/**
 * 加载 Wasm.wasm 二进制：优先读指定路径/系统临时缓存，缺失时通过 Node 原生 fetch 拉取并缓存
 */
async function loadWasmBytes(customPath) {
  const targetPath = customPath || DEFAULT_CACHE_PATH;
  if (fs.existsSync(targetPath)) {
    const cached = fs.readFileSync(targetPath);
    if (cached.length >= 4 && cached.subarray(0, 4).toString("hex") === "0061736d") {
      return { bytes: cached, source: "local_cache" };
    }
  }

  const resp = await fetch(WASM_URL);
  if (!resp.ok) {
    throw new Error(`下载 Wasm.wasm 失败: HTTP ${resp.status}`);
  }
  const bytes = Buffer.from(await resp.arrayBuffer());
  if (bytes.length < 4 || bytes.subarray(0, 4).toString("hex") !== "0061736d") {
    throw new Error("下载内容不是有效的 WebAssembly 二进制（缺少 00 61 73 6d 魔数）");
  }

  try {
    fs.writeFileSync(targetPath, bytes);
  } catch (_) {
    // 写入缓存失败不影响内存直接实例化
  }
  return { bytes, source: "remote_fetch" };
}

/**
 * 实例化 Wasm.wasm 并调用导出函数 encrypt(offset, timestamp)
 */
async function computeWasmSign(offset = 0, timestamp = Math.round(Date.now() / 1000), wasmPath = null) {
  const { bytes, source } = await loadWasmBytes(wasmPath);
  const { instance } = await WebAssembly.instantiate(bytes, {
    env: {},
    wasi_snapshot_preview1: {},
  });

  const exportNames = Object.keys(instance.exports);
  if (typeof instance.exports.encrypt !== "function") {
    throw new Error(`WASM 未导出 encrypt 函数，当前导出项: ${exportNames.join(", ")}`);
  }

  const offInt = parseInt(String(offset), 10);
  const tsInt = parseInt(String(timestamp), 10);
  const sign = instance.exports.encrypt(offInt, tsInt);

  return {
    offset: offInt,
    timestamp: tsInt,
    sign: Number(sign),
    wasm_size: bytes.length,
    source,
    exports: exportNames,
  };
}

function parseCliArgs(argv) {
  const opts = { offset: 0, ts: Math.round(Date.now() / 1000), wasm: null, json: false };
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === "--json") {
      opts.json = true;
    } else if (arg === "--offset" && argv[i + 1] !== undefined) {
      opts.offset = parseInt(argv[++i], 10);
    } else if (arg === "--ts" && argv[i + 1] !== undefined) {
      opts.ts = parseInt(argv[++i], 10);
    } else if (arg === "--wasm" && argv[i + 1] !== undefined) {
      opts.wasm = argv[++i];
    }
  }
  return opts;
}

module.exports = { computeWasmSign, WASM_URL };

if (require.main === module) {
  const opts = parseCliArgs(process.argv.slice(2));
  computeWasmSign(opts.offset, opts.ts, opts.wasm)
    .then((res) => {
      if (opts.json) {
        process.stdout.write(JSON.stringify(res) + "\n");
      } else {
        console.log("[L5 spa14 WASM | Node.js] WebAssembly 黑盒直调验证成功");
        console.log(`  WASM 大小 : ${res.wasm_size} bytes (来源: ${res.source})`);
        console.log(`  导出函数  : ${res.exports.join(", ")}`);
        console.log(`  调用结果  : encrypt(offset=${res.offset}, ts=${res.timestamp}) -> sign=${res.sign}`);
      }
    })
    .catch((err) => {
      console.error(`[L5 spa14 WASM] 执行失败: ${err.message}`);
      process.exit(1);
    });
}
