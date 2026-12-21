/**
 * Drill 10 配套内联 WebAssembly 1.0 线性内存签名模块（static/wasm_drill.js）
 *
 * 【零 .wasm 二进制文件落地设计】
 *   直接用纯 JS 按标准 WebAssembly 1.0 二进制规范拼装极简 WASM 字节数组，
 *   调用浏览器原生 `WebAssembly.instantiate()` 运行在真实 WASM 引擎中！
 *
 * 【Chrome DevTools 实操目标】
 *   1. 在 Sources 面板打开本文件（`static/wasm_drill.js`），在 `computeDrill10WasmToken` 下断点；
 *   2. 点击页面「发起 Drill 10 WASM 内存签名请求」，在断点处观察：
 *      - `memBytes.slice(0, inputBytes.length)` -> 写入线性内存 `0x0000` 的原始 UTF-8 明文；
 *      - `wasmExports.mix_sign(0, inputBytes.length, 0x13572468)` -> 进入真实 `wasm://` 函数单步调试；
 *      - `memBytes.slice(256, 256 + inputBytes.length)` -> WASM 在 `0x0100` 写入的 `XOR 0x5A` 中间缓冲！
 */

(function (globalObj) {
  "use strict";

  // 无符号 LEB128 编码（用于 Section 长度、索引与无符号整数）
  function encodeU32(value) {
    const out = [];
    let v = value >>> 0;
    do {
      let byte = v & 0x7f;
      v >>>= 7;
      if (v !== 0) byte |= 0x80;
      out.push(byte);
    } while (v !== 0);
    return out;
  }

  // 有符号 LEB128 编码（用于 WASM i32.const 常量）
  function encodeS32(value) {
    const out = [];
    let v = value | 0;
    let more = true;
    while (more) {
      let byte = v & 0x7f;
      v >>= 7;
      if ((v === 0 && (byte & 0x40) === 0) || (v === -1 && (byte & 0x40) !== 0)) {
        more = false;
      } else {
        byte |= 0x80;
      }
      out.push(byte);
    }
    return out;
  }

  function encodeSection(sectionId, payload) {
    return [sectionId, ...encodeU32(payload.length), ...payload];
  }

  function encodeStr(str) {
    const bytes = Array.from(new TextEncoder().encode(str));
    return [...encodeU32(bytes.length), ...bytes];
  }

  /**
   * 构造符合 WebAssembly 1.0 规范的二进制模块：
   *   - 导出线性内存 `memory`（最小 1 页 = 64 KiB）
   *   - 导出函数 `mix_sign(ptr: i32, len: i32, seed: i32) -> i32`:
   *       acc = seed ^ 0x5A3C1E79
   *       for i in 0..len-1:
   *         b = mem[ptr + i]
   *         mem[256 + i] = b ^ 0x5A          // 便于在 DevTools 内存视图直接观察中间缓冲
   *         acc = (acc * 31) ^ (b + i * 17)  // 32 位环绕运算
   *       return acc
   */
  function buildDrill10WasmBytes() {
    // 1. Type Section (id=1): 1 个签名 (i32, i32, i32) -> (i32)
    const typeSec = encodeSection(1, [
      0x01, // count = 1
      0x60, // func type
      0x03, 0x7f, 0x7f, 0x7f, // 3 params: i32, i32, i32
      0x01, 0x7f, // 1 result: i32
    ]);

    // 2. Function Section (id=3): func 0 使用 type 0
    const funcSec = encodeSection(3, [0x01, 0x00]);

    // 3. Memory Section (id=5): 1 块线性内存，min = 1 page (64 KiB)
    const memSec = encodeSection(5, [0x01, 0x00, 0x01]);

    // 4. Export Section (id=7): 导出 "memory" (kind=2, idx=0) 与 "mix_sign" (kind=0, idx=0)
    const exportSec = encodeSection(7, [
      0x02,
      ...encodeStr("memory"), 0x02, 0x00,
      ...encodeStr("mix_sign"), 0x00, 0x00,
    ]);

    // 5. Code Section (id=10): func 0 函数体（参数 0=ptr, 1=len, 2=seed；局部变量 3=i, 4=acc, 5=b）
    const body = [
      0x01, 0x03, 0x7f, // 1 组局部变量：3 个 i32 (local 3=i, 4=acc, 5=b)

      // acc = seed ^ 0x5A3C1E79
      0x20, 0x02, // local.get 2 (seed)
      0x41, ...encodeS32(0x5a3c1e79), // i32.const 0x5A3C1E79
      0x73, // i32.xor
      0x21, 0x04, // local.set 4 (acc)

      // i = 0
      0x41, 0x00, // i32.const 0
      0x21, 0x03, // local.set 3 (i)

      // block $break (0x02 0x40) -> loop $continue (0x03 0x40)
      0x02, 0x40,
      0x03, 0x40,
      // if (i >= len) break
      0x20, 0x03, // local.get 3 (i)
      0x20, 0x01, // local.get 1 (len)
      0x4f, // i32.ge_u
      0x0d, 0x01, // br_if 1 ($break)

      // b = mem[ptr + i]
      0x20, 0x00, // local.get 0 (ptr)
      0x20, 0x03, // local.get 3 (i)
      0x6a, // i32.add
      0x2d, 0x00, 0x00, // i32.load8_u align=0 offset=0
      0x21, 0x05, // local.set 5 (b)

      // mem[256 + i] = b ^ 0x5A
      0x41, ...encodeS32(256), // i32.const 256
      0x20, 0x03, // local.get 3 (i)
      0x6a, // i32.add
      0x20, 0x05, // local.get 5 (b)
      0x41, ...encodeS32(0x5a), // i32.const 0x5A
      0x73, // i32.xor
      0x3a, 0x00, 0x00, // i32.store8 align=0 offset=0

      // acc = (acc * 31) ^ (b + i * 17)
      0x20, 0x04, // local.get 4 (acc)
      0x41, ...encodeS32(31), // i32.const 31
      0x6c, // i32.mul
      0x20, 0x05, // local.get 5 (b)
      0x20, 0x03, // local.get 3 (i)
      0x41, ...encodeS32(17), // i32.const 17
      0x6c, // i32.mul
      0x6a, // i32.add
      0x73, // i32.xor
      0x21, 0x04, // local.set 4 (acc)

      // i = i + 1
      0x20, 0x03, // local.get 3 (i)
      0x41, 0x01, // i32.const 1
      0x6a, // i32.add
      0x21, 0x03, // local.set 3 (i)

      0x0c, 0x00, // br 0 ($continue)
      0x0b, // end loop
      0x0b, // end block

      0x20, 0x04, // local.get 4 (acc)
      0x0b, // end func
    ];

    const codeSec = encodeSection(10, [0x01, ...encodeU32(body.length), ...body]);

    // Magic ("\0asm") + Version (1) + Sections
    return new Uint8Array([
      0x00, 0x61, 0x73, 0x6d,
      0x01, 0x00, 0x00, 0x00,
      ...typeSec,
      ...funcSec,
      ...memSec,
      ...exportSec,
      ...codeSec,
    ]);
  }

  let cachedInstancePromise = null;

  async function getWasmInstance() {
    if (!cachedInstancePromise) {
      const wasmBytes = buildDrill10WasmBytes();
      cachedInstancePromise = WebAssembly.instantiate(wasmBytes).then((res) => res.instance);
    }
    return cachedInstancePromise;
  }

  const WASM_SEED = 0x13572468;

  /**
   * 写入 WASM 线性内存 `0x0000`，调用导出函数 `mix_sign`，并拼装 `X-Wasm-Token`。
   */
  async function computeDrill10WasmToken(uid, ts) {
    const instance = await getWasmInstance();
    const { memory, mix_sign } = instance.exports;
    const raw = `wasm10|${uid}|${ts}|mem_salt`;
    const inputBytes = new TextEncoder().encode(raw);

    // 1. 胶水代码把 UTF-8 字符串写入线性内存 [0..len)
    const memView = new Uint8Array(memory.buffer);
    memView.set(inputBytes, 0);

    // 2. 调用真实 WebAssembly 函数计算 32 位混合哈希，并在 0x0100 写入 XOR 0x5A 缓冲
    const mixU32 = mix_sign(0, inputBytes.length, WASM_SEED) >>> 0;
    const mixHex = mixU32.toString(16).padStart(8, "0");
    const scratchPreviewHex = Array.from(memView.slice(256, 256 + Math.min(8, inputBytes.length)))
      .map((b) => b.toString(16).padStart(2, "0"))
      .join(" ");

    // 3. 联动 PlaygroundCore.sha256Hex 生成最终 X-Wasm-Token
    const core = globalObj.PlaygroundCore;
    const suffix = core.sha256Hex(`wasm10|${uid}|${ts}|${mixHex}`).slice(0, 24);
    return {
      token: `${mixHex}_${suffix}`,
      mixHex,
      inputLen: inputBytes.length,
      scratchPreviewHex,
    };
  }

  async function runDrill10(uid) {
    const outEl = document.getElementById("outDrill10");
    const ts = String(Math.floor(Date.now() / 1000));
    const info = await computeDrill10WasmToken(uid, ts);
    const resp = await fetch(
      `/api/drill10/wasm-sign?uid=${encodeURIComponent(uid)}&ts=${encodeURIComponent(ts)}`,
      { headers: { "X-Wasm-Token": info.token } }
    );
    const data = await resp.json();
    outEl.textContent =
      `HTTP ${resp.status} (Inline WebAssembly 1.0 Linear Memory)\n` +
      `WASM mix_sign(0, ${info.inputLen}, 0x13572468) = 0x${info.mixHex}\n` +
      `Linear Memory [0x0100..0x0107] (XOR 0x5A) = ${info.scratchPreviewHex}\n` +
      `X-Wasm-Token = ${info.token}\n\n` +
      JSON.stringify(data, null, 2);
  }

  globalObj.PlaygroundWasm = {
    buildDrill10WasmBytes,
    computeDrill10WasmToken,
    runDrill10,
  };

  if (typeof document !== "undefined") {
    document.addEventListener("DOMContentLoaded", () => {
      const b10 = document.getElementById("btnDrill10");
      if (b10) {
        b10.addEventListener("click", () => {
          const uid = (document.getElementById("d10Uid").value || "wasm_u01").trim();
          runDrill10(uid);
        });
      }
    });
  }
})(typeof window !== "undefined" ? window : globalThis);
