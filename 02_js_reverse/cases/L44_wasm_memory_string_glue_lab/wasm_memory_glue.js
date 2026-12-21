/**
 * ============================================================================
 * L44 实战核心：WebAssembly.Memory 线性内存字符串传递与指针/长度胶水实战
 * ============================================================================
 *
 * 【为什么第 22 讲大型 WASM（如荔枝网）看起来那么难？】
 *   WebAssembly 原生只有 4 种数字类型（i32 / i64 / f32 / f64），它【根本没有字符串类型】！
 *   所以任何 WASM 加密函数接收 JS 字符串时，必须走这套固定的“胶水三步曲”：
 *     1. JS 用 TextEncoder 把字符串编码成 UTF-8 字节数组，写入 `instance.exports.memory.buffer` 的 ptr 偏移处；
 *     2. JS 调用 WASM 导出函数 `mix_bytes(ptr, len, key)`（只传整数指针和字节长度！）；
 *     3. WASM 直接在 64KB 线性内存里原地变换字节并返回 32 位滚动校验和，JS 再从 `memory.buffer` 读回结果！
 *
 * 【零外部编译器、零二进制 .wasm 文件污染仓库】
 *   下方用标准 WASM 1.0 二进制规范（Magic `\x00asm\x01\x00\x00\x00` + Type/Func/Memory/Export/Code 段）
 *   直接在内存中构造出合法可执行的 ~110 字节 WASM 模块并交给 V8 `WebAssembly.instantiate()` 原生执行！
 *
 * 直接运行自测：
 *   node 02_js_reverse/cases/L44_wasm_memory_string_glue_lab/wasm_memory_glue.js
 */

"use strict";

function uleb128(value) {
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

function sleb128(value) {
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

function encodeSection(sectionId, payloadBytes) {
  return [sectionId, ...uleb128(payloadBytes.length), ...payloadBytes];
}

function encodeName(str) {
  const bytes = Array.from(Buffer.from(str, "utf8"));
  return [...uleb128(bytes.length), ...bytes];
}

/**
 * 按 WebAssembly 1.0 二进制规范构造可执行模块：
 *   - export "memory"    : 1 页 (64KB) 线性内存
 *   - export "mix_bytes" : (ptr: i32, len: i32, key: i32) -> i32
 *     对 mem[ptr .. ptr+len-1] 原地执行：
 *       mixed = mem[ptr + i] ^ ((key + i * 7) & 0xff)
 *       mem[ptr + i] = mixed
 *       acc = imul(acc ^ mixed, 0x01000193)   // FNV-1a 32位滚动校验和 (初值 0x811c9dc5)
 */
function buildWasmBinary() {
  // 1) Type Section (id=1): 1个签名 (i32, i32, i32) -> (i32)
  const typeSec = encodeSection(1, [
    0x01, // 1 type
    0x60, // func
    0x03, 0x7f, 0x7f, 0x7f, // params: i32, i32, i32
    0x01, 0x7f, // results: i32
  ]);

  // 2) Function Section (id=3): 函数 0 使用类型 0
  const funcSec = encodeSection(3, [0x01, 0x00]);

  // 3) Memory Section (id=5): 1 块线性内存，最小 1 页（64KB）
  const memSec = encodeSection(5, [0x01, 0x00, 0x01]);

  // 4) Export Section (id=7): 导出 "memory" (mem 0) 与 "mix_bytes" (func 0)
  const exportSec = encodeSection(7, [
    0x02,
    ...encodeName("memory"), 0x02, 0x00,
    ...encodeName("mix_bytes"), 0x00, 0x00,
  ]);

  // 5) Code Section (id=10): 函数 0 的局部变量声明与指令字节码
  // 参数 locals: 0=ptr, 1=len, 2=key；额外局部变量: 3=i, 4=acc, 5=mixed（3个 i32）
  const fnBody = [
    0x01, 0x03, 0x7f, // 1 group of 3 i32 locals (indices 3, 4, 5)

    // acc = 0x811c9dc5 (有符号 i32 = -2128831035)
    0x41, ...sleb128(-2128831035),
    0x21, 0x04, // local.set 4 (acc)

    // i = 0
    0x41, 0x00,
    0x21, 0x03, // local.set 3 (i)

    0x02, 0x40, // block $exit
      0x03, 0x40, // loop $loop
        // if (i >= len) break $exit
        0x20, 0x03, // local.get 3 (i)
        0x20, 0x01, // local.get 1 (len)
        0x4f,       // i32.ge_u
        0x0d, 0x01, // br_if 1 ($exit)

        // 先压入目标地址 ptr + i（供后续 i32.store8 使用）
        0x20, 0x00, // local.get 0 (ptr)
        0x20, 0x03, // local.get 3 (i)
        0x6a,       // i32.add

        // 读取原始字节 mem[ptr + i]
        0x20, 0x00, // local.get 0 (ptr)
        0x20, 0x03, // local.get 3 (i)
        0x6a,       // i32.add
        0x2d, 0x00, 0x00, // i32.load8_u align=0 offset=0

        // 计算异或掩码 (key + i * 7) & 0xff
        0x20, 0x02, // local.get 2 (key)
        0x20, 0x03, // local.get 3 (i)
        0x41, 0x07, // i32.const 7
        0x6c,       // i32.mul
        0x6a,       // i32.add
        0x41, ...sleb128(0xff), // i32.const 255
        0x71,       // i32.and

        // mixed = origByte ^ mask；同时保留栈顶值并存进 local 5
        0x73,       // i32.xor
        0x22, 0x05, // local.tee 5 (mixed)

        // 原地写回线性内存 mem[ptr + i] = mixed
        0x3a, 0x00, 0x00, // i32.store8 align=0 offset=0

        // 更新 FNV-1a 32位滚动校验和: acc = (acc ^ mixed) * 16777619
        0x20, 0x04, // local.get 4 (acc)
        0x20, 0x05, // local.get 5 (mixed)
        0x73,       // i32.xor
        0x41, ...sleb128(0x01000193), // i32.const 16777619
        0x6c,       // i32.mul
        0x21, 0x04, // local.set 4 (acc)

        // i = i + 1
        0x20, 0x03, // local.get 3 (i)
        0x41, 0x01, // i32.const 1
        0x6a,       // i32.add
        0x21, 0x03, // local.set 3 (i)

        0x0c, 0x00, // br 0 ($loop)
      0x0b, // end loop
    0x0b, // end block

    0x20, 0x04, // local.get 4 (return acc)
    0x0b, // end func
  ];

  const codeSec = encodeSection(10, [0x01, ...uleb128(fnBody.length), ...fnBody]);

  return new Uint8Array([
    0x00, 0x61, 0x73, 0x6d, // Magic: \0asm
    0x01, 0x00, 0x00, 0x00, // Version: 1
    ...typeSec,
    ...funcSec,
    ...memSec,
    ...exportSec,
    ...codeSec,
  ]);
}

const WASM_BYTES = buildWasmBinary();
let cachedInstancePromise = null;

function getWasmInstance() {
  if (!cachedInstancePromise) {
    cachedInstancePromise = WebAssembly.instantiate(WASM_BYTES).then((r) => r.instance);
  }
  return cachedInstancePromise;
}

/**
 * 标准 JS <-> WASM 线性内存字符串胶水调用：
 *   1. UTF-8 编码写入 memory.buffer[ptr .. ptr+len]
 *   2. 调用 WASM mix_bytes(ptr, len, key)
 *   3. 从 memory.buffer 读回变换后字节 + 无符号 32 位校验和
 */
async function signWithWasmMemory(inputStr, key = 0x5a, ptr = 1024) {
  const instance = await getWasmInstance();
  const { memory, mix_bytes } = instance.exports;

  const encoded = new TextEncoder().encode(String(inputStr));
  const memView = new Uint8Array(memory.buffer);
  memView.set(encoded, ptr);

  const rawAcc = mix_bytes(ptr, encoded.length, Number(key) | 0);
  const checksum = rawAcc >>> 0; // 必须转无符号 32 位整数！

  const outBytes = new Uint8Array(memory.buffer.slice(ptr, ptr + encoded.length));
  const transformedHex = Buffer.from(outBytes).toString("hex");

  return {
    ptr,
    byte_len: encoded.length,
    wasm_size_bytes: WASM_BYTES.length,
    transformed_hex: transformedHex,
    checksum,
    checksum_hex: checksum.toString(16).padStart(8, "0"),
  };
}

module.exports = {
  WASM_BYTES,
  signWithWasmMemory,
};

if (require.main === module) {
  (async () => {
    const res = await signWithWasmMemory("page=1&kw=荔枝WASM内存胶水", 0x5a);
    console.log("[L44 wasm_memory_glue.js] 原生 WebAssembly.Memory 线性内存字符串胶水自测 PASS");
    console.log(
      `  WASM体积=${res.wasm_size_bytes}B | ptr=${res.ptr} | utf8字节长=${res.byte_len}B | checksum=0x${res.checksum_hex}`
    );
    console.log(`  内存读回 Hex : ${res.transformed_hex}`);
  })().catch((err) => {
    console.error(err);
    process.exit(1);
  });
}
