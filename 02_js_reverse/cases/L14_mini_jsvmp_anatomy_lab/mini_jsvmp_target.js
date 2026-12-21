/**
 * L14 实战案例：Mini-JSVMP（JavaScript 虚拟机保护）目标脚本
 *
 * 对应课程第 32–33 讲：
 *   为什么有些网站的加密 JS 里找不到一行可读的逻辑，只有：
 *     1. 一大串看不懂的整数数组（字节码 BYTECODE）
 *     2. 一个常量池（CONST_POOL）
 *     3. 一个巨大的 `while (pc < code.length) { switch (op) { ... } }` 解释器循环？
 *   这就是 **JSVMP（JS Virtual Machine Protection）** —— 它把原本 5 行签名代码编译成了
 *   自定义的虚拟机指令集，运行在自建的栈式解释器里！
 *
 * 本文件刻意不写任何“算法剧透注释”，模拟你在 F12 里看到的黑盒字节码；
 * 请运行同目录 `opcode_tracer.js` 体验【插桩打日志法】如何 30 秒看穿里面的真实公式！
 *
 * 独立运行：
 *   node 02_js_reverse/cases/L14_mini_jsvmp_anatomy_lab/mini_jsvmp_target.js
 */

"use strict";

const crypto = require("crypto");

// 常量池（真实 JSVMP 常会把字符串再做一层 Base64/异或加密）
const CONST_POOL = [
  "vmp_v1:",
  "|",
  "|JSVMP_KEY_2026",
  0,
  16,
  32,
  0x5a,
  "vm1.",
  ".",
];

// 编译后的字节码序列（操作码 + 立即数混合流）
// 看到这串数字先别慌！你根本不需要手工逐条反编译，用插桩日志看数据流就行！
const BYTECODE = [
  1, 0,       // op 1, idx 0
  2, 0,       // op 2, arg 0
  3,          // op 3
  1, 1,
  3,
  2, 1,
  3,
  1, 1,
  3,
  2, 2,
  3,
  1, 2,
  3,
  4,          // op 4 (摘要)
  8,          // op 8 (DUP 栈顶复制一份，方便切片两段)
  1, 3,
  1, 4,
  5,          // op 5 (SLICE 第 1 段)
  10,         // op 10 (SWAP 交换栈顶两项)
  1, 4,
  1, 5,
  5,          // op 5 (SLICE 第 2 段)
  1, 6,
  6,          // op 6 (XOR_HEX 字节异或)
  7,          // op 7 (TO_UPPER)
  10,         // op 10 (SWAP -> [part2, part1])
  1, 7,       // "vm1."
  10,         // [part2, "vm1.", part1]
  3,          // [part2, "vm1." + part1]
  1, 8,       // "."
  3,          // [part2, "vm1." + part1 + "."]
  10,         // ["vm1." + part1 + ".", part2]
  3,          // ["vm1." + part1 + "." + part2]
  9,          // op 9 (HALT_RET)
];

function xorHexBytes(hexStr, maskByte) {
  const buf = Buffer.from(String(hexStr), "hex");
  for (let i = 0; i < buf.length; i++) {
    buf[i] ^= maskByte & 0xff;
  }
  return buf.toString("hex");
}

/**
 * 栈式 JSVMP 解释器分发循环（while + switch）
 * @param {number[]} code 字节码数组
 * @param {any[]} pool 常量池
 * @param {any[]} args 外部入参 [path, page, ts]
 * @param {Function|null} traceHook 可选插桩观察钩子（模拟 DevTools Logpoint！）
 */
function runVm(code, pool, args, traceHook = null) {
  const stack = [];
  let pc = 0;
  let step = 0;

  while (pc < code.length) {
    const startPc = pc;
    const op = code[pc++];
    let operand = null;

    switch (op) {
      case 1: { // PUSH_CONST
        operand = code[pc++];
        stack.push(pool[operand]);
        break;
      }
      case 2: { // LOAD_ARG
        operand = code[pc++];
        stack.push(String(args[operand]));
        break;
      }
      case 3: { // CONCAT
        const right = stack.pop();
        const left = stack.pop();
        stack.push(String(left) + String(right));
        break;
      }
      case 4: { // SHA256_HEX
        const msg = stack.pop();
        stack.push(crypto.createHash("sha256").update(String(msg), "utf8").digest("hex"));
        break;
      }
      case 5: { // SLICE
        const end = stack.pop();
        const start = stack.pop();
        const str = stack.pop();
        stack.push(String(str).slice(Number(start), Number(end)));
        break;
      }
      case 6: { // XOR_HEX
        const mask = stack.pop();
        const hexStr = stack.pop();
        stack.push(xorHexBytes(hexStr, Number(mask)));
        break;
      }
      case 7: { // TO_UPPER
        stack.push(String(stack.pop()).toUpperCase());
        break;
      }
      case 8: { // DUP
        stack.push(stack[stack.length - 1]);
        break;
      }
      case 10: { // SWAP
        const top = stack.pop();
        const prev = stack.pop();
        stack.push(top, prev);
        break;
      }
      case 9: { // HALT_RET
        const finalVal = stack.pop();
        if (typeof traceHook === "function") {
          traceHook({ step: ++step, pc: startPc, op, operand, top: finalVal, depth: stack.length });
        }
        return finalVal;
      }
      default:
        throw new Error(`未知虚拟机指令 op=${op} at pc=${startPc}`);
    }

    if (typeof traceHook === "function") {
      traceHook({
        step: ++step,
        pc: startPc,
        op,
        operand,
        top: stack[stack.length - 1],
        depth: stack.length,
      });
    }
  }
  return stack.pop();
}

function signWithJsvmp(apiPath, page, ts) {
  return runVm(BYTECODE, CONST_POOL, [apiPath, page, ts], null);
}

module.exports = {
  signWithJsvmp,
  _internals: { runVm, BYTECODE, CONST_POOL },
};

if (require.main === module) {
  const token = signWithJsvmp("/api/v3/report", 1, 1700000000);
  console.log("[L14 Mini-JSVMP 黑盒目标 | Node.js] 虚拟机解释执行完成");
  console.log(`  字节码长度 : ${BYTECODE.length} 个整数 | 常量池: ${CONST_POOL.length} 项`);
  console.log(`  输入参数   : ("/api/v3/report", 1, 1700000000)`);
  console.log(`  黑盒输出   : ${token}`);
}
