/**
 * L14 实战案例：JSVMP 指令插桩日志还原器（Instrumentation Tracer）
 *
 * 核心逆向思维（第 32–33 讲实战精华）：
 *   面对 JSVMP，不要傻傻地逐条翻译几百个 opcode！
 *   在真实浏览器里，你只需在 `while (pc < code.length) { switch (op) ... }` 末尾
 *   打一个【日志点 Logpoint】（或在 Local Overrides 里加一行插桩日志），
 *   盯着「栈顶出现过的关键字符串变化」，30 秒就能把隐藏的完整加密公式直接看出来！
 *
 * 独立运行：
 *   node 02_js_reverse/cases/L14_mini_jsvmp_anatomy_lab/opcode_tracer.js
 */

"use strict";

const { _internals } = require("./mini_jsvmp_target");

const OP_LABELS = {
  1: "PUSH_CONST",
  2: "LOAD_ARG",
  3: "CONCAT",
  4: "SHA256_HEX",
  5: "SLICE",
  6: "XOR_HEX",
  7: "TO_UPPER",
  8: "DUP",
  9: "HALT_RET",
  10: "SWAP",
};

/**
 * 给虚拟机分发器挂上只读插桩钩子，提取“数据流里程碑”还原隐藏公式
 */
function traceJsvmpExecution(apiPath, page, ts) {
  const rawSteps = [];
  const token = _internals.runVm(_internals.BYTECODE, _internals.CONST_POOL, [apiPath, page, ts], (ev) => {
    rawSteps.push({
      step: ev.step,
      pc: ev.pc,
      op: ev.op,
      op_name: OP_LABELS[ev.op] || `OP_${ev.op}`,
      operand: ev.operand,
      top: ev.top,
      depth: ev.depth,
    });
  });

  // 从执行轨迹中提炼最关键的 6 个“数据流拐点”（像在海量日志里筛选核心明文/密文）
  const milestones = [];
  for (let i = 0; i < rawSteps.length; i++) {
    const cur = rawSteps[i];
    const next = rawSteps[i + 1];
    if (next && next.op === 4) {
      milestones.push({
        stage: "1. 哈希前明文拼接完成",
        step: cur.step,
        op_name: cur.op_name,
        value: String(cur.top),
      });
    } else if (cur.op === 4) {
      milestones.push({
        stage: "2. SHA-256 摘要输出",
        step: cur.step,
        op_name: cur.op_name,
        value: String(cur.top),
      });
    } else if (cur.op === 5) {
      milestones.push({
        stage: milestones.some((m) => m.op_name === "SLICE")
          ? "4. 截取后段 slice(16, 32)"
          : "3. 截取前段 slice(0, 16)",
        step: cur.step,
        op_name: cur.op_name,
        value: String(cur.top),
      });
    } else if (cur.op === 6) {
      milestones.push({
        stage: "5. 字节异或 XOR(0x5a)",
        step: cur.step,
        op_name: cur.op_name,
        value: String(cur.top),
      });
    } else if (cur.op === 9) {
      milestones.push({
        stage: "6. 最终组装返回",
        step: cur.step,
        op_name: cur.op_name,
        value: String(cur.top),
      });
    }
  }

  return {
    token,
    total_steps: rawSteps.length,
    milestones,
  };
}

module.exports = { traceJsvmpExecution };

if (require.main === module) {
  const trace = traceJsvmpExecution("/api/v3/report", 1, 1700000000);
  console.log(`[L14 JSVMP 插桩日志分析 | Node.js] 共执行 ${trace.total_steps} 条指令，提炼 6 个核心数据流里程碑:`);
  for (const m of trace.milestones) {
    console.log(`  [step ${String(m.step).padStart(2, "0")} | ${m.op_name.padEnd(10)}] ${m.stage}: ${m.value}`);
  }
}
