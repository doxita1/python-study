/**
 * ============================================================================
 * 模块化 7-Pass Babel AST 反混淆工作台（ast_workbench.js）
 * ============================================================================
 *
 * 【设计亮点】
 *   1. 内置 7 个高内聚、可自由开关的静态反混淆 Pass，每个 Pass 之间执行
 *      `generate -> reparse`，彻底避免 Babel scope/binding 缓存失效坑；
 *   2. 纯静态编译原理还原（绝不执行待分析的混淆源码），可直接接入回归质检流水线；
 *   3. 支持 CLI（`--in` / `--out` / `--passes` / `--json` / `--self-test`）与
 *      `require("./ast_workbench")` 函数式调用！
 *
 * 【7 大可组合 Pass】
 *   1. hex-unicode  : 还原 `\x..`/`\u....` 字符串字面量与 `0x..` 进制数字
 *   2. string-array : 内联不可变顶层/局部字符串数组下标查找（`_arr[2] -> "salt"`）并清理死数组
 *   3. const-fold   : 常量折叠（`"a"+"b"`, `1+2*3`, `![] -> false`, `!![] -> true`, `void 0 -> undefined`）
 *   4. member-dot   : 属性下标转点号写法（`obj["split"] -> obj.split`）
 *   5. dead-branch  : 剔除恒真/恒假 `if` 与三元死分支（`if (false) ...`, `false ? a : b`）
 *   6. ctrl-flow    : 展开标准 `while (true) { switch (order[idx++]) { ... } break; }` 控制流平坦化
 *   7. seq-split    : 拆分 `ExpressionStatement` / `ReturnStatement` 中的逗号表达式链
 *
 * 【用法示例】
 *   node 02_js_reverse/toolkit/ast_workbench.js --self-test
 *   node 02_js_reverse/toolkit/ast_workbench.js --in raw.js --out clean.js --passes all
 *   node 02_js_reverse/toolkit/ast_workbench.js --in raw.js --out clean.js --passes hex-unicode,const-fold,member-dot --json
 */

"use strict";

const fs = require("fs");
const os = require("os");
const path = require("path");
const vm = require("vm");
const parser = require("@babel/parser");
const traverse = require("@babel/traverse").default;
const generate = require("@babel/generator").default;
const t = require("@babel/types");

const IDENTIFIER_RE = /^[A-Za-z_$][A-Za-z0-9_$]*$/;

// 推荐默认流水线顺序：先去转义 -> 还原字符串数组 -> 常量折叠 -> 点号化 -> 清死分支 -> 展平坦化 -> 拆逗号表达式
const ALL_PASSES = [
  "hex-unicode",
  "string-array",
  "const-fold",
  "member-dot",
  "dead-branch",
  "ctrl-flow",
  "seq-split",
];

function parseJs(code) {
  return parser.parse(code, {
    sourceType: "unambiguous",
    allowReturnOutsideFunction: true,
  });
}

function generateJs(ast) {
  return generate(ast, {
    comments: true,
    compact: false,
    jsescOption: { minimal: true },
  }).code;
}

function countAstNodes(ast) {
  let count = 0;
  traverse(ast, {
    enter() {
      count += 1;
    },
  });
  return count;
}

function countLines(text) {
  if (!text) return 0;
  return text.split(/\r?\n/).length;
}

// ---------------------------------------------------------------------------
// Pass 1: hex-unicode
// ---------------------------------------------------------------------------
function passHexUnicode(ast) {
  let hits = 0;
  traverse(ast, {
    StringLiteral(nodePath) {
      const { node } = nodePath;
      if (node.extra && typeof node.extra.raw === "string") {
        if (/\\x[0-9a-fA-F]{2}|\\u[0-9a-fA-F]{4}|\\u\{[0-9a-fA-F]+\}/.test(node.extra.raw)) {
          delete node.extra;
          hits += 1;
        }
      }
    },
    NumericLiteral(nodePath) {
      const { node } = nodePath;
      if (node.extra && typeof node.extra.raw === "string" && String(node.value) !== node.extra.raw) {
        delete node.extra;
        hits += 1;
      }
    },
  });
  return hits;
}

// ---------------------------------------------------------------------------
// Pass 2: string-array
// ---------------------------------------------------------------------------
function passStringArray(ast) {
  let hits = 0;
  const candidateBindings = [];

  traverse(ast, {
    VariableDeclarator(nodePath) {
      const { id, init } = nodePath.node;
      if (!t.isIdentifier(id) || !t.isArrayExpression(init)) return;
      if (init.elements.length === 0) return;
      if (!init.elements.every((el) => t.isStringLiteral(el))) return;

      const binding = nodePath.scope.getBinding(id.name);
      if (!binding || !binding.constant) return;

      // 确认没有任何元素写操作或数组原地变异方法调用
      const mutatingMethods = new Set(["push", "pop", "shift", "unshift", "splice", "reverse", "sort", "fill"]);
      for (const refPath of binding.referencePaths) {
        const parent = refPath.parentPath;
        if (!parent) return;
        if (parent.isMemberExpression() && parent.node.object === refPath.node) {
          const grand = parent.parentPath;
          if (grand && grand.isAssignmentExpression() && grand.node.left === parent.node) return;
          if (grand && grand.isUpdateExpression()) return;
          if (grand && grand.isUnaryExpression() && grand.node.operator === "delete") return;
          if (!parent.node.computed && t.isIdentifier(parent.node.property) && mutatingMethods.has(parent.node.property.name)) {
            return;
          }
          if (parent.node.computed && t.isStringLiteral(parent.node.property) && mutatingMethods.has(parent.node.property.value)) {
            return;
          }
        }
      }

      const values = init.elements.map((el) => el.value);
      candidateBindings.push({ declaratorPath: nodePath, binding, values });
    },
  });

  for (const { declaratorPath, binding, values } of candidateBindings) {
    let remainingRefs = 0;
    for (const refPath of binding.referencePaths) {
      const parent = refPath.parentPath;
      if (parent && parent.isMemberExpression() && parent.node.object === refPath.node && parent.node.computed) {
        const idxEval = parent.get("property").evaluate();
        if (
          idxEval.confident &&
          typeof idxEval.value === "number" &&
          Number.isInteger(idxEval.value) &&
          idxEval.value >= 0 &&
          idxEval.value < values.length
        ) {
          parent.replaceWith(t.stringLiteral(values[idxEval.value]));
          hits += 1;
          continue;
        }
      }
      remainingRefs += 1;
    }

    if (remainingRefs === 0 && !declaratorPath.removed) {
      declaratorPath.remove();
      hits += 1;
    }
  }

  return hits;
}

// ---------------------------------------------------------------------------
// Pass 3: const-fold
// ---------------------------------------------------------------------------
function passConstFold(ast) {
  let hits = 0;

  traverse(ast, {
    UnaryExpression(nodePath) {
      const { node } = nodePath;
      // void 0 / void "x" -> undefined
      if (node.operator === "void" && (t.isNumericLiteral(node.argument) || t.isStringLiteral(node.argument) || t.isBooleanLiteral(node.argument))) {
        nodePath.replaceWith(t.identifier("undefined"));
        hits += 1;
        return;
      }
      // 跳过带副作用运算符及已是最简形式的负数/正数字面量（避免 -1 无限递归）
      if (["delete", "throw", "typeof", "void"].includes(node.operator)) return;
      if ((node.operator === "-" || node.operator === "+") && t.isNumericLiteral(node.argument)) return;

      // 显式处理 ![] -> false、!![] -> true
      if (node.operator === "!" && t.isArrayExpression(node.argument) && node.argument.elements.length === 0) {
        nodePath.replaceWith(t.booleanLiteral(false));
        hits += 1;
        return;
      }

      const evalRes = nodePath.evaluate();
      if (!evalRes.confident) return;
      const val = evalRes.value;
      if (typeof val === "boolean") {
        nodePath.replaceWith(t.booleanLiteral(val));
        hits += 1;
      } else if (typeof val === "number" && Number.isFinite(val)) {
        nodePath.replaceWith(t.valueToNode(val));
        nodePath.skip();
        hits += 1;
      } else if (typeof val === "string") {
        nodePath.replaceWith(t.stringLiteral(val));
        hits += 1;
      }
    },
    "BinaryExpression|LogicalExpression": {
      exit(nodePath) {
        const evalRes = nodePath.evaluate();
        if (!evalRes.confident) return;
        const val = evalRes.value;
        if (typeof val === "string") {
          nodePath.replaceWith(t.stringLiteral(val));
          hits += 1;
        } else if (typeof val === "number" && Number.isFinite(val)) {
          nodePath.replaceWith(t.valueToNode(val));
          nodePath.skip();
          hits += 1;
        } else if (typeof val === "boolean") {
          nodePath.replaceWith(t.booleanLiteral(val));
          hits += 1;
        }
      },
    },
  });

  return hits;
}

// ---------------------------------------------------------------------------
// Pass 4: member-dot
// ---------------------------------------------------------------------------
function passMemberDot(ast) {
  let hits = 0;
  traverse(ast, {
    MemberExpression(nodePath) {
      const { node } = nodePath;
      if (node.computed && t.isStringLiteral(node.property) && IDENTIFIER_RE.test(node.property.value)) {
        node.computed = false;
        node.property = t.identifier(node.property.value);
        hits += 1;
      }
    },
  });
  return hits;
}

// ---------------------------------------------------------------------------
// Pass 5: dead-branch
// ---------------------------------------------------------------------------
function passDeadBranch(ast) {
  let hits = 0;

  traverse(ast, {
    ConditionalExpression: {
      exit(nodePath) {
        const testEval = nodePath.get("test").evaluate();
        if (!testEval.confident) return;
        nodePath.replaceWith(testEval.value ? nodePath.node.consequent : nodePath.node.alternate);
        hits += 1;
      },
    },
    IfStatement: {
      exit(nodePath) {
        const testEval = nodePath.get("test").evaluate();
        if (!testEval.confident) return;
        const branch = testEval.value ? nodePath.node.consequent : nodePath.node.alternate;
        if (!branch) {
          nodePath.remove();
          hits += 1;
          return;
        }
        const canUnwrap =
          t.isBlockStatement(branch) &&
          (nodePath.parentPath.isBlockStatement() ||
            nodePath.parentPath.isProgram() ||
            nodePath.parentPath.isSwitchCase());
        if (canUnwrap) {
          nodePath.replaceWithMultiple(branch.body);
        } else {
          nodePath.replaceWith(branch);
        }
        hits += 1;
      },
    },
  });

  return hits;
}

// ---------------------------------------------------------------------------
// Pass 6: ctrl-flow（展开标准 while(true){ switch(order[idx++]){...} break; }）
// ---------------------------------------------------------------------------
function _extractOrderArray(initNode) {
  // 形式 A: ["2", "0", "1"]
  if (t.isArrayExpression(initNode) && initNode.elements.every((el) => t.isStringLiteral(el) || t.isNumericLiteral(el))) {
    return initNode.elements.map((el) => String(el.value));
  }
  // 形式 B: "2|0|1".split("|")
  if (
    t.isCallExpression(initNode) &&
    t.isMemberExpression(initNode.callee) &&
    t.isStringLiteral(initNode.callee.object) &&
    ((!initNode.callee.computed && t.isIdentifier(initNode.callee.property, { name: "split" })) ||
      (initNode.callee.computed && t.isStringLiteral(initNode.callee.property, { value: "split" }))) &&
    initNode.arguments.length === 1 &&
    t.isStringLiteral(initNode.arguments[0])
  ) {
    return initNode.callee.object.value.split(initNode.arguments[0].value);
  }
  return null;
}

function passCtrlFlow(ast) {
  let hits = 0;

  traverse(ast, {
    WhileStatement(nodePath) {
      const testEval = nodePath.get("test").evaluate();
      if (!testEval.confident || !testEval.value) return;

      const bodyNode = nodePath.node.body;
      if (!t.isBlockStatement(bodyNode) || bodyNode.body.length === 0) return;

      const switchStmt = bodyNode.body[0];
      if (!t.isSwitchStatement(switchStmt)) return;

      // 允许 while 尾部带可选的 `break;`
      if (bodyNode.body.length > 2) return;
      if (bodyNode.body.length === 2 && !t.isBreakStatement(bodyNode.body[1])) return;

      // 匹配 switch (order[idx++])
      const disc = switchStmt.discriminant;
      if (
        !t.isMemberExpression(disc) ||
        !disc.computed ||
        !t.isIdentifier(disc.object) ||
        !t.isUpdateExpression(disc.property) ||
        disc.property.operator !== "++" ||
        disc.property.prefix ||
        !t.isIdentifier(disc.property.argument)
      ) {
        return;
      }

      const orderName = disc.object.name;
      const idxName = disc.property.argument.name;
      const orderBinding = nodePath.scope.getBinding(orderName);
      const idxBinding = nodePath.scope.getBinding(idxName);
      if (!orderBinding || !idxBinding) return;
      if (!orderBinding.path.isVariableDeclarator() || !idxBinding.path.isVariableDeclarator()) return;

      const orderList = _extractOrderArray(orderBinding.path.node.init);
      if (!orderList || orderList.length === 0) return;

      const idxInit = idxBinding.path.node.init;
      if (!t.isNumericLiteral(idxInit) || idxInit.value !== 0) return;

      // 构建 case label -> statements 映射
      const caseMap = new Map();
      for (const sc of switchStmt.cases) {
        if (!sc.test || (!t.isStringLiteral(sc.test) && !t.isNumericLiteral(sc.test))) return;
        const label = String(sc.test.value);
        const stmts = [];
        for (const st of sc.consequent) {
          if (t.isContinueStatement(st) || t.isBreakStatement(st)) continue;
          stmts.push(t.cloneNode(st, true));
        }
        caseMap.set(label, stmts);
      }

      const unrolled = [];
      for (const label of orderList) {
        if (!caseMap.has(label)) return;
        unrolled.push(...caseMap.get(label));
      }

      nodePath.replaceWithMultiple(unrolled);
      if (orderBinding.referencePaths.length <= 1 && !orderBinding.path.removed) {
        orderBinding.path.remove();
      }
      if (idxBinding.referencePaths.length <= 1 && !idxBinding.path.removed) {
        idxBinding.path.remove();
      }
      hits += 1;
    },
  });

  return hits;
}

// ---------------------------------------------------------------------------
// Pass 7: seq-split（拆分 ExpressionStatement / ReturnStatement 逗号表达式链）
// ---------------------------------------------------------------------------
function passSeqSplit(ast) {
  let hits = 0;

  traverse(ast, {
    ExpressionStatement(nodePath) {
      const expr = nodePath.node.expression;
      if (!t.isSequenceExpression(expr) || expr.expressions.length <= 1) return;
      const stmts = expr.expressions.map((e) => t.expressionStatement(e));
      if (
        nodePath.parentPath.isBlockStatement() ||
        nodePath.parentPath.isProgram() ||
        nodePath.parentPath.isSwitchCase()
      ) {
        nodePath.replaceWithMultiple(stmts);
      } else {
        nodePath.replaceWith(t.blockStatement(stmts));
      }
      hits += 1;
    },
    ReturnStatement(nodePath) {
      const arg = nodePath.node.argument;
      if (!t.isSequenceExpression(arg) || arg.expressions.length <= 1) return;
      const leading = arg.expressions.slice(0, -1).map((e) => t.expressionStatement(e));
      const finalRet = t.returnStatement(arg.expressions[arg.expressions.length - 1]);
      if (
        nodePath.parentPath.isBlockStatement() ||
        nodePath.parentPath.isProgram() ||
        nodePath.parentPath.isSwitchCase()
      ) {
        nodePath.replaceWithMultiple([...leading, finalRet]);
      } else {
        nodePath.replaceWith(t.blockStatement([...leading, finalRet]));
      }
      hits += 1;
    },
  });

  return hits;
}

const PASS_REGISTRY = {
  "hex-unicode": passHexUnicode,
  "string-array": passStringArray,
  "const-fold": passConstFold,
  "member-dot": passMemberDot,
  "dead-branch": passDeadBranch,
  "ctrl-flow": passCtrlFlow,
  "seq-split": passSeqSplit,
};

function resolvePasses(passesOpt) {
  if (!passesOpt || passesOpt === "all") return [...ALL_PASSES];
  const list = Array.isArray(passesOpt)
    ? passesOpt
    : String(passesOpt)
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean);
  if (list.length === 1 && list[0] === "all") return [...ALL_PASSES];
  for (const name of list) {
    if (!Object.prototype.hasOwnProperty.call(PASS_REGISTRY, name)) {
      throw new Error(`未知 AST Pass: "${name}"（支持: all | ${ALL_PASSES.join(", ")}）`);
    }
  }
  return list;
}

/**
 * 按指定 Pass 流水线对 JS 源码执行多轮 `parse -> pass -> generate` 反混淆。
 *
 * @param {string} sourceCode
 * @param {{ passes?: string | string[] }} [options]
 * @returns {{ code: string, passes_run: string[], stats: object }}
 */
function deobfuscateSource(sourceCode, options = {}) {
  const passesToRun = resolvePasses(options.passes);
  const initialAst = parseJs(sourceCode);
  const linesBefore = countLines(sourceCode);
  const nodesBefore = countAstNodes(initialAst);

  let currentCode = sourceCode;
  const hits = {};

  for (const passName of passesToRun) {
    const ast = parseJs(currentCode);
    const fn = PASS_REGISTRY[passName];
    hits[passName] = fn(ast);
    // 每个 Pass 之间重新 generate -> reparse，保证下一轮 scope/binding 100% 新鲜无脏引用
    currentCode = generateJs(ast);
  }

  const finalAst = parseJs(currentCode);
  const linesAfter = countLines(currentCode);
  const nodesAfter = countAstNodes(finalAst);

  return {
    code: currentCode,
    passes_run: passesToRun,
    stats: {
      lines_before: linesBefore,
      lines_after: linesAfter,
      nodes_before: nodesBefore,
      nodes_after: nodesAfter,
      hits,
    },
  };
}

// ---------------------------------------------------------------------------
// 内置 7 层复合混淆自测（验证全部 7 Pass 命中 + 还原前后运行时输出 100% 等价）
// ---------------------------------------------------------------------------
function runSelfTest() {
  const obfFixture = `
const _0xstr = ["\\x73\\x70\\x6c\\x69\\x74", "\\x6a\\x6f\\x69\\x6e", "\\x73\\x61\\x6c\\x74\\x5f\\x32\\x30\\x32\\x36", "\\x7c", "\\x75\\x70\\x70\\x65\\x72"];
function buildToken(uid, page) {
  var _order = "2|0|1|3"[_0xstr[0]](_0xstr[3]), _idx = 0;
  var tag, base, parts, prefix;
  while (!![]) {
    switch (_order[_idx++]) {
      case "0":
        (base = 0x10 + 0x20 * 2, tag = _0xstr[2]);
        continue;
      case "1":
        if (![]) {
          prefix = "DEAD_BRANCH_NEVER_RUN";
        } else {
          prefix = (false ? "BAD" : "wb") + "_" + (void 0 === undefined ? "v7" : "err");
        }
        continue;
      case "2":
        parts = [uid, String(page)];
        continue;
      case "3":
        return (parts["push"](tag), parts["push"](String(base)), prefix + ":" + parts[_0xstr[1]]("-"));
    }
    break;
  }
}
module.exports = { buildToken };
`.trim();

  const { code: cleanCode, passes_run, stats } = deobfuscateSource(obfFixture, { passes: "all" });

  // 1. 验证全部 7 个 Pass 均真正触发命中
  for (const name of ALL_PASSES) {
    if (!stats.hits[name] || stats.hits[name] < 1) {
      throw new Error(`自测失败：Pass "${name}" 命中数为 0！统计: ${JSON.stringify(stats.hits)}`);
    }
  }

  // 2. 验证残留混淆特征已被彻底清除
  if (cleanCode.includes("DEAD_BRANCH_NEVER_RUN")) throw new Error("死分支未清理干净！");
  if (cleanCode.includes("_0xstr")) throw new Error("字符串数组未内联/清理干净！");
  if (cleanCode.includes("while (")) throw new Error("控制流平坦化 while-switch 未展开！");
  if (cleanCode.includes("\\x73")) throw new Error("十六进制转义未还原！");

  // 3. 在临时目录写入/读取并做运行时语义等价性验证 orig() === clean()
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "ast_wb_test_"));
  try {
    const cleanFile = path.join(tmpDir, "clean.js");
    fs.writeFileSync(cleanFile, cleanCode + "\n", "utf8");

    const runInSandbox = (src) => {
      const mod = { exports: {} };
      const box = { module: mod, exports: mod.exports, String, Array, Object, Number };
      vm.runInNewContext(src, box);
      return mod.exports.buildToken;
    };

    const origFn = runInSandbox(obfFixture);
    const cleanFn = runInSandbox(fs.readFileSync(cleanFile, "utf8"));

    for (const [u, p] of [
      ["u_1001", 1],
      ["u_9999", 42],
      ["中文用户", 7],
    ]) {
      const r1 = origFn(u, p);
      const r2 = cleanFn(u, p);
      if (r1 !== r2) {
        throw new Error(`语义不等价！orig(${u},${p})=${r1} vs clean=${r2}`);
      }
    }
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }

  console.log("==========================================================================");
  console.log("ast_workbench.js — 7-Pass 模块化 Babel AST 反混淆工作台内置自测");
  console.log("==========================================================================");
  console.log(`  [PASS] 执行流水线 (${passes_run.length}/7) : ${passes_run.join(" -> ")}`);
  console.log(`  [PASS] 各 Pass 命中统计 : ${JSON.stringify(stats.hits)}`);
  console.log(`  [PASS] 复杂度变化       : nodes ${stats.nodes_before} -> ${stats.nodes_after} | lines ${stats.lines_before} -> ${stats.lines_after}`);
  console.log("  [PASS] 运行时等价验证   : orig(uid, page) === clean(uid, page) 3/3 100% 一致！");
  console.log("==========================================================================");
  console.log("ast_workbench.js 全部 7/7 Pass 静态反混淆与语义等价自测通过！");
}

function parseCliArgs(argv) {
  const out = {
    help: false,
    selfTest: false,
    inFile: null,
    outFile: null,
    passes: "all",
    json: false,
  };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--help" || arg === "-h") out.help = true;
    else if (arg === "--self-test") out.selfTest = true;
    else if (arg === "--json") out.json = true;
    else if (arg === "--in" || arg === "-i") out.inFile = argv[++i];
    else if (arg === "--out" || arg === "-o") out.outFile = argv[++i];
    else if (arg === "--passes" || arg === "-p") out.passes = argv[++i];
    else throw new Error(`未知命令行参数: ${arg}`);
  }
  return out;
}

module.exports = {
  ALL_PASSES,
  deobfuscateSource,
};

if (require.main === module) {
  try {
    const args = parseCliArgs(process.argv.slice(2));
    if (args.help) {
      console.log("用法:");
      console.log("  node 02_js_reverse/toolkit/ast_workbench.js --self-test");
      console.log("  node 02_js_reverse/toolkit/ast_workbench.js --in raw.js --out clean.js [--passes all|hex-unicode,...] [--json]");
      console.log(`支持 Pass: all | ${ALL_PASSES.join(", ")}`);
      process.exit(0);
    }
    if (args.selfTest) {
      runSelfTest();
      process.exit(0);
    }
    if (!args.inFile) {
      console.error("[ERROR] 请提供 --in <file.js> 或运行 --self-test");
      process.exit(1);
    }

    const absIn = path.resolve(args.inFile);
    const rawCode = fs.readFileSync(absIn, "utf8");
    const result = deobfuscateSource(rawCode, { passes: args.passes });

    let absOut = null;
    if (args.outFile) {
      absOut = path.resolve(args.outFile);
      fs.mkdirSync(path.dirname(absOut), { recursive: true });
      fs.writeFileSync(absOut, result.code + "\n", "utf8");
    }

    if (args.json) {
      console.log(
        JSON.stringify({
          ok: true,
          passes_run: result.passes_run,
          stats: result.stats,
          out_path: absOut,
        })
      );
    } else if (absOut) {
      console.log(
        `[OK] AST 反混淆完成 -> ${absOut} | passes=${result.passes_run.length} | nodes ${result.stats.nodes_before}->${result.stats.nodes_after} | hits=${JSON.stringify(result.stats.hits)}`
      );
    } else {
      console.log(result.code);
    }
  } catch (err) {
    console.error(`[ERROR] ${err.message}`);
    process.exit(1);
  }
}
