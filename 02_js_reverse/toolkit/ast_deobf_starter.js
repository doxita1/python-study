/**
 * ============================================================================
 * Babel AST 混淆代码可读性还原入门脚本（ast_deobf_starter.js）
 * ============================================================================
 *
 * 【什么是 AST 静态分析？】
 *   JS 混淆工具常会把简单代码改写成难以肉眼阅读的形式，例如：
 *     - 字符串转成十六进制/Unicode 转义："\x74\x6f\x6b\x65\x6e"
 *     - 常量拆成表达式拼接："to" + "ken"、0x10 + 0x20、!![]
 *     - 属性访问写成下标形式：console["log"]
 *     - 插入永不执行的死分支：if (false) { ... } else { ... }
 *
 *   借助 Babel 把 JS 源码解析为抽象语法树（AST），编写几行遍历规则，即可安全、
 *   无副作用地将代码还原为人类易读的形态（纯静态编译原理学习，不执行混淆源码）。
 *
 * 【用法】
 *   1. 无参数运行内置教学示例：
 *        node toolkit/ast_deobf_starter.js
 *   2. 处理真实本地 JS 文件：
 *        node toolkit/ast_deobf_starter.js --in obfuscated.js --out clean.js
 *        node toolkit/ast_deobf_starter.js obfuscated.js clean.js
 */

"use strict";

const fs = require("fs");
const path = require("path");
const parser = require("@babel/parser");
const traverse = require("@babel/traverse").default;
const generate = require("@babel/generator").default;
const t = require("@babel/types");

const IDENTIFIER_RE = /^[A-Za-z_$][A-Za-z0-9_$]*$/;

/**
 * 将一段轻度混淆的 JS 源码通过 Babel AST 还原为更易读的代码。
 *
 * @param {string} sourceCode
 * @returns {{ code: string, stats: object }}
 */
function deobfuscateCode(sourceCode) {
  const ast = parser.parse(sourceCode, {
    sourceType: "unambiguous",
    allowReturnOutsideFunction: true,
  });

  const stats = {
    literalsDecoded: 0,
    constantsFolded: 0,
    membersSimplified: 0,
    deadBranchesRemoved: 0,
  };

  // Pass 1：字符串/数字字面量去转义（清除 \x.. / \u.... / 0x.. 原始 raw 表示）
  traverse(ast, {
    StringLiteral(nodePath) {
      if (nodePath.node.extra && nodePath.node.extra.raw !== JSON.stringify(nodePath.node.value)) {
        delete nodePath.node.extra;
        stats.literalsDecoded += 1;
      }
    },
    NumericLiteral(nodePath) {
      if (nodePath.node.extra && String(nodePath.node.value) !== nodePath.node.extra.raw) {
        delete nodePath.node.extra;
        stats.literalsDecoded += 1;
      }
    },
  });

  // Pass 2：常量表达式折叠（"a" + "b" -> "ab"、0x10 + 0x20 -> 48、![] -> false）
  traverse(ast, {
    "BinaryExpression|UnaryExpression|LogicalExpression"(nodePath) {
      // 跳过已作为字面量的节点或带 void/delete 等副作用的一元运算
      if (
        t.isUnaryExpression(nodePath.node) &&
        ["delete", "throw", "typeof", "void"].includes(nodePath.node.operator)
      ) {
        return;
      }
      const evalRes = nodePath.evaluate();
      if (!evalRes.confident) return;

      const val = evalRes.value;
      if (typeof val === "string") {
        nodePath.replaceWith(t.stringLiteral(val));
        stats.constantsFolded += 1;
      } else if (typeof val === "number" && Number.isFinite(val)) {
        nodePath.replaceWith(t.numericLiteral(val));
        stats.constantsFolded += 1;
      } else if (typeof val === "boolean") {
        nodePath.replaceWith(t.booleanLiteral(val));
        stats.constantsFolded += 1;
      }
    },
  });

  // Pass 3：属性下标转点号写法（console["log"] -> console.log）
  traverse(ast, {
    MemberExpression(nodePath) {
      const { node } = nodePath;
      if (
        node.computed &&
        t.isStringLiteral(node.property) &&
        IDENTIFIER_RE.test(node.property.value)
      ) {
        node.computed = false;
        node.property = t.identifier(node.property.value);
        stats.membersSimplified += 1;
      }
    },
  });

  // Pass 4：清理确定为真/假的静态死分支（if (false) ... else ...）
  traverse(ast, {
    IfStatement(nodePath) {
      const testEval = nodePath.get("test").evaluate();
      if (!testEval.confident) return;
      if (testEval.value) {
        if (t.isBlockStatement(nodePath.node.consequent)) {
          nodePath.replaceWithMultiple(nodePath.node.consequent.body);
        } else {
          nodePath.replaceWith(nodePath.node.consequent);
        }
        stats.deadBranchesRemoved += 1;
      } else if (nodePath.node.alternate) {
        if (t.isBlockStatement(nodePath.node.alternate)) {
          nodePath.replaceWithMultiple(nodePath.node.alternate.body);
        } else {
          nodePath.replaceWith(nodePath.node.alternate);
        }
        stats.deadBranchesRemoved += 1;
      } else {
        nodePath.remove();
        stats.deadBranchesRemoved += 1;
      }
    },
  });

  const output = generate(ast, {
    comments: true,
    compact: false,
    jsescOption: { minimal: true }, // 保留中文字符原文，不重新转义为 \uXXXX
  });

  return {
    code: output.code,
    stats,
  };
}

function parseCliArgs(argv) {
  let inFile = null;
  let outFile = null;
  const positionals = [];

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--in" || arg === "-i") {
      inFile = argv[++i];
    } else if (arg === "--out" || arg === "-o") {
      outFile = argv[++i];
    } else if (arg === "--help" || arg === "-h") {
      return { help: true };
    } else {
      positionals.push(arg);
    }
  }

  if (!inFile && positionals[0]) inFile = positionals[0];
  if (!outFile && positionals[1]) outFile = positionals[1];
  return { help: false, inFile, outFile };
}

function runDemo() {
  const sampleObfuscated = `
function buildDemoToken(page) {
  var prefix = "\\x74\\x6f" + "\\x6b\\x65\\x6e";
  var greeting = "\\u4f60\\u597d";
  var base = 0x10 + 0x20 * 2;
  var enabled = !![];
  if (false) {
    console["log"]("dead branch");
  } else {
    console["log"](greeting, prefix, base + page, enabled);
  }
  return prefix + "_" + (base + page);
}
`.trim();

  const { code, stats } = deobfuscateCode(sampleObfuscated);

  console.log("=== [ast_deobf_starter] 内置教学示例 ===");
  console.log("--- 还原前（混淆代码）---");
  console.log(sampleObfuscated);
  console.log("\n--- 还原后（AST 静态清理）---");
  console.log(code);
  console.log("\n--- 统计信息 ---");
  console.log(JSON.stringify(stats));

  // 基本断言保证自测可验证
  if (!code.includes('var prefix = "token";') || !code.includes("console.log(") || code.includes("dead branch")) {
    throw new Error("AST 自测还原结果不符合预期！");
  }
  console.log("[OK] AST 入门脚本自测通过！");
}

module.exports = {
  deobfuscateCode,
};

if (require.main === module) {
  const args = parseCliArgs(process.argv.slice(2));
  if (args.help) {
    console.log("用法:");
    console.log("  node toolkit/ast_deobf_starter.js                          # 运行内置示例");
    console.log("  node toolkit/ast_deobf_starter.js --in raw.js --out ok.js  # 处理指定文件");
    process.exit(0);
  }

  if (!args.inFile) {
    runDemo();
  } else {
    const absIn = path.resolve(args.inFile);
    const rawCode = fs.readFileSync(absIn, "utf8");
    const { code, stats } = deobfuscateCode(rawCode);
    if (args.outFile) {
      const absOut = path.resolve(args.outFile);
      fs.writeFileSync(absOut, code + "\n", "utf8");
      console.log(`[OK] 已输出到 ${absOut} | 统计: ${JSON.stringify(stats)}`);
    } else {
      console.log(code);
    }
  }
}
