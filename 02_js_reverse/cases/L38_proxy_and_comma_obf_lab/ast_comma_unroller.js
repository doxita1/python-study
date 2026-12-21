/**
 * L38 实战案例：Proxy 动态键名解析 + 逗号表达式 (SequenceExpression) 多 Pass Babel AST 还原器
 *
 * 3 步联合 AST 清洗管道（使用 02_js_reverse/node_modules 中已安装的 @babel/*）：
 *   Pass 1 (Proxy 常量解析)：安全载入只读 `_cfg` Proxy，把源码里所有 `_cfg._s0` / `_cfg["_k1"]`
 *                            替换回真实明文字面量（"PRX_SALT_2026" / "COMMA_KEY_V38" / "px38." / 24）；
 *   Pass 2 (逗号表达式展开)：多轮 `generate -> reparse` 展开：
 *                            - `return (a, b, res);` -> `a; b; return res;`
 *                            - `cond ? (a, b) : (c, d);` -> `if (cond) { a; b; } else { c; d; }`
 *                            - `(a, b, c);` -> `a; b; c;`
 *                            直到整份代码里的 `SequenceExpression` 节点数彻底归零 (`N -> 0`)！
 *   Pass 3 (死代码清理)   ：删除不再被引用的 `_rawVault` 与 `_cfg` Proxy 壳代码！
 *
 * 独立运行：
 *   node 02_js_reverse/cases/L38_proxy_and_comma_obf_lab/ast_comma_unroller.js
 */

"use strict";

const fs = require("fs");
const path = require("path");
const vm = require("vm");
const parser = require("@babel/parser");
const traverse = require("@babel/traverse").default;
const generate = require("@babel/generator").default;
const t = require("@babel/types");

function countSequenceExpressions(code) {
  const ast = parser.parse(code, { sourceType: "script" });
  let count = 0;
  traverse(ast, {
    SequenceExpression() {
      count++;
    },
  });
  return count;
}

function expressionToStatements(expr) {
  if (t.isSequenceExpression(expr)) {
    const stmts = [];
    for (const sub of expr.expressions) {
      stmts.push(...expressionToStatements(sub));
    }
    return stmts;
  }
  return [t.expressionStatement(expr)];
}

/**
 * 完整执行 3-Pass Proxy 常量化 + 逗号表达式展开管道
 */
function deobfuscateCommaProxy(sourceCode, proxyObj) {
  const seqBefore = countSequenceExpressions(sourceCode);
  const linesBefore = sourceCode.trim().split(/\r?\n/).length;
  let proxyResolved = 0;

  // ---------- Pass 1：把 _cfg.xxx / _cfg["xxx"] 替换为真实常量字面量 ----------
  let ast = parser.parse(sourceCode, { sourceType: "script" });
  traverse(ast, {
    MemberExpression(p) {
      if (!t.isIdentifier(p.node.object, { name: "_cfg" })) return;
      let key = null;
      if (!p.node.computed && t.isIdentifier(p.node.property)) {
        key = p.node.property.name;
      } else if (p.node.computed && t.isStringLiteral(p.node.property)) {
        key = p.node.property.value;
      }
      if (key === null) return;
      const val = proxyObj[key];
      if (typeof val === "string") {
        p.replaceWith(t.stringLiteral(val));
        proxyResolved++;
      } else if (typeof val === "number") {
        p.replaceWith(t.numericLiteral(val));
        proxyResolved++;
      }
    },
  });
  let currentCode = generate(ast, { comments: false }).code;

  // ---------- Pass 2：多轮展开 Return/Statement/Conditional 中的 SequenceExpression ----------
  for (let round = 0; round < 8; round++) {
    ast = parser.parse(currentCode, { sourceType: "script" });
    let changed = false;

    traverse(ast, {
      ReturnStatement(p) {
        if (!t.isSequenceExpression(p.node.argument)) return;
        const exprs = p.node.argument.expressions;
        const leading = exprs.slice(0, -1).map((e) => t.expressionStatement(e));
        const finalRet = t.returnStatement(exprs[exprs.length - 1]);
        p.replaceWithMultiple([...leading, finalRet]);
        changed = true;
      },
      ExpressionStatement(p) {
        const expr = p.node.expression;
        if (t.isSequenceExpression(expr)) {
          p.replaceWithMultiple(expr.expressions.map((e) => t.expressionStatement(e)));
          changed = true;
          return;
        }
        if (t.isConditionalExpression(expr)) {
          const ifStmt = t.ifStatement(
            expr.test,
            t.blockStatement(expressionToStatements(expr.consequent)),
            t.blockStatement(expressionToStatements(expr.alternate))
          );
          p.replaceWith(ifStmt);
          changed = true;
        }
      },
    });

    currentCode = generate(ast, { comments: false }).code;
    if (!changed) break;
  }

  // ---------- Pass 3：删除不再被引用的 _rawVault / _cfg 与简化 exports ----------
  ast = parser.parse(currentCode, { sourceType: "script" });
  traverse(ast, {
    VariableDeclaration(p) {
      const names = p.node.declarations
        .map((d) => (t.isIdentifier(d.id) ? d.id.name : ""))
        .filter(Boolean);
      if (names.length === 1 && (names[0] === "_rawVault" || names[0] === "_cfg")) {
        p.remove();
      }
    },
    ObjectProperty(p) {
      if (t.isIdentifier(p.node.key, { name: "_cfg" }) && t.isIdentifier(p.node.value, { name: "_cfg" })) {
        p.remove();
      }
    },
  });
  const cleanCode = generate(ast, { comments: false }).code;

  const seqAfter = countSequenceExpressions(cleanCode);
  const linesAfter = cleanCode.trim().split(/\r?\n/).length;

  return {
    code: cleanCode,
    stats: {
      seq_before: seqBefore,
      seq_after: seqAfter,
      proxy_resolved: proxyResolved,
      lines_before: linesBefore,
      lines_after: linesAfter,
    },
  };
}

/**
 * 便捷入口：直接读取同目录 comma_proxy_target.js 并执行完整 AST 还原（供 NodeRunner 调用）
 */
function runDefaultDeobfuscation() {
  const targetPath = path.join(__dirname, "comma_proxy_target.js");
  const targetMod = require(targetPath);
  const src = fs.readFileSync(targetPath, "utf8");
  return deobfuscateCommaProxy(src, targetMod._cfg);
}

module.exports = {
  deobfuscateCommaProxy,
  runDefaultDeobfuscation,
};

if (require.main === module) {
  const targetMod = require("./comma_proxy_target");
  const result = runDefaultDeobfuscation();

  // 在内存中直接加载清洗后的代码并对比输出一致
  const modBox = { exports: {} };
  const fn = vm.runInThisContext(`(function(require, module, exports){ ${result.code}\n})`);
  fn(require, modBox, modBox.exports);

  const origOut = targetMod.signOrder("User_007", 2, 1700000000);
  const cleanOut = modBox.exports.signOrder("User_007", 2, 1700000000);
  if (origOut.sign !== cleanOut.sign || result.stats.seq_after !== 0) {
    throw new Error("AST 展开后输出不一致或仍有残余 SequenceExpression！");
  }

  console.log("[L38 Proxy + 逗号表达式 AST 展开器 | Node.js Babel] 还原验算 PASS");
  console.log(
    `  AST 清洗统计 : SequenceExpression ${result.stats.seq_before} -> ${result.stats.seq_after} | Proxy 常量还原 ${result.stats.proxy_resolved} 处`
  );
  console.log(`  等价性核验   : 原混淆版 == AST 展开版 -> ${cleanOut.sign}`);
}
