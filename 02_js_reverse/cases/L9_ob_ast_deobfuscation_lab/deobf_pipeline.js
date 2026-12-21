/**
 * ============================================================================
 * L9 实战核心：多 Pass Babel AST 自动反混淆流水线（deobf_pipeline.js）
 * ============================================================================
 *
 * 完整实现 OB 混淆还原的 5 个标准 Pass（教学 + 实战通用套路）：
 *   Pass 1：隔离 VM 沙箱执行字符串数组旋转 + 解码函数，批量还原 _0x4f20/_0x2b18(...) 与 hex/unicode 字面量
 *   Pass 2：内联花指令代理对象（_0x5c11 的常量/二元运算/函数调用包装）并递归折叠常量表达式 + 死分支
 *   Pass 3：属性中括号下标转标准点号（obj["split"] -> obj.split）
 *   Pass 4：还原 while (true) { switch (order[idx++]) { ... } } 控制流平坦化为线性语句
 *   Pass 5：清理已无引用的字符串数组、旋转 IIFE、解码器别名与代理对象定义
 *
 * 用法：
 *   1. 直接自测（内存中还原 obfuscated_target.js，不在仓库产生临时垃圾文件）：
 *        node 02_js_reverse/cases/L9_ob_ast_deobfuscation_lab/deobf_pipeline.js
 *   2. 输出到指定文件（例如系统临时目录）：
 *        node 02_js_reverse/cases/L9_ob_ast_deobfuscation_lab/deobf_pipeline.js --in obfuscated_target.js --out /tmp/clean.js
 */

"use strict";

const fs = require("fs");
const path = require("path");
const vm = require("vm");
const parser = require("@babel/parser");
const traverse = require("@babel/traverse").default;
const generate = require("@babel/generator").default;
const t = require("@babel/types");

const IDENTIFIER_RE = /^[A-Za-z_$][A-Za-z0-9_$]*$/;
const RESERVED_WORDS = new Set([
  "break", "case", "catch", "class", "const", "continue", "debugger", "default",
  "delete", "do", "else", "export", "extends", "finally", "for", "function",
  "if", "import", "in", "instanceof", "new", "return", "super", "switch",
  "this", "throw", "try", "typeof", "var", "void", "while", "with", "yield",
]);

/** 统计整棵 AST 的节点总数，用于直观对比反混淆前后复杂度下降 */
function countAstNodes(ast) {
  let count = 0;
  traverse(ast, {
    enter() {
      count += 1;
    },
  });
  return count;
}

/** 识别 OB 字符串数组三件套：数组函数、解码函数、自旋转 IIFE */
function detectObStringHeader(ast) {
  let arrayFnPath = null;
  let decoderFnPath = null;
  let rotateIifePath = null;

  const programBody = ast.program.body;
  // 1) 寻找返回大字符串数组的函数（例如 _0x3a91）
  traverse(ast, {
    Program(programPath) {
      for (const stmtPath of programPath.get("body")) {
        if (!stmtPath.isFunctionDeclaration() || !stmtPath.node.id) continue;
        let hasBigStringArray = false;
        stmtPath.traverse({
          ArrayExpression(arrPath) {
            const elems = arrPath.node.elements;
            if (elems.length >= 5 && elems.every((e) => t.isStringLiteral(e))) {
              hasBigStringArray = true;
              arrPath.stop();
            }
          },
        });
        if (hasBigStringArray) {
          arrayFnPath = stmtPath;
          break;
        }
      }

      if (!arrayFnPath) return;
      const arrayFnName = arrayFnPath.node.id.name;

      // 2) 寻找调用 arrayFnName 的解码函数（_0x4f20）与旋转 IIFE
      for (const stmtPath of programPath.get("body")) {
        if (stmtPath === arrayFnPath) continue;

        if (stmtPath.isFunctionDeclaration() && stmtPath.node.id) {
          let callsArrayFn = false;
          stmtPath.traverse({
            CallExpression(callPath) {
              if (t.isIdentifier(callPath.node.callee, { name: arrayFnName })) {
                callsArrayFn = true;
                callPath.stop();
              }
            },
          });
          if (callsArrayFn) {
            decoderFnPath = stmtPath;
          }
        } else if (
          stmtPath.isExpressionStatement() &&
          t.isCallExpression(stmtPath.node.expression)
        ) {
          const callNode = stmtPath.node.expression;
          const passesArrayFn = callNode.arguments.some((arg) =>
            t.isIdentifier(arg, { name: arrayFnName })
          );
          if (passesArrayFn && t.isFunctionExpression(callNode.callee)) {
            rotateIifePath = stmtPath;
          }
        }
      }
      programPath.stop();
    },
  });

  if (!arrayFnPath || !decoderFnPath) {
    return null;
  }

  return {
    arrayFnPath,
    decoderFnPath,
    rotateIifePath,
    arrayFnName: arrayFnPath.node.id.name,
    decoderFnName: decoderFnPath.node.id.name,
    headerSet: new Set([arrayFnPath.node, decoderFnPath.node, rotateIifePath && rotateIifePath.node].filter(Boolean)),
    programBodyCount: programBody.length,
  };
}

/**
 * Pass 1：VM 沙箱还原字符串数组调用 + 清理 hex/unicode 字面量转义
 */
function pass1DecodeStringArrayAndLiterals(ast, stats) {
  const header = detectObStringHeader(ast);
  const aliasDeclarators = new Set();

  if (header) {
    // 将三件套源码提取到独立 VM 沙箱执行（只运行解密表，不触发业务主逻辑）
    const parts = [
      generate(header.arrayFnPath.node).code,
      generate(header.decoderFnPath.node).code,
    ];
    if (header.rotateIifePath) {
      parts.push(generate(header.rotateIifePath.node).code);
    }

    const sandbox = vm.createContext({ parseInt });
    vm.runInContext(parts.join("\n"), sandbox, { timeout: 1000 });
    const decoderFn = sandbox[header.decoderFnName];

    if (typeof decoderFn === "function") {
      // 收集解码函数名及其所有局部别名（如 var _0x2b18 = _0x4f20）
      const decoderNames = new Set([header.decoderFnName]);
      let foundAlias = true;
      while (foundAlias) {
        foundAlias = false;
        traverse(ast, {
          VariableDeclarator(varPath) {
            if (header.headerSet.has(varPath.getStatementParent()?.node)) return;
            const { id, init } = varPath.node;
            if (
              t.isIdentifier(id) &&
              t.isIdentifier(init) &&
              decoderNames.has(init.name) &&
              !decoderNames.has(id.name)
            ) {
              const binding = varPath.scope.getBinding(id.name);
              if (binding && binding.constant) {
                decoderNames.add(id.name);
                aliasDeclarators.add(varPath);
                foundAlias = true;
              }
            }
          },
        });
      }

      // 替换全部静态索引调用 _0x4f20(0x104) / _0x2b18(0x104) 为明文 StringLiteral
      traverse(ast, {
        CallExpression(callPath) {
          // 跳过头部三件套自身内部调用
          if (callPath.findParent((p) => header.headerSet.has(p.node))) return;
          const callee = callPath.node.callee;
          if (!t.isIdentifier(callee) || !decoderNames.has(callee.name)) return;

          const argPaths = callPath.get("arguments");
          if (argPaths.length === 0) return;
          const evalArgs = [];
          for (const argPath of argPaths) {
            const ev = argPath.evaluate();
            if (!ev.confident) return;
            evalArgs.push(ev.value);
          }

          const decoded = decoderFn(...evalArgs);
          if (typeof decoded === "string") {
            callPath.replaceWith(t.stringLiteral(decoded));
            stats.stringsDecoded += 1;
          }
        },
      });
    }
  }

  // 清除十六进制 / Unicode / 0x 数字原始转义格式
  traverse(ast, {
    StringLiteral(nodePath) {
      if (nodePath.node.extra && nodePath.node.extra.raw !== JSON.stringify(nodePath.node.value)) {
        delete nodePath.node.extra;
        stats.literalsNormalized += 1;
      }
    },
    NumericLiteral(nodePath) {
      if (nodePath.node.extra && String(nodePath.node.value) !== nodePath.node.extra.raw) {
        delete nodePath.node.extra;
        stats.literalsNormalized += 1;
      }
    },
  });

  return { header, aliasDeclarators };
}

/** 提取 MemberExpression 的静态属性键名（兼容 obj.foo 与 obj["foo"]） */
function getStaticPropName(memberNode) {
  if (!memberNode.computed && t.isIdentifier(memberNode.property)) {
    return memberNode.property.name;
  }
  if (memberNode.computed && t.isStringLiteral(memberNode.property)) {
    return memberNode.property.value;
  }
  return null;
}

/** 提取 ObjectProperty 的静态键名 */
function getObjectPropKey(propNode) {
  if (!t.isObjectProperty(propNode) || propNode.computed) return null;
  if (t.isIdentifier(propNode.key)) return propNode.key.name;
  if (t.isStringLiteral(propNode.key)) return propNode.key.value;
  return null;
}

/** 判断一个 FunctionExpression 是否为 OB 代理函数（单条 return 包装二元/逻辑/调用表达式） */
function classifyProxyFunction(fnNode) {
  if (!t.isFunctionExpression(fnNode)) return null;
  if (!t.isBlockStatement(fnNode.body) || fnNode.body.body.length !== 1) return null;
  const retStmt = fnNode.body.body[0];
  if (!t.isReturnStatement(retStmt) || !retStmt.argument) return null;

  const params = fnNode.params;
  if (!params.every((p) => t.isIdentifier(p))) return null;
  const paramNames = params.map((p) => p.name);
  const arg = retStmt.argument;

  if (
    t.isBinaryExpression(arg) &&
    paramNames.length === 2 &&
    t.isIdentifier(arg.left, { name: paramNames[0] }) &&
    t.isIdentifier(arg.right, { name: paramNames[1] })
  ) {
    return { kind: "binary", operator: arg.operator };
  }

  if (
    t.isLogicalExpression(arg) &&
    paramNames.length === 2 &&
    t.isIdentifier(arg.left, { name: paramNames[0] }) &&
    t.isIdentifier(arg.right, { name: paramNames[1] })
  ) {
    return { kind: "logical", operator: arg.operator };
  }

  if (
    t.isCallExpression(arg) &&
    paramNames.length >= 1 &&
    t.isIdentifier(arg.callee, { name: paramNames[0] }) &&
    arg.arguments.length === paramNames.length - 1 &&
    arg.arguments.every((a, i) => t.isIdentifier(a, { name: paramNames[i + 1] }))
  ) {
    return { kind: "call", arity: paramNames.length };
  }

  return null;
}

/**
 * Pass 2：内联 OB 花指令代理对象（_0x5c11）+ 常量/死分支折叠
 */
function pass2InlineProxiesAndFoldConstants(ast, stats) {
  const proxyObjectPaths = [];

  // 2A) 识别全部纯代理对象并反复由内而外内联
  traverse(ast, {
    VariableDeclarator(varPath) {
      const { id, init } = varPath.node;
      if (!t.isIdentifier(id) || !t.isObjectExpression(init) || init.properties.length === 0) {
        return;
      }
      const binding = varPath.scope.getBinding(id.name);
      if (!binding || !binding.constant) return;

      const propMap = new Map();
      for (const prop of init.properties) {
        const key = getObjectPropKey(prop);
        if (!key) return;
        const val = prop.value;
        if (t.isStringLiteral(val) || t.isNumericLiteral(val) || t.isBooleanLiteral(val)) {
          propMap.set(key, { kind: "literal", node: val });
        } else {
          const fnDesc = classifyProxyFunction(val);
          if (!fnDesc) return;
          propMap.set(key, fnDesc);
        }
      }

      proxyObjectPaths.push({ varPath, name: id.name, propMap });
    },
  });

  // 使用自底向上（exit）遍历：先展开最内层嵌套调用，再展开外层，避免引用路径失效
  const proxyMapByBinding = new Map();
  for (const item of proxyObjectPaths) {
    const binding = item.varPath.scope.getBinding(item.name);
    if (binding) {
      proxyMapByBinding.set(binding, item.propMap);
    }
  }

  let changed = true;
  let guard = 0;
  while (changed && guard < 10) {
    changed = false;
    guard += 1;

    traverse(ast, {
      CallExpression: {
        exit(callPath) {
          const callee = callPath.node.callee;
          if (!t.isMemberExpression(callee) || !t.isIdentifier(callee.object)) return;
          const binding = callPath.scope.getBinding(callee.object.name);
          const propMap = binding && proxyMapByBinding.get(binding);
          if (!propMap) return;

          const propName = getStaticPropName(callee);
          if (!propName || !propMap.has(propName)) return;
          const desc = propMap.get(propName);
          const callArgs = callPath.node.arguments;

          if (desc.kind === "binary" && callArgs.length === 2) {
            callPath.replaceWith(t.binaryExpression(desc.operator, callArgs[0], callArgs[1]));
            stats.proxiesInlined += 1;
            changed = true;
          } else if (desc.kind === "logical" && callArgs.length === 2) {
            callPath.replaceWith(t.logicalExpression(desc.operator, callArgs[0], callArgs[1]));
            stats.proxiesInlined += 1;
            changed = true;
          } else if (desc.kind === "call" && callArgs.length === desc.arity) {
            callPath.replaceWith(t.callExpression(callArgs[0], callArgs.slice(1)));
            stats.proxiesInlined += 1;
            changed = true;
          }
        },
      },
      MemberExpression: {
        exit(memberPath) {
          if (!t.isIdentifier(memberPath.node.object)) return;
          const binding = memberPath.scope.getBinding(memberPath.node.object.name);
          const propMap = binding && proxyMapByBinding.get(binding);
          if (!propMap) return;

          const propName = getStaticPropName(memberPath.node);
          if (!propName || !propMap.has(propName)) return;
          const desc = propMap.get(propName);
          if (desc.kind === "literal") {
            memberPath.replaceWith(t.cloneNode(desc.node, true));
            stats.proxiesInlined += 1;
            changed = true;
          }
        },
      },
    });
  }

  // 2B) 常量表达式折叠（0x10 + 0x10 -> 32、!![] -> true、"dead" === "live" -> false）
  let foldChanged = true;
  let foldGuard = 0;
  while (foldChanged && foldGuard < 6) {
    foldChanged = false;
    foldGuard += 1;

    traverse(ast, {
      "BinaryExpression|UnaryExpression|LogicalExpression": {
        exit(nodePath) {
          if (
            t.isUnaryExpression(nodePath.node) &&
            ["delete", "throw", "typeof", "void"].includes(nodePath.node.operator)
          ) {
            return;
          }
          const ev = nodePath.evaluate();
          if (!ev.confident) return;

          if (typeof ev.value === "string") {
            nodePath.replaceWith(t.stringLiteral(ev.value));
            stats.constantsFolded += 1;
            foldChanged = true;
          } else if (typeof ev.value === "number" && Number.isFinite(ev.value)) {
            nodePath.replaceWith(t.numericLiteral(ev.value));
            stats.constantsFolded += 1;
            foldChanged = true;
          } else if (typeof ev.value === "boolean") {
            nodePath.replaceWith(t.booleanLiteral(ev.value));
            stats.constantsFolded += 1;
            foldChanged = true;
          }
        },
      },
      IfStatement(ifPath) {
        const testEval = ifPath.get("test").evaluate();
        if (!testEval.confident) return;
        if (testEval.value) {
          if (t.isBlockStatement(ifPath.node.consequent)) {
            ifPath.replaceWithMultiple(ifPath.node.consequent.body);
          } else {
            ifPath.replaceWith(ifPath.node.consequent);
          }
        } else if (ifPath.node.alternate) {
          if (t.isBlockStatement(ifPath.node.alternate)) {
            ifPath.replaceWithMultiple(ifPath.node.alternate.body);
          } else {
            ifPath.replaceWith(ifPath.node.alternate);
          }
        } else {
          ifPath.remove();
        }
        stats.deadNodesRemoved += 1;
        foldChanged = true;
      },
    });
  }

  return proxyObjectPaths;
}

/**
 * Pass 3：中括号属性访问转标准点号写法（obj["split"] -> obj.split）
 */
function pass3SimplifyMembers(ast, stats) {
  traverse(ast, {
    MemberExpression(memberPath) {
      const { node } = memberPath;
      if (
        node.computed &&
        t.isStringLiteral(node.property) &&
        IDENTIFIER_RE.test(node.property.value) &&
        !RESERVED_WORDS.has(node.property.value)
      ) {
        node.computed = false;
        node.property = t.identifier(node.property.value);
        stats.membersSimplified += 1;
      }
    },
  });
}

/** 从调度数组初始化表达式解析出顺序列表（支持 "3|0|4".split("|") 和 ["3","0","4"]） */
function extractDispatchOrder(initNode) {
  if (
    t.isCallExpression(initNode) &&
    t.isMemberExpression(initNode.callee) &&
    t.isStringLiteral(initNode.callee.object) &&
    getStaticPropName(initNode.callee) === "split" &&
    initNode.arguments.length === 1 &&
    t.isStringLiteral(initNode.arguments[0])
  ) {
    return initNode.callee.object.value.split(initNode.arguments[0].value);
  }
  if (t.isArrayExpression(initNode) && initNode.elements.every((e) => t.isStringLiteral(e))) {
    return initNode.elements.map((e) => e.value);
  }
  return null;
}

/**
 * Pass 4：while (true) { switch (order[idx++]) { ... } } 控制流反平坦化
 */
function pass4UnflattenControlFlow(ast, stats) {
  traverse(ast, {
    WhileStatement(whilePath) {
      const testEval = whilePath.get("test").evaluate();
      if (!testEval.confident || testEval.value !== true) return;
      if (!t.isBlockStatement(whilePath.node.body)) return;

      const bodyStmts = whilePath.node.body.body;
      const switchStmt = bodyStmts.find((s) => t.isSwitchStatement(s));
      if (!switchStmt) return;

      // 匹配 switch (orderArr[stepIdx++])
      const disc = switchStmt.discriminant;
      if (
        !t.isMemberExpression(disc) ||
        !disc.computed ||
        !t.isIdentifier(disc.object) ||
        !t.isUpdateExpression(disc.property) ||
        disc.property.operator !== "++" ||
        !t.isIdentifier(disc.property.argument)
      ) {
        return;
      }

      const orderVarName = disc.object.name;
      const stepVarName = disc.property.argument.name;
      const orderBinding = whilePath.scope.getBinding(orderVarName);
      const stepBinding = whilePath.scope.getBinding(stepVarName);
      if (!orderBinding || !stepBinding) return;
      if (!orderBinding.path.isVariableDeclarator() || !stepBinding.path.isVariableDeclarator()) {
        return;
      }

      const orderList = extractDispatchOrder(orderBinding.path.node.init);
      if (!orderList || orderList.length === 0) return;

      const stepInitEval = stepBinding.path.get("init").evaluate();
      if (!stepInitEval.confident || stepInitEval.value !== 0) return;

      // 建立 case 标签 -> 语句列表映射，剔除末尾用于循环跳转的 continue / break
      const caseMap = new Map();
      for (const switchCase of switchStmt.cases) {
        if (!switchCase.test || !t.isStringLiteral(switchCase.test)) continue;
        const stmts = switchCase.consequent.filter(
          (s, idx, arr) =>
            !(idx === arr.length - 1 && (t.isContinueStatement(s) || t.isBreakStatement(s)))
        );
        caseMap.set(switchCase.test.value, stmts);
      }

      // 按调度顺序拼接成线性顺序代码
      const linearStatements = [];
      for (const caseKey of orderList) {
        if (!caseMap.has(caseKey)) return;
        for (const stmt of caseMap.get(caseKey)) {
          linearStatements.push(t.cloneNode(stmt, true));
        }
      }

      whilePath.replaceWithMultiple(linearStatements);
      orderBinding.path.remove();
      stepBinding.path.remove();
      stats.switchFlattened += 1;
      stats.deadNodesRemoved += 2;
    },
  });
}

/**
 * Pass 5：清理不再被引用的 OB 字符串数组三件套、别名声明与花指令代理对象
 */
function pass5RemoveDeadWrappers(ast, headerInfo, proxyObjectPaths, stats) {
  traverse(ast, {
    Program(programPath) {
      programPath.scope.crawl();

      // 1) 删除已内联完毕的代理对象定义（例如 _0x5c11）
      for (const { varPath, name } of proxyObjectPaths) {
        if (!varPath.node || varPath.removed) continue;
        const binding = varPath.scope.getBinding(name);
        if (!binding || binding.referencePaths.length === 0) {
          varPath.remove();
          stats.deadNodesRemoved += 1;
        }
      }

      // 2) 删除函数内解码器别名（例如 var _0x2b18 = _0x4f20）
      for (const aliasPath of headerInfo.aliasDeclarators) {
        if (!aliasPath.node || aliasPath.removed) continue;
        aliasPath.scope.crawl();
        const binding = aliasPath.scope.getBinding(aliasPath.node.id.name);
        if (!binding || binding.referencePaths.length === 0) {
          aliasPath.remove();
          stats.deadNodesRemoved += 1;
        }
      }

      // 3) 确认 OB 头部三件套已无任何外部引用后再整组移除
      if (headerInfo.header) {
        programPath.scope.crawl();
        const { arrayFnPath, decoderFnPath, rotateIifePath, arrayFnName, decoderFnName, headerSet } =
          headerInfo.header;

        const hasExternalRefs = (name) => {
          const binding = programPath.scope.getBinding(name);
          if (!binding) return false;
          return binding.referencePaths.some(
            (refPath) => !refPath.findParent((p) => headerSet.has(p.node))
          );
        };

        if (!hasExternalRefs(arrayFnName) && !hasExternalRefs(decoderFnName)) {
          if (rotateIifePath && !rotateIifePath.removed) {
            rotateIifePath.remove();
            stats.deadNodesRemoved += 1;
          }
          if (decoderFnPath && !decoderFnPath.removed) {
            decoderFnPath.remove();
            stats.deadNodesRemoved += 1;
          }
          if (arrayFnPath && !arrayFnPath.removed) {
            arrayFnPath.remove();
            stats.deadNodesRemoved += 1;
          }
        }
      }

      programPath.stop();
    },
  });
}

/**
 * 对源码执行完整 5-Pass AST 反混淆，返回还原后的代码与统计指标。
 *
 * @param {string} sourceCode
 */
function deobfuscateSource(sourceCode) {
  const ast = parser.parse(sourceCode, {
    sourceType: "unambiguous",
    allowReturnOutsideFunction: true,
  });

  const astNodesBefore = countAstNodes(ast);
  const linesBefore = sourceCode.trim().split(/\r?\n/).length;

  const stats = {
    stringsDecoded: 0,
    literalsNormalized: 0,
    proxiesInlined: 0,
    constantsFolded: 0,
    membersSimplified: 0,
    switchFlattened: 0,
    deadNodesRemoved: 0,
    astNodesBefore,
    astNodesAfter: 0,
    linesBefore,
    linesAfter: 0,
  };

  // 执行 5 个顺序 Pass
  const headerInfo = pass1DecodeStringArrayAndLiterals(ast, stats);
  const proxyObjectPaths = pass2InlineProxiesAndFoldConstants(ast, stats);
  pass3SimplifyMembers(ast, stats);
  pass4UnflattenControlFlow(ast, stats);
  pass5RemoveDeadWrappers(ast, headerInfo, proxyObjectPaths, stats);

  const output = generate(ast, {
    comments: false,
    compact: false,
    jsescOption: { minimal: true },
  });

  const cleanCode =
    "// [L9 AST Deobfuscated Output - generated by deobf_pipeline.js]\n" +
    output.code +
    "\n";

  const cleanAst = parser.parse(cleanCode, {
    sourceType: "unambiguous",
    allowReturnOutsideFunction: true,
  });
  stats.astNodesAfter = countAstNodes(cleanAst);
  stats.linesAfter = cleanCode.trim().split(/\r?\n/).length;

  return {
    code: cleanCode,
    stats,
  };
}

/**
 * 读取输入文件执行反混淆；若指定 outPath 则落盘写出（由调用方决定目录，例如 os.tmpdir()）。
 */
function deobfuscateFile(inPath, outPath = null) {
  const absIn = path.resolve(inPath);
  const rawCode = fs.readFileSync(absIn, "utf8");
  const result = deobfuscateSource(rawCode);
  if (outPath) {
    const absOut = path.resolve(outPath);
    fs.writeFileSync(absOut, result.code, "utf8");
  }
  return result;
}

function parseCliArgs(argv) {
  let inFile = null;
  let outFile = null;
  let jsonMode = false;
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--in" || arg === "-i") inFile = argv[++i];
    else if (arg === "--out" || arg === "-o") outFile = argv[++i];
    else if (arg === "--json") jsonMode = true;
  }
  return { inFile, outFile, jsonMode };
}

module.exports = {
  deobfuscateSource,
  deobfuscateFile,
};

if (require.main === module) {
  const args = parseCliArgs(process.argv.slice(2));
  const defaultInput = path.join(__dirname, "obfuscated_target.js");
  const targetInput = args.inFile ? path.resolve(args.inFile) : defaultInput;

  const { code, stats } = deobfuscateFile(targetInput, args.outFile);

  if (args.jsonMode) {
    console.log(JSON.stringify({ ok: true, stats, outFile: args.outFile || null }));
  } else {
    console.log("[L9 AST Deobfuscation Pipeline] 5-Pass 还原完成");
    console.log(
      `  代码规模变化 : 行数 ${stats.linesBefore} -> ${stats.linesAfter} | AST节点 ${stats.astNodesBefore} -> ${stats.astNodesAfter}`
    );
    console.log(
      `  各 Pass 战果 : 字符串解码=${stats.stringsDecoded} | 花指令内联=${stats.proxiesInlined} | 常量折叠=${stats.constantsFolded} | 点号清理=${stats.membersSimplified} | 控制流拉平=${stats.switchFlattened} | 死代码清理=${stats.deadNodesRemoved}`
    );
    if (args.outFile) {
      console.log(`  已写出路径   : ${path.resolve(args.outFile)}`);
    } else {
      console.log("  预览（还原后的核心函数片段）:");
      const previewLines = code.trim().split(/\r?\n/).slice(0, 20);
      for (const line of previewLines) {
        console.log("    " + line);
      }
    }
  }
}
