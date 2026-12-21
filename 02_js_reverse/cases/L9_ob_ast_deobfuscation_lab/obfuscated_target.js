/**
 * ============================================================================
 * L9 实战靶标：典型 OB（JavaScript Obfuscator）多维混淆签名脚本
 * ============================================================================
 *
 * 本文件模拟真实爬虫逆向中高频遇到的 5 层 OB 混淆保护：
 *   1. 字符串数组 + 自旋转 IIFE + 偏移量解码函数（_0x3a91 / _0x4f20 + 函数内别名 _0x2b18）
 *   2. 十六进制 / Unicode 转义字面量（\x73\x68...、\u5b89\u5168...、0x5a、!![]）
 *   3. 花指令代理对象（_0x5c11 包装常量、二元运算、函数调用与伪分支判断）
 *   4. 属性中括号动态访问（Object["keys"]、crypto["createHash"]、arr["split"]）
 *   5. while (true) + switch 控制流平坦化（把顺序逻辑打散成 "3|0|4|1|5|2" 乱序状态机）
 *
 * 直接运行：
 *   node 02_js_reverse/cases/L9_ob_ast_deobfuscation_lab/obfuscated_target.js
 * 还原流水线：
 *   node 02_js_reverse/cases/L9_ob_ast_deobfuscation_lab/deobf_pipeline.js
 */

"use strict";

var _0xcrypto = require("crypto");

// 【混淆层 1A】大字符串数组（源码里故意提前偏移 4 位，靠下方自执行函数运行时旋正）
function _0x3a91() {
  var _0xlist = [
    "45b",
    "19c",
    "\u5b89\u5168\u7b7e\u540d",
    "|",
    "keys",
    "sort",
    "map",
    "join",
    "\x73\x68\x61\x32\x35\x36",
    "\x63\x72\x65\x61\x74\x65\x48\x61\x73\x68",
    "update",
    "digest",
    "\x68\x65\x78",
    "slice",
    "split",
    "\x33\x7c\x30\x7c\x34\x7c\x31\x7c\x35\x7c\x32",
    "\x76\x32\x5f",
    "\x6f\x62\x5f\x6c\x61\x62\x5f\x73\x61\x6c\x74\x5f\x32\x30\x32\x36",
    "sig_",
    "127a",
  ];
  _0x3a91 = function () {
    return _0xlist;
  };
  return _0x3a91();
}

// 【混淆层 1B】带固定偏移量（0x100）的索引解码函数
function _0x4f20(_0xidx, _0xpad) {
  var _0xarr = _0x3a91();
  _0x4f20 = function (_0xi) {
    _0xi = _0xi - 0x100;
    return _0xarr[_0xi];
  };
  return _0x4f20(_0xidx, _0xpad);
}

// 【混淆层 1C】字符串数组自旋转校验 IIFE（直到校验值 === 0x118 才停止旋转）
(function (_0xarrFn, _0xtarget) {
  var _0xdec = _0x4f20;
  var _0xarr = _0xarrFn();
  while (!![]) {
    try {
      var _0xval =
        parseInt(_0xdec(0x10f)) * 0x2 +
        parseInt(_0xdec(0x110)) -
        parseInt(_0xdec(0x111));
      if (_0xval === _0xtarget) {
        break;
      } else {
        _0xarr.push(_0xarr.shift());
      }
    } catch (_0xe) {
      _0xarr.push(_0xarr.shift());
    }
  }
})(_0x3a91, 0x118);

function _0xmixMask(_0xlen, _0xseed) {
  return (_0xlen ^ _0xseed) + (0x8 + 0x8);
}

/**
 * 核心签名入口（经过 OB 全套混淆 + while-switch 控制流平坦化）
 * @param {Record<string, string|number>} params
 */
function signPayload(params) {
  var _0x2b18 = _0x4f20;

  // 【混淆层 3】花指令代理对象：把字符串常量、加号、异或、比较、函数调用全部藏进对象
  var _0x5c11 = {
    pFlow: _0x2b18(0x10b),
    pSep: _0x2b18(0x113),
    pAlg: _0x2b18(0x104),
    pHex: _0x2b18(0x108),
    pVer: _0x2b18(0x10c),
    pSalt: _0x2b18(0x10d),
    pSig: _0x2b18(0x10e),
    pLabel: _0x2b18(0x112),
    pAmp: "\x26",
    pEq: "\x3d",
    kAdd: function (_0xa, _0xb) {
      return _0xa + _0xb;
    },
    kEq: function (_0xa, _0xb) {
      return _0xa === _0xb;
    },
    kCall2: function (_0xfn, _0xa, _0xb) {
      return _0xfn(_0xa, _0xb);
    },
  };

  // 【混淆层 5】控制流平坦化调度器：真实执行顺序为 3 -> 0 -> 4 -> 1 -> 5 -> 2
  var _0xflow = _0x5c11["pFlow"][_0x2b18(0x10a)](_0x5c11["pSep"]);
  var _0xstep = 0x0;
  var _0xkeys;
  var _0xcanon;
  var _0xmask;
  var _0xsalted;
  var _0xdigest;
  var _0xsig;

  while (!![]) {
    switch (_0xflow[_0xstep++]) {
      case "0":
        _0xcanon = _0xkeys[_0x2b18(0x102)](function (_0xk) {
          return _0x5c11["kAdd"](
            _0x5c11["kAdd"](_0xk, _0x5c11["pEq"]),
            String(params[_0xk])
          );
        })[_0x2b18(0x103)](_0x5c11["pAmp"]);
        continue;

      case "1":
        _0xdigest = _0xcrypto[_0x2b18(0x105)](_0x5c11["pAlg"])[_0x2b18(0x106)](
          _0xsalted
        )[_0x2b18(0x107)](_0x5c11["pHex"]);
        continue;

      case "2":
        return {
          sign: _0xsig,
          canonical: _0xcanon,
          digest_prefix: _0xdigest[_0x2b18(0x109)](0x0, 0xc),
          checksum: _0xmask,
          label: _0x5c11["pLabel"],
        };

      case "3":
        if (_0x5c11["kEq"]("\x64\x65\x61\x64", "\x6c\x69\x76\x65")) {
          return { sign: "fake_dead_branch" };
        }
        _0xkeys = Object[_0x2b18(0x100)](params || {})[_0x2b18(0x101)]();
        continue;

      case "4":
        _0xmask = _0x5c11["kCall2"](_0xmixMask, _0xcanon["length"], 0x5a);
        _0xsalted = _0x5c11["kAdd"](
          _0x5c11["kAdd"](
            _0x5c11["kAdd"](_0x5c11["pVer"], _0xcanon),
            _0x5c11["kAdd"](_0x5c11["pSep"], _0x5c11["pSalt"])
          ),
          _0x5c11["kAdd"](_0x5c11["pSep"], String(_0xmask))
        );
        continue;

      case "5":
        _0xsig = _0x5c11["kAdd"](
          _0x5c11["pSig"],
          _0xdigest[_0x2b18(0x109)](0x0, 0x10 + 0x10)
        );
        continue;
    }
    break;
  }
}

module.exports = {
  signPayload,
};

if (require.main === module) {
  var sample = signPayload({ page: 1, keyword: "python", ts: 1700000000 });
  console.log("[L9 obfuscated_target] 示例签名输出:", JSON.stringify(sample));
}
