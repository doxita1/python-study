/**
 * L65 — 多层混淆目标签名模块（用于配合 toolkit/ast_workbench.js 7-Pass 反混淆与 Golden Fixture 回归质检）
 *
 * 本脚本仅依赖 Node.js 内置 crypto 模块（复制到系统临时目录后依然可直接运行），
 * 刻意包含 7 种经典前端代码混淆手法：
 *   1. 字符串池数组（string-array）
 *   2. 十六进制与 Unicode 转义字面量（hex-unicode）
 *   3. 常量拼接 / 算术 / 布尔惯用法（const-fold: ![] / !![] / 0x10 + 0x10）
 *   4. 方括号动态属性访问（member-dot: obj["split"] / Object["keys"]）
 *   5. 逗号表达式语句链（seq-split）
 *   6. 死分支与常量三元（dead-branch）
 *   7. while-switch 控制流平坦化（ctrl-flow）
 */

"use strict";

const _0xstr = [
  "\x68\x6d\x61\x63\x5f\x71\x61\x5f\x73\x61\x6c\x74\x5f\x32\x30\x32\x36",
  "\x73\x68\x61\x32\x35\x36",
  "\u0068\u0065\u0078",
  "\x6b\x65\x79\x73",
  "\x73\x6f\x72\x74",
  "\x6a\x6f\x69\x6e",
  "\x63\x72\x65\x61\x74\x65\x48\x6d\x61\x63",
  "\x75\x70\x64\x61\x74\x65",
  "\x64\x69\x67\x65\x73\x74",
  "\x73\x6c\x69\x63\x65",
  "\x71\x61\x5f\x76\x32\x5f",
  "\x73\x70\x6c\x69\x74",
];

const _crypto = require("\x63\x72\x79\x70\x74\x6f");

function signRequest(params, ts, nonce) {
  let _secret = "";
  let _ver = "";
  let _sortedKeys = [];
  let _pairs = [];
  let _base = "";
  let _mac = "";
  let _flag = void 0;

  if (![]) {
    _secret = "decoy_fake_secret_never_used";
    _ver = "v0";
  }

  _secret = _0xstr[0], _ver = !![] ? "v" + "2" : "v9", _flag = 0x10 + 0x10;

  const _order = "2|0|3|1"[_0xstr[11]]("|");
  let _idx = 0x0;
  while (true) {
    switch (_order[_idx++]) {
      case "0":
        for (let _i = 0x0; _i < _sortedKeys["length"]; _i++) {
          const _k = _sortedKeys[_i];
          _pairs["push"](_k + "=" + String(params[_k]));
        }
        continue;
      case "1":
        _mac = _crypto[_0xstr[6]](_0xstr[1], _secret)
          [_0xstr[7]](_base, "\x75\x74\x66\x38")
          [_0xstr[8]](_0xstr[2])
          [_0xstr[9]](0x0, _flag);
        continue;
      case "2":
        _sortedKeys = Object[_0xstr[3]](params || {})[_0xstr[4]]();
        continue;
      case "3":
        _base =
          _pairs[_0xstr[5]]("&") +
          "|ts=" +
          String(ts) +
          "|nonce=" +
          String(nonce) +
          "|ver=" +
          _ver;
        continue;
    }
    break;
  }

  if (false) {
    return "broken_dead_branch";
  }

  return _0xstr[10] + _mac;
}

module.exports = {
  signRequest,
};

if (require.main === module) {
  const sampleSig = signRequest({ page: 1, kw: "咖啡豆", sort: "desc" }, 1760000000, "n001");
  if (!sampleSig.startsWith("qa_v2_") || sampleSig.length !== 38) {
    throw new Error("混淆签名自测格式异常");
  }
  console.log("[L65 obf_client_target.js] 7层混淆目标签名引擎自测 PASS");
  console.log(`  sample_sign=${sampleSig}`);
}
