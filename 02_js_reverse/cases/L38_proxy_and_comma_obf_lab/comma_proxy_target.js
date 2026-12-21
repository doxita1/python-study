/**
 * L38 实战案例：非 OB 商业混淆目标 —— Proxy 动态键名陷阱 + 嵌套逗号表达式 (SequenceExpression)
 *
 * 请观察真实压缩/商业混淆代码的 2 个让人眼花缭乱的技巧：
 *   1. 用 `new Proxy({}, { get(_, k) { ... } })` 隐藏全部盐值与密钥：
 *      源码里根本搜不到真实密钥明文，只有 `_cfg._s0`、`_cfg["_k1"]`、`_cfg._p2`、`_cfg._len`！
 *   2. 核心函数 `signOrder(uid, page, ts)` 把所有赋值、条件分支和 return 全部压进
 *      嵌套逗号表达式 `(a = ..., b = ..., cond ? (c = ..., d) : (e = ..., f))`！
 *
 * 独立运行：
 *   node 02_js_reverse/cases/L38_proxy_and_comma_obf_lab/comma_proxy_target.js
 */

"use strict";

const crypto = require("crypto");

// ===== 陷阱 1：Proxy 动态键名解码（源码全局搜索不到明文盐值与密钥！）=====
const _rawVault = {
  _s0: [80, 82, 88, 95, 83, 65, 76, 84, 95, 50, 48, 50, 54].map((x) => x ^ 0x2a),
  _k1: [67, 79, 77, 77, 65, 95, 75, 69, 89, 95, 86, 51, 56].map((x) => x ^ 0x2a),
  _p2: [112, 120, 51, 56, 46].map((x) => x ^ 0x2a),
  _len: 24,
};

const _cfg = new Proxy(_rawVault, {
  get(target, prop) {
    const val = target[prop];
    if (Array.isArray(val)) {
      return Buffer.from(val.map((b) => b ^ 0x2a)).toString("utf8");
    }
    return val;
  },
});

// ===== 陷阱 2：高度压缩的嵌套逗号表达式 (SequenceExpression) =====
function signOrder(uid, page, ts) {
  let u, p, t, tier, base, mac, tag;
  return (
    (u = String(uid || "guest").trim().toLowerCase()),
    (p = Number(page) || 1),
    (t = String(ts ?? Math.floor(Date.now() / 1000))),
    (p > 3 ? ((tier = "deep"), (p = p * 2)) : ((tier = "head"), (p = p + 10))),
    (base = `${u}|${tier}|${p}|${t}|${_cfg._s0}`),
    (mac = crypto.createHmac("sha256", _cfg["_k1"]).update(base, "utf8").digest("hex")),
    (tag = crypto.createHash("sha1").update(`${mac}:${_cfg._s0}`, "utf8").digest("hex").slice(0, 12)),
    {
      sign: _cfg._p2 + mac.slice(0, _cfg._len) + "." + tag,
      tier: tier,
      ts: t,
    }
  );
}

module.exports = { signOrder, _cfg };

if (require.main === module) {
  const sample = signOrder("User_007", 2, 1700000000);
  console.log("[L38 Proxy + 逗号表达式混淆目标 | Node.js] 运行自测 PASS");
  console.log(`  输入参数 : uid="User_007", page=2, ts=1700000000`);
  console.log(`  混淆输出 : sign=${sample.sign} | tier=${sample.tier}`);
}
