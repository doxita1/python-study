/**
 * Drill 6 配套轻度 OB 混淆 + 逗号表达式签名模块（static/obf_drill.js）
 *
 * 【Chrome DevTools 实操目标】
 *   1. 在 Sources 面板打开本文件并点击左下角 `{}` Pretty-Print（如未展开）；
 *   2. 在核心函数内下断点并点击页面「发起 Drill 6 混淆签名请求」；
 *   3. 断住后在 Console 直接输入 `_0x3f(0)`、`_0x3f(1)`、`(_0xstep)` 实时求值，
 *      无需手算混淆数组即可秒懂真实拼接公式与盐值！
 */

(function (globalObj) {
  "use strict";

  // 旋转字符串数组（还原后为 ["obf6", "|", "ob_salt_99", "sha256Hex", "slice"]）
  var _0x9a1c = ["slice", "obf6", "|", "ob_salt_99", "sha256Hex"];
  (function (_0xarr, _0xshift) {
    while (--_0xshift) {
      _0xarr.push(_0xarr.shift());
    }
  })(_0x9a1c, 2);

  function _0x3f(_0xidx) {
    return _0x9a1c[_0xidx];
  }

  function _0xsign6(_0xuid, _0xts) {
    var _0xsep, _0xhead, _0xsalt, _0xraw, _0xcore;
    return (
      (_0xhead = _0x3f(0)),
      (_0xsep = _0x3f(1)),
      (_0xsalt = _0x3f(2)),
      (_0xcore = globalObj.PlaygroundCore),
      (_0xraw = _0xhead + _0xsep + _0xuid + _0xsep + _0xts + _0xsep + _0xsalt),
      _0xcore[_0x3f(3)](_0xraw)[_0x3f(4)](0, 36)
    );
  }

  async function runDrill6(uid) {
    var outEl = document.getElementById("outDrill6");
    var ts = String(Math.floor(Date.now() / 1000));
    var sign = _0xsign6(uid, ts);
    var resp = await fetch(
      "/api/drill6/obf-sign?uid=" + encodeURIComponent(uid) + "&ts=" + encodeURIComponent(ts),
      { headers: { "X-Obf-Sign": sign } }
    );
    var data = await resp.json();
    outEl.textContent =
      "HTTP " + resp.status + "\nX-Obf-Sign = " + sign + "\n\n" + JSON.stringify(data, null, 2);
  }

  globalObj.PlaygroundObf = {
    computeDrill6Sign: _0xsign6,
    runDrill6: runDrill6,
  };

  if (typeof document !== "undefined") {
    document.addEventListener("DOMContentLoaded", function () {
      var b6 = document.getElementById("btnDrill6");
      if (b6) {
        b6.addEventListener("click", function () {
          var uid = (document.getElementById("d6Uid").value || "u_10086").trim();
          runDrill6(uid);
        });
      }
    });
  }
})(typeof window !== "undefined" ? window : globalThis);
