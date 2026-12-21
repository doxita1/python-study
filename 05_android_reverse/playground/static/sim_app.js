/**
 * 零真机离线安卓 & iOS 逆向仿真工作台前端交互逻辑（static/sim_app.js）
 * 100% 纯浏览器原生 JS（零外部 CDN、支持 node --check 语法校验）。
 */

(function (globalObj) {
  "use strict";

  // --------------------------------------------------------------------------
  // 纯 JS RFC-1321 MD5（供 Drill 1 在浏览器离线直接计算 X-App-Md5）
  // --------------------------------------------------------------------------
  function utf8Bytes(str) {
    return Array.from(new TextEncoder().encode(str));
  }

  function md5Hex(inputStr) {
    const bytes = utf8Bytes(inputStr);
    const bitLen = bytes.length * 8;
    bytes.push(0x80);
    while (bytes.length % 64 !== 56) bytes.push(0);
    for (let i = 0; i < 8; i += 1) {
      bytes.push((bitLen / Math.pow(2, i * 8)) & 0xff);
    }

    const s = [
      7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
      5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20,
      4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
      6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];
    const K = new Uint32Array(64);
    for (let i = 0; i < 64; i += 1) {
      K[i] = Math.floor(Math.abs(Math.sin(i + 1)) * 4294967296) >>> 0;
    }

    let a0 = 0x67452301;
    let b0 = 0xefcdab89;
    let c0 = 0x98badcfe;
    let d0 = 0x10325476;

    for (let offset = 0; offset < bytes.length; offset += 64) {
      const M = new Uint32Array(16);
      for (let j = 0; j < 16; j += 1) {
        const idx = offset + j * 4;
        M[j] =
          (bytes[idx] |
            (bytes[idx + 1] << 8) |
            (bytes[idx + 2] << 16) |
            (bytes[idx + 3] << 24)) >>> 0;
      }
      let A = a0;
      let B = b0;
      let C = c0;
      let D = d0;
      for (let i = 0; i < 64; i += 1) {
        let F;
        let g;
        if (i < 16) {
          F = (B & C) | (~B & D);
          g = i;
        } else if (i < 32) {
          F = (D & B) | (~D & C);
          g = (5 * i + 1) % 16;
        } else if (i < 48) {
          F = B ^ C ^ D;
          g = (3 * i + 5) % 16;
        } else {
          F = C ^ (B | ~D);
          g = (7 * i) % 16;
        }
        const sum = (F + A + K[i] + M[g]) >>> 0;
        A = D;
        D = C;
        C = B;
        const shift = s[i];
        B = (B + (((sum << shift) | (sum >>> (32 - shift))) >>> 0)) >>> 0;
      }
      a0 = (a0 + A) >>> 0;
      b0 = (b0 + B) >>> 0;
      c0 = (c0 + C) >>> 0;
      d0 = (d0 + D) >>> 0;
    }

    const toLeHex = (v) =>
      [v & 0xff, (v >>> 8) & 0xff, (v >>> 16) & 0xff, (v >>> 24) & 0xff]
        .map((b) => b.toString(16).padStart(2, "0"))
        .join("");
    return toLeHex(a0) + toLeHex(b0) + toLeHex(c0) + toLeHex(d0);
  }

  function calcDrill1Md5(page, ts) {
    return md5Hex(`page=${page}&ts=${ts}&salt=android_sim_salt_1`);
  }

  function setOut(id, status, data) {
    const el = document.getElementById(id);
    if (!el) return;
    el.textContent = `HTTP ${status}\n${JSON.stringify(data, null, 2)}`;
  }

  async function postJson(url, payload) {
    const resp = await fetch(url, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    return { status: resp.status, data: await resp.json() };
  }

  async function runDrill1Triage() {
    const resp = await fetch("/api/drill1/apk-triage");
    setOut("outDrill1", resp.status, await resp.json());
  }

  async function runDrill1Verify(withSign) {
    const page = (document.getElementById("d1Page").value || "1").trim();
    const ts = String(Math.floor(Date.now() / 1000));
    const headers = withSign ? { "X-App-Md5": calcDrill1Md5(page, ts) } : {};
    const resp = await fetch(`/api/drill1/verify-sign?page=${encodeURIComponent(page)}&ts=${encodeURIComponent(ts)}`, {
      headers,
    });
    setOut("outDrill1", resp.status, await resp.json());
  }

  async function runDrill2(mode) {
    const text = (document.getElementById("d2Text").value || "安卓逆向").trim();
    const res = await postJson("/api/drill2/smali-step", { text, mode });
    setOut("outDrill2", res.status, res.data);
  }

  async function runDrill3(base64Mode) {
    const res = await postJson("/api/drill3/algo-helper", { base64_mode: base64Mode });
    setOut("outDrill3", res.status, res.data);
  }

  async function runDrill4(endian) {
    const uid = (document.getElementById("d4Uid").value || "u_arm64").trim();
    const ts = String(Math.floor(Date.now() / 1000));
    const res = await postJson("/api/drill4/native-so", { uid, ts, endian });
    setOut("outDrill4", res.status, res.data);
  }

  async function runDrill5() {
    const boxes = document.querySelectorAll(".d5cb:checked");
    const patched = Array.from(boxes).map((el) => el.value);
    const res = await postJson("/api/drill5/unidbg-patch", { patched, page: 1 });
    setOut("outDrill5", res.status, res.data);
  }

  async function runDrill6(useRpc) {
    const platform = document.getElementById("d6Platform").value || "android";
    const ts = String(Math.floor(Date.now() / 1000));
    let headers = {};
    if (useRpc) {
      const rpcRes = await postJson("/rpc/sign", { platform, page: "1", ts });
      headers = { "X-Mobile-Rpc-Sign": rpcRes.data.token };
    }
    const resp = await fetch(
      `/api/drill6/rpc-console?platform=${encodeURIComponent(platform)}&page=1&ts=${encodeURIComponent(ts)}`,
      { headers }
    );
    setOut("outDrill6", resp.status, await resp.json());
  }

  async function runDrill7(jsonMode, stripGrpcPrefix) {
    const keyword = (document.getElementById("d7Keyword").value || "旗舰耳机").trim();
    const res = await postJson("/api/drill7/flutter-grpc", {
      keyword,
      json_mode: jsonMode,
      strip_grpc_prefix: stripGrpcPrefix,
    });
    setOut("outDrill7", res.status, res.data);
  }

  async function runDrill8(sliceMode) {
    const res = await postJson("/api/drill8/swift-keychain", { slice_mode: sliceMode });
    setOut("outDrill8", res.status, res.data);
  }

  globalObj.AndroidSim = { md5Hex, calcDrill1Md5 };

  if (typeof document !== "undefined") {
    document.addEventListener("DOMContentLoaded", () => {
      const bind = (id, fn) => {
        const el = document.getElementById(id);
        if (el) el.addEventListener("click", fn);
      };
      bind("btnTheme", () => document.body.classList.toggle("light"));
      bind("btnDrill1Triage", () => runDrill1Triage());
      bind("btnDrill1Bad", () => runDrill1Verify(false));
      bind("btnDrill1Ok", () => runDrill1Verify(true));
      bind("btnDrill2Bad", () => runDrill2("unsigned_bug"));
      bind("btnDrill2Ok", () => runDrill2("signed"));
      bind("btnDrill3Bad", () => runDrill3("DEFAULT_WRAP"));
      bind("btnDrill3Ok", () => runDrill3("NO_WRAP"));
      bind("btnDrill4Bad", () => runDrill4("big"));
      bind("btnDrill4Ok", () => runDrill4("little"));
      bind("btnDrill5Run", () => runDrill5());
      bind("btnDrill6Bad", () => runDrill6(false));
      bind("btnDrill6Ok", () => runDrill6(true));
      bind("btnDrill7BadJson", () => runDrill7("python_default_bug", true));
      bind("btnDrill7BadGrpc", () => runDrill7("dart_compact_utf8", false));
      bind("btnDrill7Ok", () => runDrill7("dart_compact_utf8", true));
      bind("btnDrill8BadSlice", () => runDrill8("wrong_order_bug"));
      bind("btnDrill8BadTag", () => runDrill8("tampered_tag_bug"));
      bind("btnDrill8Ok", () => runDrill8("combined_exact"));
    });
  }
})(typeof window !== "undefined" ? window : globalThis);
