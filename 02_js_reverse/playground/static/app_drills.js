/**
 * ============================================================================
 * 本地 Chrome F12 实操演练靶场前端脚本（static/app_drills.js）
 * ============================================================================
 * 100% 离线纯 JS 实现（零 CDN 依赖），包含：
 *   - 教学用同步纯 JS SHA-256（方便 XHR 断点同步跟栈）
 *   - Drill 1: XHR 动态 Header (X-Token + X-Ts)
 *   - Drill 2: 流式加密响应体 -> decryptDrill2Response -> JSON.parse()
 *   - Drill 3: /session-init -> localStorage(_sec_k) + document.cookie(_demo_v) -> fetch(/orders)
 */

(function (globalObj) {
  "use strict";

  // --------------------------------------------------------------------------
  // 零依赖纯 JS 同步 SHA-256（与 Python hashlib.sha256 100% 逐字节一致）
  // --------------------------------------------------------------------------
  const SHA256_K = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
  ];

  function rotr(x, n) {
    return (x >>> n) | (x << (32 - n));
  }

  function utf8ToBytes(str) {
    if (typeof TextEncoder !== "undefined") {
      return new TextEncoder().encode(String(str));
    }
    return Uint8Array.from(Buffer.from(String(str), "utf8"));
  }

  function bytesToUtf8(bytes) {
    if (typeof TextDecoder !== "undefined") {
      return new TextDecoder("utf-8").decode(bytes);
    }
    return Buffer.from(bytes).toString("utf8");
  }

  function sha256Bytes(input) {
    const data = input instanceof Uint8Array ? input : utf8ToBytes(input);
    const bitLen = data.length * 8;
    const padLen = ((data.length + 9 + 63) & ~63);
    const buf = new Uint8Array(padLen);
    buf.set(data);
    buf[data.length] = 0x80;
    const view = new DataView(buf.buffer);
    view.setUint32(padLen - 8, Math.floor(bitLen / 0x100000000), false);
    view.setUint32(padLen - 4, bitLen >>> 0, false);

    let h0 = 0x6a09e667;
    let h1 = 0xbb67ae85;
    let h2 = 0x3c6ef372;
    let h3 = 0xa54ff53a;
    let h4 = 0x510e527f;
    let h5 = 0x9b05688c;
    let h6 = 0x1f83d9ab;
    let h7 = 0x5be0cd19;

    const w = new Uint32Array(64);
    for (let offset = 0; offset < padLen; offset += 64) {
      for (let i = 0; i < 16; i += 1) {
        w[i] = view.getUint32(offset + i * 4, false);
      }
      for (let i = 16; i < 64; i += 1) {
        const s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >>> 3);
        const s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >>> 10);
        w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
      }

      let a = h0;
      let b = h1;
      let c = h2;
      let d = h3;
      let e = h4;
      let f = h5;
      let g = h6;
      let h = h7;

      for (let i = 0; i < 64; i += 1) {
        const S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
        const ch = (e & f) ^ (~e & g);
        const temp1 = (h + S1 + ch + SHA256_K[i] + w[i]) >>> 0;
        const S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
        const maj = (a & b) ^ (a & c) ^ (b & c);
        const temp2 = (S0 + maj) >>> 0;

        h = g;
        g = f;
        f = e;
        e = (d + temp1) >>> 0;
        d = c;
        c = b;
        b = a;
        a = (temp1 + temp2) >>> 0;
      }

      h0 = (h0 + a) >>> 0;
      h1 = (h1 + b) >>> 0;
      h2 = (h2 + c) >>> 0;
      h3 = (h3 + d) >>> 0;
      h4 = (h4 + e) >>> 0;
      h5 = (h5 + f) >>> 0;
      h6 = (h6 + g) >>> 0;
      h7 = (h7 + h) >>> 0;
    }

    const out = new Uint8Array(32);
    const outView = new DataView(out.buffer);
    [h0, h1, h2, h3, h4, h5, h6, h7].forEach((val, idx) => outView.setUint32(idx * 4, val, false));
    return out;
  }

  function sha256Hex(str) {
    const digest = sha256Bytes(str);
    return Array.from(digest, (b) => b.toString(16).padStart(2, "0")).join("");
  }

  function base64ToBytes(b64) {
    if (typeof atob === "function") {
      const bin = atob(b64);
      const out = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i += 1) out[i] = bin.charCodeAt(i);
      return out;
    }
    return Uint8Array.from(Buffer.from(b64, "base64"));
  }

  // --------------------------------------------------------------------------
  // Drill 1：XHR 断点 + Call Stack 定位（X-Token / X-Ts）
  // --------------------------------------------------------------------------
  function buildDrill1Signature(page, ts) {
    const salt = "f12_xhr_lab";
    const raw = `drill1|page=${page}|ts=${ts}|salt=${salt}`;
    return sha256Hex(raw);
  }

  function runDrill1(page) {
    const outEl = document.getElementById("outDrill1");
    const ts = String(Math.floor(Date.now() / 1000));
    const token = buildDrill1Signature(page, ts);

    const xhr = new XMLHttpRequest();
    xhr.open("GET", `/api/drill1/products?page=${encodeURIComponent(page)}`, true);
    xhr.setRequestHeader("X-Ts", ts);
    xhr.setRequestHeader("X-Token", token);
    xhr.onreadystatechange = function () {
      if (xhr.readyState === 4) {
        outEl.textContent = `HTTP ${xhr.status}\nX-Token: ${token}\n\n${xhr.responseText}`;
      }
    };
    xhr.send();
  }

  // --------------------------------------------------------------------------
  // Drill 2：加密响应体 -> 流解密 -> JSON.parse()（练 JSON.parse Hook）
  // --------------------------------------------------------------------------
  function decryptDrill2Response(cipherB64, nonce) {
    const cipherBytes = base64ToBytes(cipherB64);
    const plainBytes = new Uint8Array(cipherBytes.length);
    let offset = 0;
    let blockIdx = 0;
    while (offset < cipherBytes.length) {
      const keyBlock = sha256Bytes(`drill2_stream_key_2026|${nonce}|${blockIdx}`);
      for (let i = 0; i < keyBlock.length && offset < cipherBytes.length; i += 1) {
        plainBytes[offset] = cipherBytes[offset] ^ keyBlock[i];
        offset += 1;
      }
      blockIdx += 1;
    }
    const plainJsonText = bytesToUtf8(plainBytes);
    // 关键观察点：在 Console 中开启 DevHooks.hookJSON("quotes", true) 会在此处精准命中！
    return JSON.parse(plainJsonText);
  }

  async function runDrill2() {
    const outEl = document.getElementById("outDrill2");
    const resp = await fetch("/api/drill2/quotes", {
      headers: { "X-Drill2-Client": "browser-lab" },
    });
    const envelope = await resp.json();
    if (!resp.ok) {
      outEl.textContent = `HTTP ${resp.status}\n${JSON.stringify(envelope, null, 2)}`;
      return;
    }
    const decodedObj = decryptDrill2Response(envelope.cipher, envelope.nonce);
    outEl.textContent =
      `HTTP ${resp.status}\nNetwork 看到的密文前 48 字符: ${envelope.cipher.slice(0, 48)}...\n\n` +
      `前端解密并 JSON.parse 后的明文:\n${JSON.stringify(decodedObj, null, 2)}`;
  }

  // --------------------------------------------------------------------------
  // Drill 3：Cookie + localStorage 初始化动态密钥链
  // --------------------------------------------------------------------------
  function readCookieValue(name) {
    const pairs = document.cookie.split(";").map((s) => s.trim());
    for (const pair of pairs) {
      if (pair.startsWith(name + "=")) {
        return pair.slice(name.length + 1);
      }
    }
    return "";
  }

  async function runDrill3(page) {
    const outEl = document.getElementById("outDrill3");
    // Step 1: 拉取初始化种子
    const initResp = await fetch("/api/drill3/session-init", { method: "POST" });
    const initData = await initResp.json();
    const seed = initData.seed;
    const ts = String(Math.floor(Date.now() / 1000));

    // Step 2: 派生密钥写入 localStorage，派生校验令牌写入 document.cookie
    const secKey = sha256Hex(`${seed}|storage_kdf`).slice(0, 32);
    const cookieToken = sha256Hex(`${seed}|${ts}|cookie_salt`).slice(0, 32);
    localStorage.setItem("_sec_k", secKey);
    document.cookie = `_demo_v=${cookieToken}; path=/`;

    // Step 3: 从 localStorage 和 Cookie 读回状态并组装最终签名
    const storedKey = localStorage.getItem("_sec_k") || "";
    const activeCookie = readCookieValue("_demo_v");
    const orderSign = sha256Hex(`${storedKey}|${activeCookie}|${page}`);

    const orderResp = await fetch(`/api/drill3/orders?page=${encodeURIComponent(page)}`, {
      headers: {
        "X-Drill3-Seed": seed,
        "X-Drill3-Ts": ts,
        "X-Order-Sign": orderSign,
      },
    });
    const orderData = await orderResp.json();
    outEl.textContent =
      `HTTP ${orderResp.status}\n` +
      `localStorage._sec_k = ${storedKey}\n` +
      `Cookie _demo_v      = ${activeCookie}\n` +
      `X-Order-Sign        = ${orderSign}\n\n` +
      JSON.stringify(orderData, null, 2);
  }

  // --------------------------------------------------------------------------
  // Drill 5：动态 JSONP <script> 回调签名（Script 面板抓包 + 回调名联动）
  // --------------------------------------------------------------------------
  function buildDrill5Sign(callbackName, ts) {
    return sha256Hex(`jsonp5|${callbackName}|${ts}|cb_salt_55`).slice(0, 32);
  }

  function runDrill5() {
    const outEl = document.getElementById("outDrill5");
    const ts = String(Math.floor(Date.now() / 1000));
    const cbName = `pgJsonpCb_${ts}_${Math.floor(Math.random() * 1000)}`;
    const sign = buildDrill5Sign(cbName, ts);

    const script = document.createElement("script");
    globalObj[cbName] = function (data) {
      outEl.textContent =
        `HTTP 200 (JSONP <script>)\ncallback = ${cbName}\nsign     = ${sign}\n\n` +
        JSON.stringify(data, null, 2);
      delete globalObj[cbName];
      if (script.parentNode) script.parentNode.removeChild(script);
    };
    script.onerror = function () {
      outEl.textContent = "JSONP 请求失败（请检查 Network -> JS 面板状态码）";
      delete globalObj[cbName];
      if (script.parentNode) script.parentNode.removeChild(script);
    };
    script.src =
      `/api/drill5/jsonp-stream?callback=${encodeURIComponent(cbName)}` +
      `&ts=${encodeURIComponent(ts)}&sign=${encodeURIComponent(sign)}`;
    document.head.appendChild(script);
  }

  // --------------------------------------------------------------------------
  // Drill 7：GraphQL 单入口多 operationName（GetConfig 干扰 + SearchCatalog 签名）
  // --------------------------------------------------------------------------
  function buildDrill7Sign(operationName, keyword, ts) {
    return sha256Hex(`gql7|${operationName}|${keyword}|${ts}|gql7_salt`).slice(0, 32);
  }

  async function runDrill7(keyword) {
    const outEl = document.getElementById("outDrill7");
    const ts = String(Math.floor(Date.now() / 1000));

    // 第 1 发：无签名的配置查询（模拟真实 React/Apollo 页面里的干扰 /graphql 请求）
    const cfgResp = await fetch("/api/drill7/graphql", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        operationName: "GetConfig",
        query: "query GetConfig { appConfig { version saltHint } }",
        variables: {},
      }),
    });
    const cfgData = await cfgResp.json();

    // 第 2 发：真正带 X-Gql-Sign 的业务检索请求
    const gqlSign = buildDrill7Sign("SearchCatalog", keyword, ts);
    const searchResp = await fetch("/api/drill7/graphql", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-Gql-Ts": ts,
        "X-Gql-Sign": gqlSign,
      },
      body: JSON.stringify({
        operationName: "SearchCatalog",
        query: "query SearchCatalog($keyword: String!) { searchCatalog(keyword: $keyword) { id title } }",
        variables: { keyword },
      }),
    });
    const searchData = await searchResp.json();
    outEl.textContent =
      `已连续发送 2 个 POST /api/drill7/graphql：\n` +
      `1) GetConfig     -> HTTP ${cfgResp.status} (config v${cfgData.data.appConfig.version})\n` +
      `2) SearchCatalog -> HTTP ${searchResp.status} | X-Gql-Sign = ${gqlSign}\n\n` +
      JSON.stringify(searchData, null, 2);
  }

  // --------------------------------------------------------------------------
  // Drill 8：真实浏览器 Blob URL Web Worker + postMessage 跨线程加密
  // --------------------------------------------------------------------------
  function buildDrill8WorkerSource() {
    // 把同步 SHA-256 与 Worker 监听代码打成内联 Blob URL，在 Chrome Sources -> Threads 中真实可见！
    return `
      "use strict";
      const SHA256_K = ${JSON.stringify(SHA256_K)};
      ${rotr.toString()}
      ${utf8ToBytes.toString()}
      ${sha256Bytes.toString()}
      ${sha256Hex.toString()}
      self.onmessage = function (ev) {
        const msg = ev.data || {};
        const raw = "worker8|" + msg.task + "|" + msg.ts + "|blob_salt_88";
        const sign = sha256Hex(raw).slice(0, 36);
        self.postMessage({ task: msg.task, ts: msg.ts, sign: sign });
      };
    `;
  }

  function runDrill8(task) {
    const outEl = document.getElementById("outDrill8");
    const ts = String(Math.floor(Date.now() / 1000));
    const blob = new Blob([buildDrill8WorkerSource()], { type: "application/javascript" });
    const blobUrl = URL.createObjectURL(blob);
    const worker = new Worker(blobUrl);

    worker.onmessage = async function (ev) {
      const { sign } = ev.data;
      worker.terminate();
      URL.revokeObjectURL(blobUrl);

      const resp = await fetch(
        `/api/drill8/worker-sign?task=${encodeURIComponent(task)}&ts=${encodeURIComponent(ts)}`,
        { headers: { "X-Worker-Sign": sign } }
      );
      const data = await resp.json();
      outEl.textContent =
        `HTTP ${resp.status} (Blob URL Web Worker)\n` +
        `X-Worker-Sign = ${sign}\n\n` +
        JSON.stringify(data, null, 2);
    };

    // 关键观察点：在 Console Hook Worker.prototype.postMessage 可直接抓到明文入参！
    worker.postMessage({ task, ts });
  }

  // --------------------------------------------------------------------------
  // Drill 9：真实浏览器原生 fetch() SSE 流式加密帧（EventStream + 增量解密）
  // --------------------------------------------------------------------------
  function buildDrill9Sign(topic, ts) {
    return sha256Hex(`sse9|${topic}|${ts}|sse_salt_99`).slice(0, 32);
  }

  function decryptDrill9Chunk(cipherBase64, nonce) {
    const cipherBytes = base64ToBytes(cipherBase64);
    const plainBytes = new Uint8Array(cipherBytes.length);
    let offset = 0;
    let blockIdx = 0;
    while (offset < cipherBytes.length) {
      const keyBlock = sha256Bytes(`drill9_sse_key_2026|${nonce}|${blockIdx}`);
      for (let i = 0; i < keyBlock.length && offset < cipherBytes.length; i += 1) {
        plainBytes[offset] = cipherBytes[offset] ^ keyBlock[i];
        offset += 1;
      }
      blockIdx += 1;
    }
    return JSON.parse(bytesToUtf8(plainBytes));
  }

  async function runDrill9(topic) {
    const outEl = document.getElementById("outDrill9");
    const ts = String(Math.floor(Date.now() / 1000));
    const sign = buildDrill9Sign(topic, ts);
    outEl.textContent = `正在建立 SSE 流连接...\nX-Stream-Sign = ${sign}\n`;

    const resp = await fetch(
      `/api/drill9/sse-stream?topic=${encodeURIComponent(topic)}&ts=${encodeURIComponent(ts)}`,
      { headers: { "X-Stream-Sign": sign } }
    );
    if (!resp.ok || !resp.body) {
      const errText = await resp.text();
      outEl.textContent = `HTTP ${resp.status}\n${errText}`;
      return;
    }

    const reader = resp.body.getReader();
    const decoder = new TextDecoder("utf-8");
    let buffer = "";
    const decodedFrames = [];
    const lines = [`HTTP ${resp.status} (text/event-stream)`, `X-Stream-Sign = ${sign}`, ""];

    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      buffer += decoder.decode(value, { stream: true });
      const blocks = buffer.split(/\r?\n\r?\n/);
      buffer = blocks.pop() || "";

      for (const blk of blocks) {
        if (!blk.trim()) continue;
        let evName = "message";
        let dataStr = "";
        for (const ln of blk.split(/\r?\n/)) {
          if (ln.startsWith("event:")) evName = ln.slice(6).trim();
          if (ln.startsWith("data:")) dataStr += ln.slice(5).trim();
        }
        if (evName === "chunk" && dataStr) {
          const env = JSON.parse(dataStr);
          const plain = decryptDrill9Chunk(env.cipher, env.nonce);
          decodedFrames.push(plain);
          lines.push(`[chunk #${env.seq}] 解密明文: ${JSON.stringify(plain)}`);
          outEl.textContent = lines.join("\n");
        } else if (evName === "done" && dataStr) {
          lines.push(`[done] ${dataStr} (累计解密 ${decodedFrames.length} 帧)`);
          outEl.textContent = lines.join("\n");
        }
      }
    }
  }

  // 暴露工具函数给 mini_webpack.js / obf_drill.js / wasm_drill.js 复用与控制台测试
  globalObj.PlaygroundCore = {
    sha256Hex,
    sha256Bytes,
    buildDrill1Signature,
    decryptDrill2Response,
    buildDrill5Sign,
    buildDrill7Sign,
    buildDrill9Sign,
    decryptDrill9Chunk,
  };

  if (typeof document !== "undefined") {
    document.addEventListener("DOMContentLoaded", () => {
      const themeBtn = document.getElementById("themeToggle");
      if (themeBtn) {
        themeBtn.addEventListener("click", () => document.body.classList.toggle("light"));
      }
      const b1 = document.getElementById("btnDrill1");
      if (b1) {
        b1.addEventListener("click", () => {
          const p = document.getElementById("d1Page").value || "1";
          runDrill1(p);
        });
      }
      const b2 = document.getElementById("btnDrill2");
      if (b2) b2.addEventListener("click", () => runDrill2());
      const b3 = document.getElementById("btnDrill3");
      if (b3) {
        b3.addEventListener("click", () => {
          const p = document.getElementById("d3Page").value || "1";
          runDrill3(p);
        });
      }
      const b5 = document.getElementById("btnDrill5");
      if (b5) b5.addEventListener("click", () => runDrill5());
      const b7 = document.getElementById("btnDrill7");
      if (b7) {
        b7.addEventListener("click", () => {
          const kw = (document.getElementById("d7Keyword").value || "graphql").trim();
          runDrill7(kw);
        });
      }
      const b8 = document.getElementById("btnDrill8");
      if (b8) {
        b8.addEventListener("click", () => {
          const t = (document.getElementById("d8Task").value || "sync_price").trim();
          runDrill8(t);
        });
      }
      const b9 = document.getElementById("btnDrill9");
      if (b9) {
        b9.addEventListener("click", () => {
          const topic = (document.getElementById("d9Topic").value || "quotes").trim();
          runDrill9(topic);
        });
      }
    });
  }
})(typeof window !== "undefined" ? window : globalThis);
