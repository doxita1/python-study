/**
 * ============================================================================
 * Chrome DevTools 调试观察 Hook 代码片段库（hook_snippets.js）
 * ============================================================================
 *
 * 定位与合规声明：
 *   本文件仅用于前端调试、参数来源追踪与学习 Chrome DevTools 调用栈分析。
 *   不包含任何验证码破解、人机校验绕过或权限绕过逻辑。
 *
 * 使用方法（推荐 Chrome DevTools -> Sources -> Snippets）：
 *   1. 打开目标网页，按 F12 -> Sources -> 左侧 Snippets -> New snippet；
 *   2. 将本文件内容粘贴进去保存，右键 Run（或 Ctrl+Enter）注入；
 *   3. 在 Console 中按需启用对应观察器，例如：
 *        DevHooks.hookCookieSetter("token", true);
 *        DevHooks.hookXHR("/api/", "X-Sign", true);
 *        DevHooks.hookFetch("/api/", false);
 *        DevHooks.hookJSON("sign", false);
 *        DevHooks.hookBase64("", false);
 *        DevHooks.hookWebSocketSend("", false);
 *   4. 调试完毕后可一键还原浏览器原生方法：
 *        DevHooks.unhookAll();
 */

(function (globalObj) {
  "use strict";

  // 允许在 Node.js 中直接做语法/帮助检查而不报错
  if (typeof window === "undefined" || typeof document === "undefined") {
    if (typeof module !== "undefined" && module.exports) {
      module.exports = {
        info: "hook_snippets.js is designed for Chrome DevTools Snippets / Console.",
      };
    }
    if (typeof require !== "undefined" && require.main === module) {
      console.log("[hook_snippets.js] 本文件用于 Chrome DevTools Sources -> Snippets 或 Console 调试。");
      console.log("可用观察器: hookCookieSetter / hookXHR / hookFetch / hookJSON / hookBase64 / hookWebSocketSend / unhookAll");
    }
    return;
  }

  const restoreTasks = [];

  function matches(text, keyword) {
    if (!keyword) return true;
    const str = String(text ?? "");
    if (keyword instanceof RegExp) return keyword.test(str);
    return str.includes(String(keyword));
  }

  function logHit(tag, detail) {
    console.groupCollapsed(`[DevHooks:${tag}]`, detail.summary || "");
    console.log(detail);
    console.trace("调用栈（点击下方最靠近业务代码的帧即可定位加密入口）");
    console.groupEnd();
  }

  /**
   * 1. Cookie 写入观察器：定位哪个 JS 函数修改了指定 Cookie 字段
   * @param {string|RegExp} keyword - 要关注的 Cookie 名称关键字，空字符串表示观察全部
   * @param {boolean} breakOnMatch  - 命中时是否触发 debugger 断点（默认 false）
   */
  function hookCookieSetter(keyword = "", breakOnMatch = false) {
    const desc =
      Object.getOwnPropertyDescriptor(Document.prototype, "cookie") ||
      Object.getOwnPropertyDescriptor(HTMLDocument.prototype, "cookie");
    if (!desc || !desc.set || !desc.get) {
      console.warn("[DevHooks] 当前环境不支持拦截 document.cookie 描述符。");
      return;
    }

    Object.defineProperty(document, "cookie", {
      configurable: true,
      enumerable: desc.enumerable,
      get() {
        return desc.get.call(this);
      },
      set(val) {
        if (matches(val, keyword)) {
          logHit("Cookie.set", {
            summary: String(val).slice(0, 120),
            value: String(val),
          });
          if (breakOnMatch) {
            // eslint-disable-next-line no-debugger
            debugger;
          }
        }
        return desc.set.call(this, val);
      },
    });

    restoreTasks.push(() => {
      delete document.cookie;
    });
    console.log(`[DevHooks] 已启用 Cookie 写入观察器 (keyword=${keyword || "*"})`);
  }

  /**
   * 2. XMLHttpRequest URL & Header 观察器：追踪签名查询参数与自定义请求头来源
   * @param {string|RegExp} urlKeyword    - 关注的接口 URL 片段
   * @param {string|RegExp} headerKeyword - 关注的请求头名称（如 "X-Sign"），可留空
   * @param {boolean} breakOnMatch        - 命中时是否中断到调试器
   */
  function hookXHR(urlKeyword = "", headerKeyword = "", breakOnMatch = false) {
    const origOpen = XMLHttpRequest.prototype.open;
    const origSetHeader = XMLHttpRequest.prototype.setRequestHeader;
    const origSend = XMLHttpRequest.prototype.send;

    XMLHttpRequest.prototype.open = function (method, url, ...rest) {
      this.__devHookMeta = { method, url: String(url || ""), headers: {} };
      if (matches(url, urlKeyword)) {
        logHit("XHR.open", {
          summary: `${method} ${String(url).slice(0, 120)}`,
          method,
          url: String(url),
        });
        if (breakOnMatch && !headerKeyword) {
          // eslint-disable-next-line no-debugger
          debugger;
        }
      }
      return origOpen.call(this, method, url, ...rest);
    };

    XMLHttpRequest.prototype.setRequestHeader = function (name, value) {
      if (this.__devHookMeta) {
        this.__devHookMeta.headers[name] = value;
      }
      const urlOk = !this.__devHookMeta || matches(this.__devHookMeta.url, urlKeyword);
      if (urlOk && matches(name, headerKeyword)) {
        logHit("XHR.setRequestHeader", {
          summary: `${name}: ${String(value).slice(0, 80)}`,
          url: this.__devHookMeta ? this.__devHookMeta.url : "(unknown)",
          headerName: name,
          headerValue: value,
        });
        if (breakOnMatch) {
          // eslint-disable-next-line no-debugger
          debugger;
        }
      }
      return origSetHeader.call(this, name, value);
    };

    XMLHttpRequest.prototype.send = function (body) {
      if (this.__devHookMeta && matches(this.__devHookMeta.url, urlKeyword)) {
        logHit("XHR.send", {
          summary: `${this.__devHookMeta.method} ${this.__devHookMeta.url.slice(0, 100)}`,
          headers: this.__devHookMeta.headers,
          bodyPreview: typeof body === "string" ? body.slice(0, 300) : typeof body,
        });
      }
      return origSend.call(this, body);
    };

    restoreTasks.push(() => {
      XMLHttpRequest.prototype.open = origOpen;
      XMLHttpRequest.prototype.setRequestHeader = origSetHeader;
      XMLHttpRequest.prototype.send = origSend;
    });
    console.log(`[DevHooks] 已启用 XHR 观察器 (url=${urlKeyword || "*"}, header=${headerKeyword || "*"})`);
  }

  /**
   * 3. fetch 请求观察器：捕获现代 SPA 使用 window.fetch 发出的请求与请求头
   * @param {string|RegExp} urlKeyword - 关注的 URL 片段
   * @param {boolean} breakOnMatch     - 命中时是否中断到调试器
   */
  function hookFetch(urlKeyword = "", breakOnMatch = false) {
    const origFetch = window.fetch;
    if (typeof origFetch !== "function") {
      console.warn("[DevHooks] 当前环境无 window.fetch。");
      return;
    }

    window.fetch = function (input, init = {}) {
      const url = typeof input === "string" ? input : (input && input.url) || "";
      if (matches(url, urlKeyword)) {
        logHit("fetch", {
          summary: `${(init && init.method) || "GET"} ${String(url).slice(0, 120)}`,
          url,
          method: (init && init.method) || "GET",
          headers: init && init.headers ? init.headers : "(none)",
          bodyPreview:
            init && typeof init.body === "string"
              ? init.body.slice(0, 300)
              : typeof (init && init.body),
        });
        if (breakOnMatch) {
          // eslint-disable-next-line no-debugger
          debugger;
        }
      }
      return origFetch.call(this, input, init);
    };

    restoreTasks.push(() => {
      window.fetch = origFetch;
    });
    console.log(`[DevHooks] 已启用 fetch 观察器 (url=${urlKeyword || "*"})`);
  }

  /**
   * 4. JSON.stringify / JSON.parse 观察器：
   *    - 定位加密前组装请求 JSON 的位置（JSON.stringify）
   *    - 定位解密后解析明文响应的位置（JSON.parse）
   * @param {string|RegExp} keyword - 关键字（如 "token"、"sign"、"list"）
   * @param {boolean} breakOnMatch  - 命中时是否触发 debugger
   */
  function hookJSON(keyword = "", breakOnMatch = false) {
    const origStringify = JSON.stringify;
    const origParse = JSON.parse;

    JSON.stringify = function (value, replacer, space) {
      const result = origStringify.call(this, value, replacer, space);
      if (typeof result === "string" && matches(result, keyword)) {
        logHit("JSON.stringify", {
          summary: result.slice(0, 120),
          outputPreview: result.slice(0, 400),
        });
        if (breakOnMatch) {
          // eslint-disable-next-line no-debugger
          debugger;
        }
      }
      return result;
    };

    JSON.parse = function (text, reviver) {
      if (typeof text === "string" && matches(text, keyword)) {
        logHit("JSON.parse", {
          summary: text.slice(0, 120),
          inputPreview: text.slice(0, 400),
        });
        if (breakOnMatch) {
          // eslint-disable-next-line no-debugger
          debugger;
        }
      }
      return origParse.call(this, text, reviver);
    };

    restoreTasks.push(() => {
      JSON.stringify = origStringify;
      JSON.parse = origParse;
    });
    console.log(`[DevHooks] 已启用 JSON 观察器 (keyword=${keyword || "*"})`);
  }

  /**
   * 5. Base64 (btoa / atob) 观察器：快速定位明文或密文的 Base64 编码/解码处
   */
  function hookBase64(keyword = "", breakOnMatch = false) {
    const origBtoa = window.btoa;
    const origAtob = window.atob;

    window.btoa = function (data) {
      const encoded = origBtoa.call(this, data);
      if (matches(data, keyword) || matches(encoded, keyword)) {
        logHit("btoa", {
          summary: `len=${String(data).length} -> ${encoded.slice(0, 80)}`,
          inputPreview: String(data).slice(0, 200),
          outputPreview: encoded.slice(0, 200),
        });
        if (breakOnMatch) {
          // eslint-disable-next-line no-debugger
          debugger;
        }
      }
      return encoded;
    };

    window.atob = function (data) {
      const decoded = origAtob.call(this, data);
      if (matches(data, keyword) || matches(decoded, keyword)) {
        logHit("atob", {
          summary: `${String(data).slice(0, 80)} -> len=${decoded.length}`,
          inputPreview: String(data).slice(0, 200),
          outputPreview: decoded.slice(0, 200),
        });
        if (breakOnMatch) {
          // eslint-disable-next-line no-debugger
          debugger;
        }
      }
      return decoded;
    };

    restoreTasks.push(() => {
      window.btoa = origBtoa;
      window.atob = origAtob;
    });
    console.log(`[DevHooks] 已启用 Base64(btoa/atob) 观察器 (keyword=${keyword || "*"})`);
  }

  /**
   * 6. WebSocket.prototype.send 观察器：查看实时通信发送的数据帧与调用栈
   */
  function hookWebSocketSend(keyword = "", breakOnMatch = false) {
    if (typeof WebSocket === "undefined") {
      console.warn("[DevHooks] 当前环境不支持 WebSocket。");
      return;
    }
    const origSend = WebSocket.prototype.send;

    WebSocket.prototype.send = function (data) {
      const preview =
        typeof data === "string"
          ? data
          : `[Binary ${data && data.byteLength !== undefined ? data.byteLength : "?"} bytes]`;
      if (matches(preview, keyword)) {
        logHit("WebSocket.send", {
          summary: `${this.url} | ${preview.slice(0, 100)}`,
          url: this.url,
          dataPreview: preview.slice(0, 400),
        });
        if (breakOnMatch) {
          // eslint-disable-next-line no-debugger
          debugger;
        }
      }
      return origSend.call(this, data);
    };

    restoreTasks.push(() => {
      WebSocket.prototype.send = origSend;
    });
    console.log(`[DevHooks] 已启用 WebSocket.send 观察器 (keyword=${keyword || "*"})`);
  }

  /**
   * 7. 一键恢复所有被包裹的浏览器原生 API
   */
  function unhookAll() {
    while (restoreTasks.length > 0) {
      const fn = restoreTasks.pop();
      try {
        fn();
      } catch (err) {
        console.warn("[DevHooks] 恢复某个 Hook 时出现警告:", err);
      }
    }
    console.log("[DevHooks] 已恢复全部浏览器原生方法。");
  }

  globalObj.DevHooks = {
    hookCookieSetter,
    hookXHR,
    hookFetch,
    hookJSON,
    hookBase64,
    hookWebSocketSend,
    unhookAll,
  };

  console.log(
    "%c[DevHooks 已就绪]%c 使用 DevHooks.hookXHR / hookFetch / hookCookieSetter / hookJSON / hookBase64 / hookWebSocketSend / unhookAll",
    "color:#0f766e;font-weight:bold",
    "color:inherit"
  );
})(typeof window !== "undefined" ? window : globalThis);
