/**
 * ============================================================================
 * 02 — OkHttp3 请求/响应只读日志观测脚本（02_okhttp_interceptor_logger.js）
 * ============================================================================
 *
 * 【用途（对应第 11–14 讲 Frida Java Hook 抓包对照）】
 *   只读观测 `okhttp3.RealCall` / `okhttp3.Request$Builder` 发出的 URL、Method、
 *   自定义 Header 名称与脱敏摘要，并打印发起调用的业务 Java 调用栈（快速定位签名生成类！）。
 *
 * 【运行命令】
 *   frida -U -F -l 05_android_reverse/toolkit/frida_scripts/02_okhttp_interceptor_logger.js
 *
 * 【安全与合规】自动遮蔽 Cookie / Authorization / Token 等认证请求头的值，仅作只读教学观测。
 */

"use strict";

const URL_KEYWORD_FILTER = "/api/"; // 按需改成目标接口路径片段（为空字符串则观测全部）
const SENSITIVE_HEADER_RE = /(cookie|authorization|token|session|api-key|secret)/i;

function maskHeader(name, value) {
  const s = String(value || "");
  if (SENSITIVE_HEADER_RE.test(String(name || ""))) {
    return `<REDACTED:len=${s.length}>`;
  }
  return s.length > 72 ? `${s.slice(0, 68)}...(len=${s.length})` : s;
}

function getShortStack(limit) {
  try {
    const frames = Java.use("java.lang.Exception").$new().getStackTrace();
    const out = [];
    for (let i = 1; i < Math.min(frames.length, limit || 6); i += 1) {
      out.push("    at " + frames[i].toString());
    }
    return out.join("\n");
  } catch (_) {
    return "    <stack unavailable>";
  }
}

function installOkHttpLogger() {
  Java.perform(function () {
    console.log("[OkHttpLogger] 正在挂载只读 OkHttp3 请求观测点...");

    // 1. 观测 Request.Builder.addHeader / header（最容易抓到动态签名 Header 写入栈！）
    try {
      const ReqBuilder = Java.use("okhttp3.Request$Builder");
      ReqBuilder.addHeader.overload("java.lang.String", "java.lang.String").implementation = function (name, val) {
        if (/sign|ts|nonce|app|client/i.test(String(name))) {
          console.log(`[OkHttp.addHeader] ${name} = ${maskHeader(name, val)}`);
          console.log(getShortStack(5));
        }
        return this.addHeader(name, val);
      };
      ReqBuilder.header.overload("java.lang.String", "java.lang.String").implementation = function (name, val) {
        if (/sign|ts|nonce|app|client/i.test(String(name))) {
          console.log(`[OkHttp.header] ${name} = ${maskHeader(name, val)}`);
          console.log(getShortStack(5));
        }
        return this.header(name, val);
      };
    } catch (e) {
      console.log("[OkHttpLogger] Request$Builder 未找到（可能已被混淆或未使用 OkHttp3）:", e.message);
    }

    // 2. 观测 RealCall.execute() 同步请求与 RealCall.enqueue() 异步请求
    const candidates = ["okhttp3.internal.connection.RealCall", "okhttp3.RealCall"];
    for (const clsName of candidates) {
      try {
        const RealCall = Java.use(clsName);
        RealCall.execute.overload().implementation = function () {
          const req = this.request();
          const url = req.url().toString();
          if (!URL_KEYWORD_FILTER || url.indexOf(URL_KEYWORD_FILTER) !== -1) {
            console.log(`\n[OkHttp.execute] ${req.method()} ${url}`);
            const hdrs = req.headers();
            for (let i = 0; i < hdrs.size(); i += 1) {
              const hn = hdrs.name(i);
              console.log(`  Header: ${hn} = ${maskHeader(hn, hdrs.value(i))}`);
            }
          }
          const resp = this.execute();
          if (!URL_KEYWORD_FILTER || url.indexOf(URL_KEYWORD_FILTER) !== -1) {
            console.log(`[OkHttp.response] HTTP ${resp.code()} | ${url}`);
          }
          return resp;
        };
        console.log(`[OkHttpLogger] 已成功挂载 ${clsName}.execute()`);
        break;
      } catch (_) {
        // 尝试下一个类名
      }
    }
  });
}

if (typeof Java !== "undefined" && Java.available) {
  installOkHttpLogger();
}
