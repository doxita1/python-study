/**
 * ============================================================================
 * 06 — iOS Objective-C & CommonCrypto 只读观测模板（06_ios_objc_hook_template.js）
 * ============================================================================
 *
 * 【用途（对应 6 讲 iOS 逆向课程：ObjC Hook + CCCrypt 算法观测）】
 *   1. 观测 `libcommonCrypto.dylib` 的 `CCCrypt`（iOS 最常见的 AES/DES/3DES 统一入口，
 *      直接打印加密/解密方向 `op`、算法 `alg`、Key、IV 与明文前 64 字节）；
 *   2. 观测 `NSURLSession` / `NSMutableURLRequest` 业务请求头（自动脱敏认证头）；
 *   3. 示范如何用 `ObjC.classes` 观测指定 Objective-C 类的实例/类方法（如 `+[DemoSigner signWithParams:]`）。
 *
 * 【合规声明】仅作只读学习观测，不修改返回值、不绕过系统校验或商业保护。
 */

"use strict";

const TARGET_OBJC_CLASS = "DemoSigner";
const TARGET_OBJC_SEL = "+ signWithParams:";
const SENSITIVE_HDR_RE = /(cookie|authorization|token|session|api-key|secret)/i;

const CC_ALG_MAP = {
  0: "kCCAlgorithmAES128/AES",
  1: "kCCAlgorithmDES",
  2: "kCCAlgorithm3DES",
  3: "kCCAlgorithmCAST",
  4: "kCCAlgorithmRC4",
  5: "kCCAlgorithmRC2",
};

function readHexSlice(ptrVal, length) {
  if (!ptrVal || ptrVal.isNull() || length <= 0) return "<empty>";
  const n = Math.min(length, 64);
  const buf = ptrVal.readByteArray(n);
  if (!buf) return "<unreadable>";
  const bytes = new Uint8Array(buf);
  let out = "";
  for (let i = 0; i < bytes.length; i += 1) {
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return length > n ? `${out}...(total=${length}B)` : out;
}

/**
 * 1. 观测 iOS CommonCrypto CCCrypt 入口（AES / DES / 3DES）
 * CCCrypt(op, alg, options, key, keyLength, iv, dataIn, dataInLength, dataOut, dataOutAvailable, dataOutMoved)
 */
function observeCCCrypt() {
  const ccPtr = Module.findExportByName("libcommonCrypto.dylib", "CCCrypt");
  if (!ccPtr) {
    console.log("[iOSObserver] 未找到 CCCrypt 导出符号");
    return;
  }

  Interceptor.attach(ccPtr, {
    onEnter: function (args) {
      this.op = args[0].toInt32() === 0 ? "ENCRYPT" : "DECRYPT";
      this.alg = CC_ALG_MAP[args[1].toInt32()] || `alg_${args[1].toInt32()}`;
      this.options = args[2].toInt32(); // bit0=PKCS7Padding, bit1=ECBMode
      this.keyHex = readHexSlice(args[3], args[4].toInt32());
      this.ivHex = readHexSlice(args[5], 16);
      this.inLen = args[7].toInt32();
      this.inHex = readHexSlice(args[6], this.inLen);
      this.outPtr = args[8];
      this.outMovedPtr = args[10];
    },
    onLeave: function (retval) {
      const moved = this.outMovedPtr && !this.outMovedPtr.isNull() ? this.outMovedPtr.readU64().toNumber() : 0;
      const outHex = readHexSlice(this.outPtr, moved);
      console.log(
        `\n[iOS.CCCrypt] op=${this.op} | alg=${this.alg} | options=0x${this.options.toString(16)} | status=${retval.toInt32()}` +
          `\n  KEY: ${this.keyHex}` +
          `\n  IV : ${this.ivHex}` +
          `\n  IN : (${this.inLen}B) ${this.inHex}` +
          `\n  OUT: (${moved}B) ${outHex}`
      );
    },
  });
}

/**
 * 2. 观测 NSMutableURLRequest setValue:forHTTPHeaderField:（自动脱敏认证头）
 */
function observeUrlRequestHeaders() {
  if (!ObjC.classes.NSMutableURLRequest) return;
  const method = ObjC.classes.NSMutableURLRequest["- setValue:forHTTPHeaderField:"];
  if (!method) return;

  Interceptor.attach(method.implementation, {
    onEnter: function (args) {
      const val = new ObjC.Object(args[2]).toString();
      const field = new ObjC.Object(args[3]).toString();
      if (/sign|ts|nonce|app|client/i.test(field)) {
        const display = SENSITIVE_HDR_RE.test(field) ? `<REDACTED:len=${val.length}>` : val;
        console.log(`[iOS.URLRequest.setHeader] ${field} = ${display}`);
      }
    },
  });
}

/**
 * 3. 通用 Objective-C 方法观测模板
 */
function observeObjcMethod(clsName, selectorName) {
  const Cls = ObjC.classes[clsName];
  if (!Cls || !Cls[selectorName]) {
    console.log(`[iOSObserver] 未在当前进程找到 ${clsName}[${selectorName}]（请按实际类名修改）`);
    return;
  }
  Interceptor.attach(Cls[selectorName].implementation, {
    onEnter: function (args) {
      // ObjC 调用约定：args[0]=self, args[1]=SEL, args[2]=第一个实参
      const arg0 = args[2] && !args[2].isNull() ? new ObjC.Object(args[2]).toString() : "<nil>";
      console.log(`[ObjC.onEnter] ${clsName}[${selectorName}] arg0=${arg0}`);
    },
    onLeave: function (retval) {
      const retStr = retval && !retval.isNull() ? new ObjC.Object(retval).toString() : "<nil>";
      console.log(`[ObjC.onLeave] ${clsName}[${selectorName}] ret=${retStr}`);
    },
  });
}

if (typeof ObjC !== "undefined" && ObjC.available) {
  observeCCCrypt();
  observeUrlRequestHeaders();
  observeObjcMethod(TARGET_OBJC_CLASS, TARGET_OBJC_SEL);
}
