/**
 * A4 教学模拟：Frida RPC 主动调用模板（对应课程第 17 讲 Frida RPC 自主调用）。
 *
 * 核心思路：当 App 里的 Java 签名逻辑极其繁琐（多轮混洗、强依赖内存态 Session 对象），
 * 与其花两天手搓 Python 还原，不如直接通过 rpc.exports 把手机里现成的 Java 签名方法暴露出来，
 * 让 Python 爬虫按需传参主动调用（既支持 static 静态方法，也支持 Java.choose 查找存活实例）！
 *
 * 注意：Frida 要求 rpc.exports 的函数名必须全小写（不能含大写字母或连字符，推荐 snake_case）。
 */

"use strict";

function callStaticSign(paramsJson) {
  let result = "";
  Java.perform(function () {
    const ComplexSigner = Java.use("com.demo.shop.sign.ComplexSigner");
    result = String(ComplexSigner.computeRpcSign(paramsJson));
  });
  return result;
}

function callInstanceSign(paramsJson) {
  let result = "";
  Java.perform(function () {
    // 非静态方法：先在堆内存查找已初始化的 SessionSigner 实例，找不到再回退静态入口
    Java.choose("com.demo.shop.sign.SessionSigner", {
      onMatch: function (instance) {
        if (!result) {
          result = String(instance.signWithSession(paramsJson));
        }
      },
      onComplete: function () {},
    });
  });
  return result;
}

if (typeof rpc !== "undefined") {
  rpc.exports = {
    ping: function () {
      return "pong_frida_rpc";
    },
    getsign: function (paramsJson) {
      const fromInstance = callInstanceSign(paramsJson);
      if (fromInstance) {
        return fromInstance;
      }
      return callStaticSign(paramsJson);
    },
  };
}
