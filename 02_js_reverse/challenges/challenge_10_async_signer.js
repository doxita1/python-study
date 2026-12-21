/**
 * 闯关 10 配套异步签名模块（challenge_10_async_signer.js）
 *
 * 模拟现代 Web Crypto (`crypto.subtle.digest`) 异步签名场景：
 *   - `signAsync(page, nonce, ts)` 是 async 函数，返回 Promise；
 *   - `buggySyncWrapper(page, nonce, ts)` 忘记加 async/await，把 Promise 直接强转成了 "[object Promise]"！
 */

"use strict";

const SALT = "async_nonce_salt_2026";

async function signAsync(page, nonce, ts) {
  const preimage = `page=${page}&nonce=${nonce}&ts=${ts}&salt=${SALT}`;
  const data = new TextEncoder().encode(preimage);
  const hashBuf = await globalThis.crypto.subtle.digest("SHA-256", data);
  const sign = Buffer.from(hashBuf).toString("hex");
  return {
    page,
    nonce,
    ts,
    sign,
  };
}

function buggySyncWrapper(page, nonce, ts) {
  // 常见新手翻车：在普通同步函数里调用 async 函数却忘了 await，拿到的是 Promise 对象本身！
  const promiseObj = signAsync(page, nonce, ts);
  return {
    page,
    nonce,
    ts,
    sign: String(promiseObj), // -> "[object Promise]"
  };
}

module.exports = {
  signAsync,
  buggySyncWrapper,
};

if (require.main === module) {
  (async () => {
    console.log("[buggySyncWrapper]:", buggySyncWrapper(1, "demo_nonce", 1700000000));
    console.log("[signAsync       ]:", await signAsync(1, "demo_nonce", 1700000000));
  })();
}
