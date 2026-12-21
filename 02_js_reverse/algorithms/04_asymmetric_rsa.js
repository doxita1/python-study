/**
 * 04 — 非对称加密与签名对照（Node.js node-forge 版）：RSA PKCS#1 v1.5 / RSA-OAEP / RSA-SHA256 签名
 *
 * 【为什么用 node-forge 而不是 jsencrypt？】
 *   `jsencrypt` 强依赖浏览器 `window` 对象，在 Node.js 里容易报错；
 *   `node-forge` 是纯 JS 实现，既兼容浏览器 JSEncrypt 同款 PKCS#1 v1.5 密文格式，又支持 OAEP 与签名验签！
 *
 * 【node-forge 中文踩坑必看】
 *   `pubKey.encrypt(...)` 接收的是二进制字节串，遇到中文必须先 `forge.util.encodeUtf8(text)`，
 *   解密后再 `forge.util.decodeUtf8(plainBytes)`，否则中文一定会乱码！
 *
 * 运行方式：
 *   node 02_js_reverse/algorithms/04_asymmetric_rsa.js
 *   node 02_js_reverse/algorithms/04_asymmetric_rsa.js --json
 */

"use strict";

const crypto = require("crypto");
const fs = require("fs");
const forge = require("node-forge");

const SAMPLE_PLAINTEXT = "pwd=demo123456&ts=1700000000&tag=逆向教学";

// 与 Python 版完全一致的本地教学演示 1024-bit RSA 参数（严禁用于真实生产环境）
const DEMO_RSA_HEX = {
  n:
    "b87a1f1ef81b7b532540a3387d77f3896940b171687663578bc621aa6270953f" +
    "44a92e1c9773537ae5c1e11e2e5f759656649b5d4a596df04ef809f0e72f45fb" +
    "80d9a8e0e52c1a970ffe841bc8f969dab9250a786800e32d1b5dcd9bee8d9544" +
    "7097941181a3c5e19958e5ea125c445b6dbea8dcdc3f5de4c604348eedf31dc5",
  e: "10001",
  d:
    "1aecfe9f75c26d1ce1abe18d5c6fa66b7408947749e59dbf28a9fb718d7b1c74" +
    "00672784a3399ace7aef58b0530c6d72e4ce08d5a76ba7c445e8d96a9a7a27eb" +
    "bbd1bb9fd1023844868f3fd710bfdfca59527207afda1e8292ea6f152f4f9cd9" +
    "b3ede552970d78f9234401d3bccd3c0d6f5302b86df33f4c6c4a69dbd3afa71",
  p:
    "d8ea51d22321a41b09f7fe2694bba22f9a68ea735bd38f74b93169e37eda5f96" +
    "55acbb3d3fd7218e08d6ea74087dd560c0db1669f6bf0e8c54c3be96c4a4b055",
  q:
    "d9b7847dbb12285f10d279b6abc25ba357002982f3d9877325e60682e3d406e8" +
    "207ea65fc14072bc30638782d5ec69af0766136aa2bb5e46f0a1432ae79767b1",
  dP:
    "8049d52a5aecc289db53785489128fd16799355014b702d91dce43b9f0846694" +
    "1b0795959bf4383c30ae2aeb853a26c09a4ef8eaa2ac4c86627b8274d8c82e21",
  dQ:
    "a95f034b6cc4eb73497af4051009db906e9649b4fe4f33f8787b42858107e977" +
    "9c0feb0e8320c8216ee37f0061bbd15bc0bdc04d2cdbe6b3f96efaf9ddc10381",
  qInv:
    "8680f0086c7d6bd1f0ce7511d6641f266f7efa70e7ca34d244abd90514b9c1d4" +
    "f2223ce1e7db76f10ce96545460d0d559c9ee136670a44bad150f2deb687dac2",
};

function bi(hexStr) {
  return new forge.jsbn.BigInteger(hexStr, 16);
}

function loadDemoKeys() {
  const privKey = forge.pki.rsa.setPrivateKey(
    bi(DEMO_RSA_HEX.n),
    bi(DEMO_RSA_HEX.e),
    bi(DEMO_RSA_HEX.d),
    bi(DEMO_RSA_HEX.p),
    bi(DEMO_RSA_HEX.q),
    bi(DEMO_RSA_HEX.dP),
    bi(DEMO_RSA_HEX.dQ),
    bi(DEMO_RSA_HEX.qInv)
  );
  const pubKey = forge.pki.rsa.setPublicKey(bi(DEMO_RSA_HEX.n), bi(DEMO_RSA_HEX.e));
  return { privKey, pubKey };
}

function runAll() {
  const { privKey, pubKey } = loadDemoKeys();

  // 导出并重新导入标准 SPKI 公钥 PEM（验证与 Python 导出的公钥完全一致）
  const pubPemNorm = forge.pki.publicKeyToPem(pubKey).replace(/\r\n/g, "\n").trim();
  const pubPemSha256 = crypto.createHash("sha256").update(pubPemNorm, "ascii").digest("hex");
  const reimportedPub = forge.pki.publicKeyFromPem(pubPemNorm);

  // 1. RSASSA-PKCS1-v1_5 + SHA-256 确定性签名
  const md = forge.md.sha256.create();
  md.update(SAMPLE_PLAINTEXT, "utf8");
  const sigBin = privKey.sign(md);
  const sigB64 = forge.util.encode64(sigBin);
  const sigHex = forge.util.bytesToHex(sigBin);

  const verifyMd = forge.md.sha256.create();
  verifyMd.update(SAMPLE_PLAINTEXT, "utf8");
  const selfVerify = reimportedPub.verify(verifyMd.digest().bytes(), sigBin);

  // 2. RSAES-PKCS1-v1_5 加解密（注意中文先 encodeUtf8 转二进制串）
  const utf8Bytes = forge.util.encodeUtf8(SAMPLE_PLAINTEXT);
  const pkcs1CipherBin = reimportedPub.encrypt(utf8Bytes, "RSAES-PKCS1-V1_5");
  const pkcs1Plain = forge.util.decodeUtf8(privKey.decrypt(pkcs1CipherBin, "RSAES-PKCS1-V1_5"));

  // 3. RSA-OAEP (SHA-256 + MGF1-SHA256) 加解密
  const oaepOpts = {
    md: forge.md.sha256.create(),
    mgf1: { md: forge.md.sha256.create() },
  };
  const oaepCipherBin = reimportedPub.encrypt(utf8Bytes, "RSA-OAEP", oaepOpts);
  const oaepPlain = forge.util.decodeUtf8(
    privKey.decrypt(oaepCipherBin, "RSA-OAEP", {
      md: forge.md.sha256.create(),
      mgf1: { md: forge.md.sha256.create() },
    })
  );

  return {
    modulus_hex: DEMO_RSA_HEX.n,
    exponent_hex: DEMO_RSA_HEX.e,
    public_key_pem_sha256: pubPemSha256,
    rsa_sha256_sign_b64: sigB64,
    rsa_sha256_sign_hex: sigHex,
    rsa_sha256_self_verify: selfVerify,
    rsa_pkcs1v15_cipher_b64: forge.util.encode64(pkcs1CipherBin),
    rsa_pkcs1v15_self_decrypted: pkcs1Plain,
    rsa_oaep_sha256_cipher_b64: forge.util.encode64(oaepCipherBin),
    rsa_oaep_sha256_self_decrypted: oaepPlain,
  };
}

function verifyCross(peerData) {
  const { privKey, pubKey } = loadDemoKeys();

  const md = forge.md.sha256.create();
  md.update(SAMPLE_PLAINTEXT, "utf8");
  const peerSigBin = forge.util.decode64(peerData.rsa_sha256_sign_b64);
  const signValid = pubKey.verify(md.digest().bytes(), peerSigBin);

  const pkcs1Bin = forge.util.decode64(peerData.rsa_pkcs1v15_cipher_b64);
  const pkcs1Dec = forge.util.decodeUtf8(privKey.decrypt(pkcs1Bin, "RSAES-PKCS1-V1_5"));

  const oaepBin = forge.util.decode64(peerData.rsa_oaep_sha256_cipher_b64);
  const oaepDec = forge.util.decodeUtf8(
    privKey.decrypt(oaepBin, "RSA-OAEP", {
      md: forge.md.sha256.create(),
      mgf1: { md: forge.md.sha256.create() },
    })
  );

  return {
    sign_valid: signValid,
    pkcs1v15_decrypted: pkcs1Dec,
    oaep_decrypted: oaepDec,
  };
}

module.exports = { runAll, verifyCross };

if (require.main === module) {
  if (process.argv.includes("--verify-cross")) {
    const peer = JSON.parse(fs.readFileSync(0, "utf8"));
    console.log(JSON.stringify(verifyCross(peer)));
  } else {
    const result = runAll();
    if (process.argv.includes("--json")) {
      console.log(JSON.stringify(result));
    } else {
      console.log("=== 04 非对称加密 RSA 对照（Node.js node-forge）===");
      for (const [k, v] of Object.entries(result)) {
        const valStr = String(v);
        const preview = valStr.length <= 72 ? valStr : `${valStr.slice(0, 68)}...(${valStr.length})`;
        console.log(`  ${k.padEnd(30)}: ${preview}`);
      }
    }
  }
}
