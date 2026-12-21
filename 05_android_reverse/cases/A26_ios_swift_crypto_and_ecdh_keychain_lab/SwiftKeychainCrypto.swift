/*
 * A26 — 现代 iOS Swift `CryptoKit` (P256 ECDH + HKDF-SHA256 + AES.GCM.SealedBox.combined) 与 Keychain 教学参考
 *
 * 与传统 Objective-C `CCCrypt` 的最大区别：
 *   Apple `CryptoKit` 的 `AES.GCM.seal(plain, using: key, authenticating: aad).combined`
 *   会把 3 段字节打包成**单一连续字节流**：
 *     `combined = nonce (12 Bytes) || ciphertext (N Bytes) || tag (16 Bytes)`
 *   而 Android / Web 往往把 `iv` 单独放一个 JSON 字段！
 *   逆向 Swift App 时，只要按 `raw[:12], raw[12:-16], raw[-16:]` 切分，就能 100% 互通解密！
 */

import Foundation
import CryptoKit
import Security

final class SwiftKeychainCrypto {

    static let hkdfSalt = Data("ios_cryptokit_hkdf_salt_2026".utf8)
    static let hkdfInfo = Data("a26_swift_session_v1".utf8)

    /// 1. 使用 P256 ECDH + HKDF-SHA256 与服务端协商 32 字节会话对称密钥
    static func deriveSessionKey(
        clientPrivateKey: P256.KeyAgreement.PrivateKey,
        serverPubX963: Data
    ) throws -> SymmetricKey {
        let serverPub = try P256.KeyAgreement.PublicKey(x963Representation: serverPubX963)
        let sharedSecret = try clientPrivateKey.sharedSecretFromKeyAgreement(with: serverPub)
        return sharedSecret.hkdfDerivedSymmetricKey(
            using: SHA256.self,
            salt: hkdfSalt,
            sharedInfo: hkdfInfo,
            outputByteCount: 32
        )
    }

    /// 2. 使用 AES.GCM.seal 生成标准 `SealedBox.combined` (`nonce12 || ciphertext || tag16`) 并转 Base64
    static func sealCombinedBase64(plain: Data, key: SymmetricKey, aad: Data) throws -> String {
        let sealed = try AES.GCM.seal(plain, using: key, authenticating: aad)
        guard let combined = sealed.combined else {
            throw NSError(domain: "CryptoKit", code: -1)
        }
        return combined.base64EncodedString()
    }

    /// 3. 解开服务端返回的 `SealedBox.combined`
    static func openCombinedBase64(b64: String, key: SymmetricKey, aad: Data) throws -> Data {
        guard let combined = Data(base64Encoded: b64) else {
            throw NSError(domain: "CryptoKit", code: -2)
        }
        let box = try AES.GCM.SealedBox(combined: combined)
        return try AES.GCM.open(box, using: key, authenticating: aad)
    }

    /// 4. 将协商出的会话密钥存入 iOS Keychain（供后续分页请求复用）
    static func saveSessionKeyToKeychain(service: String, account: String, keyData: Data) -> OSStatus {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecValueData as String: keyData,
        ]
        SecItemDelete(query as CFDictionary)
        return SecItemAdd(query as CFDictionary, nil)
    }
}
