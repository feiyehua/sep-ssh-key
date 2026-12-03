import CryptoKit
import Foundation
import LocalAuthentication
import Security

enum Signer {
    enum Failure: Error {
        case secureEnclaveUnavailable
        case keychain(OSStatus)
        case missingKeyData
    }

    private static let query: [String: Any] = [
        kSecClass as String: kSecClassGenericPassword,
        kSecAttrService as String: AgentPaths.bundleID,
        kSecAttrAccount as String: "ssh-p256"
    ]

    static func publishIdentity() throws -> String {
        try AgentPaths.prepareDirectory(AgentPaths.directory)
        let key = try loadOrCreateKey()
        let blob = Wire.keyBlob(key.publicKey)
        let line = "\(Wire.algorithm) \(blob.base64EncodedString()) \(Wire.comment)\n"
        try Data(line.utf8).write(to: AgentPaths.publicKey(), options: .atomic)
        let hash = Data(SHA256.hash(data: blob)).base64EncodedString()
        return "SHA256:" + hash.replacingOccurrences(of: "=", with: "")
    }

    static func signature(for data: Data, context: LAContext) throws -> Data {
        guard let wrapped = try wrappedKey() else { throw Failure.missingKeyData }
        let key = try SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: wrapped,
                                                           authenticationContext: context)
        return try key.signature(for: data).rawRepresentation
    }

    private static func loadOrCreateKey() throws -> SecureEnclave.P256.Signing.PrivateKey {
        if let wrapped = try wrappedKey() {
            return try SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: wrapped)
        }

        guard SecureEnclave.isAvailable else { throw Failure.secureEnclaveUnavailable }
        var error: Unmanaged<CFError>?
        guard let control = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly,
                                                             [.privateKeyUsage, .biometryCurrentSet], &error) else {
            if let error { throw error.takeRetainedValue() }
            throw Failure.missingKeyData
        }
        let key = try SecureEnclave.P256.Signing.PrivateKey(accessControl: control)
        var item = query
        item[kSecAttrAccessible as String] = kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly
        // This representation is wrapped by the Secure Enclave and tied to this device.
        item[kSecValueData as String] = key.dataRepresentation
        let status = SecItemAdd(item as CFDictionary, nil)
        guard status == errSecSuccess else { throw Failure.keychain(status) }
        return key
    }

    private static func wrappedKey() throws -> Data? {
        var request = query
        request[kSecReturnData as String] = true
        request[kSecMatchLimit as String] = kSecMatchLimitOne
        var value: CFTypeRef?
        let status = SecItemCopyMatching(request as CFDictionary, &value)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess else { throw Failure.keychain(status) }
        guard let data = value as? Data else { throw Failure.missingKeyData }
        return data
    }
}
