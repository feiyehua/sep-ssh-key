import CryptoKit
import Foundation
import LocalAuthentication
import Security
import UserNotifications

enum Signer {
    enum Failure: LocalizedError {
        case secureEnclaveUnavailable, keyLimit, missingKey, notificationSettings(String)
        case keychain(OSStatus)
        case p384Creation(String)

        var errorDescription: String? {
            switch self {
            case .secureEnclaveUnavailable: return "Secure Enclave is unavailable."
            case .keyLimit: return "The agent supports up to \(Identity.limit) keys."
            case .missingKey: return "The selected key no longer exists."
            case .notificationSettings(let message): return message
            case .p384Creation(let reason):
                return "Secure Enclave could not create a P-384 key. This device or iOS version may not support it. " + reason
            case .keychain(let status): return "Keychain error (\(status))."
            }
        }
    }

    private static func query(_ id: String) -> [String: Any] {
        [kSecClass as String: kSecClassGenericPassword,
         kSecAttrService as String: AgentPaths.bundleID,
         kSecAttrAccessGroup as String: AgentPaths.bundleID,
         kSecAttrAccount as String: id]
    }

    static func create(comment: String, algorithm: KeyAlgorithm, requiresVerification: Bool) throws {
        var identities = try Identity.load()
        guard identities.count < Identity.limit else { throw Failure.keyLimit }
        guard SecureEnclave.isAvailable else { throw Failure.secureEnclaveUnavailable }
        let id = UUID().uuidString
        let flags: SecAccessControlCreateFlags = requiresVerification ? [.privateKeyUsage, .biometryCurrentSet] : [.privateKeyUsage]
        var error: Unmanaged<CFError>?
        guard let control = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly,
                                                             flags, &error) else {
            if let error { throw error.takeRetainedValue() }
            throw Failure.missingKey
        }

        let blob: Data
        switch algorithm {
        case .p256:
            let key = try SecureEnclave.P256.Signing.PrivateKey(accessControl: control)
            var item = query(id)
            item[kSecValueData as String] = key.dataRepresentation
            item[kSecAttrAccessible as String] = kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly
            let status = SecItemAdd(item as CFDictionary, nil)
            guard status == errSecSuccess else { throw Failure.keychain(status) }
            blob = Wire.keyBlob(key.publicKey)
        case .p384:
            blob = try createP384(id, control: control)
        }
        let identity = Identity(id: id, algorithm: algorithm, requiresVerification: requiresVerification,
                                blob: blob, comment: clean(comment, fallback: Wire.comment))
        identities.append(identity)
        do { try save(identities) } catch {
            SecItemDelete(storageQuery(identity) as CFDictionary)
            try? FileManager.default.removeItem(at: identity.exportURL)
            throw error
        }
    }

    // Like Secretive's BackportP384, use a permanent Secure Enclave SecKey.
    // A unique application tag lets both processes locate it without private token attributes.
    private static func tag(_ id: String) -> Data {
        Data((AgentPaths.bundleID + "." + id).utf8)
    }

    private static func storageQuery(_ identity: Identity) -> [String: Any] {
        switch identity.algorithm {
        case .p256: return query(identity.id)
        case .p384:
            return [kSecClass as String: kSecClassKey,
                    kSecAttrKeyClass as String: kSecAttrKeyClassPrivate,
                    kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
                    kSecAttrAccessGroup as String: AgentPaths.bundleID,
                    kSecAttrApplicationTag as String: tag(identity.id)]
        }
    }

    private static func createP384(_ id: String, control: SecAccessControl) throws -> Data {
        let privateAttrs: [String: Any] = [
            kSecAttrIsPermanent as String: true,
            kSecAttrAccessControl as String: control,
            kSecAttrAccessGroup as String: AgentPaths.bundleID,
            kSecAttrApplicationTag as String: tag(id)
        ]
        let attrs: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeySizeInBits as String: 384,
            kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave,
            kSecPrivateKeyAttrs as String: privateAttrs
        ]
        var error: Unmanaged<CFError>?
        guard let key = SecKeyCreateRandomKey(attrs as CFDictionary, &error) else {
            throw Failure.p384Creation(error?.takeRetainedValue().localizedDescription ?? "")
        }
        do {
            guard let pub = SecKeyCopyPublicKey(key),
                  let point = SecKeyCopyExternalRepresentation(pub, &error) else {
                if let error { throw error.takeRetainedValue() }
                throw Failure.missingKey
            }
            return Wire.keyBlob(try P384.Signing.PublicKey(x963Representation: point as Data))
        } catch {
            SecItemDelete([kSecValueRef: key] as CFDictionary)
            throw error
        }
    }

    static func rename(_ id: String, comment: String) throws {
        var identities = try Identity.load()
        guard let index = identities.firstIndex(where: { $0.id == id }) else { throw Failure.missingKey }
        identities[index].comment = clean(comment, fallback: identities[index].algorithm.rawValue)
        try save(identities)
    }

    private static func clean(_ comment: String, fallback: String) -> String {
        let line = String(comment.split(whereSeparator: \.isWhitespace).joined(separator: " ").prefix(100))
        return line.isEmpty ? fallback : line
    }

    static func delete(_ id: String) throws {
        let identities = try Identity.load()
        guard let identity = identities.first(where: { $0.id == id }) else { throw Failure.missingKey }
        try save(identities.filter { $0.id != id })
        let status = SecItemDelete(storageQuery(identity) as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            try save(identities)
            throw Failure.keychain(status)
        }
        if FileManager.default.fileExists(atPath: identity.exportURL.path) {
            try FileManager.default.removeItem(at: identity.exportURL)
        }
    }

    private static func save(_ identities: [Identity]) throws {
        try AgentPaths.prepareDirectory(AgentPaths.directory)
        try export(identities)
        try JSONEncoder().encode(identities).write(to: AgentPaths.identities(), options: .atomic)
    }

    static func export(_ identities: [Identity]) throws {
        for identity in identities {
            guard identity.id == "ssh-p256" || UUID(uuidString: identity.id) != nil else { throw Failure.missingKey }
            let line = identity.authorizedKey + "\n"
            if (try? String(contentsOf: identity.exportURL, encoding: .utf8)) != line {
                try line.write(to: identity.exportURL, atomically: true, encoding: .utf8)
            }
        }
    }

    static func sign(_ data: Data, with identity: Identity, context: LAContext?) throws -> Data {
        guard !identity.requiresVerification || context != nil else { throw Failure.missingKey }
        var request = storageQuery(identity)
        let resultType = identity.algorithm == .p384 ? kSecReturnRef : kSecReturnData
        request[resultType as String] = true
        if let context {
            request[kSecUseAuthenticationContext as String] = context
        } else {
            let noUI = LAContext()
            noUI.interactionNotAllowed = true
            request[kSecUseAuthenticationContext as String] = noUI
        }
        var value: CFTypeRef?
        let status = SecItemCopyMatching(request as CFDictionary, &value)
        guard status == errSecSuccess else { throw Failure.keychain(status) }
        if identity.algorithm == .p384 {
            guard let value, CFGetTypeID(value) == SecKeyGetTypeID() else { throw Failure.missingKey }
            let key = value as! SecKey
            guard let attrs = SecKeyCopyAttributes(key) as? [String: Any],
                  attrs[kSecAttrTokenID as String] as? String == kSecAttrTokenIDSecureEnclave as String,
                  attrs[kSecAttrKeySizeInBits as String] as? Int == 384 else { throw Failure.missingKey }
            var error: Unmanaged<CFError>?
            guard let der = SecKeyCreateSignature(key, .ecdsaSignatureMessageX962SHA384, data as CFData, &error) else {
                if let error { throw error.takeRetainedValue() }
                throw Failure.missingKey
            }
            return try P384.Signing.ECDSASignature(derRepresentation: der as Data).rawRepresentation
        }
        guard let bytes = value as? Data else { throw Failure.missingKey }

        let key = try SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: bytes,
                                                           authenticationContext: request[kSecUseAuthenticationContext as String] as? LAContext)
        return try key.signature(for: data).rawRepresentation
    }

    static func checkNotifications(requestPermission: Bool = false, test: Bool = false) async throws {
        let center = UNUserNotificationCenter.current()
        let granted = requestPermission ? try await center.requestAuthorization(options: [.alert, .sound, .badge]) : nil
        let settings = await center.notificationSettings()
        guard settings.authorizationStatus == .authorized else {
            let response = granted.map { $0 ? " Permission request returned granted." : " Permission request returned not granted." } ?? ""
            let message = settings.authorizationStatus == .notDetermined
                ? "iOS has no saved notification authorization for this app.\(response)"
                : "Notifications are not fully authorized (status \(settings.authorizationStatus.rawValue)).\(response)"
            throw Failure.notificationSettings(message)
        }
        guard settings.alertSetting == .enabled else {
            throw Failure.notificationSettings("Notifications are authorized, but alerts are not enabled.")
        }
        switch settings.timeSensitiveSetting {
        case .enabled: break
        case .notSupported:
            throw Failure.notificationSettings("Notifications are authorized, but iOS does not expose Time Sensitive Alerts for this app registration.")
        default:
            throw Failure.notificationSettings("Notifications are authorized, but Time Sensitive Alerts are off.")
        }
        if test {
            let content = UNMutableNotificationContent()
            content.title = "SEP SSH Agent notification test"
            content.body = "This is a Time Sensitive test. No SSH key was used."
            content.interruptionLevel = .timeSensitive
            content.sound = .default
            try await center.add(UNNotificationRequest(identifier: UUID().uuidString, content: content, trigger: nil))
        }
    }

}
