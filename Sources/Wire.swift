import CryptoKit
import Darwin
import Foundation

enum AgentPaths {
    static let directory = "/var/mobile/Library/SEPSSHAgent"
    static let bundleID = "com.feiyehua.sepsshagent"

    static func prepareDirectory(_ path: String) throws {
        if mkdir(path, 0o700) != 0, errno != EEXIST { throw AgentError.system(errno) }
        var info = stat()
        guard lstat(path, &info) == 0 else { throw AgentError.system(errno) }
        guard info.st_mode & S_IFMT == S_IFDIR, info.st_uid == geteuid(),
              info.st_mode & 0o077 == 0 else { throw AgentError.wrongUser }
    }

    static func socket(_ name: String, in directory: String = directory) -> String {
        directory + "/" + name + ".sock"
    }

    static func publicKey(in directory: String = directory) -> URL {
        URL(fileURLWithPath: directory + "/identity.pub")
    }

    static func identities(in directory: String = directory) -> URL {
        URL(fileURLWithPath: directory + "/identities.json")
    }

    static func signingError(in directory: String = directory) -> URL {
        URL(fileURLWithPath: directory + "/last-signing-error.txt")
    }

    static func returnToPreviousApp(in directory: String = directory) -> URL {
        URL(fileURLWithPath: directory + "/return-to-previous-app")
    }
}

enum KeyAlgorithm: String, Codable, Sendable {
    case p256 = "ecdsa-sha2-nistp256"
    case p384 = "ecdsa-sha2-nistp384"

    var name: String { self == .p256 ? "P-256" : "P-384" }
    var curve: String { self == .p256 ? "nistp256" : "nistp384" }
    var componentSize: Int { self == .p256 ? 32 : 48 }
}

struct Identity: Codable, Identifiable, Sendable {
    let id: String
    let algorithm: KeyAlgorithm
    let requiresVerification: Bool
    let blob: Data
    var comment: String

    var fingerprint: String {
        "SHA256:" + Data(SHA256.hash(data: blob)).base64EncodedString().replacingOccurrences(of: "=", with: "")
    }

    var authorizedKey: String { "\(algorithm.rawValue) \(blob.base64EncodedString()) \(comment)" }

    var exportURL: URL {
        if id == "ssh-p256" { return AgentPaths.publicKey() }
        return URL(fileURLWithPath: AgentPaths.directory + "/" + (UUID(uuidString: id)?.uuidString ?? "invalid") + ".pub")
    }

    static let limit = 32

    static func load(in directory: String = AgentPaths.directory) throws -> [Self] {
        do {
            return try JSONDecoder().decode([Self].self, from: Data(contentsOf: AgentPaths.identities(in: directory)))
        } catch let error as CocoaError where error.code == .fileReadNoSuchFile {
            guard let line = try? String(contentsOf: AgentPaths.publicKey(in: directory), encoding: .utf8) else { return [] }
            let fields = line.split(whereSeparator: \.isWhitespace)
            guard fields.count >= 2, fields[0] == KeyAlgorithm.p256.rawValue,
                  let blob = Data(base64Encoded: String(fields[1])), (try? P256.Signing.PublicKey(x963Representation: Wire.point(from: blob, algorithm: .p256))) != nil else {
                throw AgentError.badPacket
            }
            return [Self(id: "ssh-p256", algorithm: .p256, requiresVerification: true, blob: blob, comment: Wire.comment)]
        }
    }
}

enum AgentError: Error {
    case badPacket
    case timedOut
    case disconnected
    case wrongUser
    case system(Int32)
}

enum Wire {
    static let maxPacket = 256 * 1024
    static let comment = "iphone-secure-enclave"
    static let failure = Data([5])

    static func integer(_ value: UInt32) -> Data {
        withUnsafeBytes(of: value.bigEndian) { Data($0) }
    }

    static func string(_ value: Data) -> Data {
        integer(UInt32(value.count)) + value
    }

    static func string(_ value: String) -> Data {
        string(Data(value.utf8))
    }

    static func keyBlob(_ publicKey: P256.Signing.PublicKey) -> Data {
        keyBlob(.p256, point: publicKey.x963Representation)
    }

    static func keyBlob(_ publicKey: P384.Signing.PublicKey) -> Data {
        keyBlob(.p384, point: publicKey.x963Representation)
    }

    private static func keyBlob(_ algorithm: KeyAlgorithm, point: Data) -> Data {
        string(algorithm.rawValue) + string(algorithm.curve) + string(point)
    }

    static func point(from blob: Data, algorithm: KeyAlgorithm) throws -> Data {
        var reader = PacketReader(blob)
        guard try reader.string() == Data(algorithm.rawValue.utf8),
              try reader.string() == Data(algorithm.curve.utf8) else { throw AgentError.badPacket }
        let point = try reader.string()
        guard reader.isEmpty, point.first == 4, point.count == 1 + 2 * algorithm.componentSize else {
            throw AgentError.badPacket
        }
        return point
    }

    static func verifiedReply(_ raw: Data, for data: Data, identity: Identity) throws -> Data {
        let algorithm = identity.algorithm
        let point = try point(from: identity.blob, algorithm: algorithm)
        switch algorithm {
        case .p256:
            let key = try P256.Signing.PublicKey(x963Representation: point)
            let signature = try P256.Signing.ECDSASignature(rawRepresentation: raw)
            guard key.isValidSignature(signature, for: data) else { throw AgentError.badPacket }
        case .p384:
            let key = try P384.Signing.PublicKey(x963Representation: point)
            let signature = try P384.Signing.ECDSASignature(rawRepresentation: raw)
            guard key.isValidSignature(signature, for: data) else { throw AgentError.badPacket }
        }

        func mpint(_ bytes: Data.SubSequence) -> Data {
            let magnitude = Data(bytes.drop(while: { $0 == 0 }))
            let prefix = (magnitude.first ?? 0) >= 128 ? Data([0]) : Data()
            return string(prefix + magnitude)
        }

        let size = algorithm.componentSize
        let components = mpint(raw.prefix(size)) + mpint(raw.suffix(size))
        return Data([14]) + string(string(algorithm.rawValue) + string(components))
    }
}

struct PacketReader {
    private var remaining: Data.SubSequence

    init(_ bytes: Data) { remaining = bytes[...] }
    var isEmpty: Bool { remaining.isEmpty }
    var rest: Data { Data(remaining) }

    mutating func byte() throws -> UInt8 {
        guard let byte = remaining.popFirst() else { throw AgentError.badPacket }
        return byte
    }

    mutating func integer() throws -> UInt32 {
        guard remaining.count >= 4 else { throw AgentError.badPacket }
        let value = remaining.prefix(4).reduce(UInt32(0)) { ($0 << 8) | UInt32($1) }
        remaining = remaining.dropFirst(4)
        return value
    }

    mutating func string() throws -> Data {
        let length = Int(try integer())
        guard length <= remaining.count else { throw AgentError.badPacket }
        let data = Data(remaining.prefix(length))
        remaining = remaining.dropFirst(length)
        return data
    }
}
