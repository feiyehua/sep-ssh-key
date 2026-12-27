import CryptoKit
import Darwin
import Foundation

@main
enum AgentSmoke {
    static func main() throws {
        let directory = CommandLine.arguments[1]
        let daemon = Process()
        daemon.executableURL = URL(fileURLWithPath: CommandLine.arguments[2])
        daemon.arguments = [directory]
        try daemon.run()
        defer { daemon.terminate(); daemon.waitUntilExit() }

        let p256 = P256.Signing.PrivateKey()
        let p384 = P384.Signing.PrivateKey()
        let second = P256.Signing.PrivateKey()
        let keys = [
            Identity(id: "p256", algorithm: .p256, requiresVerification: true,
                     blob: Wire.keyBlob(p256.publicKey), comment: "P256 test"),
            Identity(id: "p384", algorithm: .p384, requiresVerification: true,
                     blob: Wire.keyBlob(p384.publicKey), comment: "P384 test"),
            Identity(id: "p256-direct", algorithm: .p256, requiresVerification: false,
                     blob: Wire.keyBlob(second.publicKey), comment: "P256 direct test")
        ]
        let legacy = AgentPaths.publicKey(in: directory)
        try keys[0].authorizedKey.write(to: legacy, atomically: true, encoding: .utf8)
        let migrated = try Identity.load(in: directory)
        guard migrated.count == 1, migrated[0].requiresVerification, migrated[0].blob == keys[0].blob else {
            throw AgentError.badPacket
        }
        try JSONEncoder().encode(keys).write(to: AgentPaths.identities(in: directory), options: .atomic)
        let agentPath = AgentPaths.socket("agent", in: directory)
        let appPath = AgentPaths.socket("app", in: directory)
        for _ in 0..<100 where !FileManager.default.fileExists(atPath: appPath) { usleep(10_000) }

        func sshAdd(_ args: [String]) throws -> Process {
            let process = Process()
            process.executableURL = URL(fileURLWithPath: "/usr/bin/ssh-add")
            process.environment = ["SSH_AUTH_SOCK": agentPath]
            process.arguments = args
            try process.run()
            return process
        }

        let list = try sshAdd(["-L"])
        list.waitUntilExit()
        guard list.terminationStatus == 0 else { throw AgentError.badPacket }
        for key in keys {
            let file = directory + "/" + key.id + ".pub"
            try key.authorizedKey.write(toFile: file, atomically: true, encoding: .utf8)
            let test = try sshAdd(["-T", file])
            let deadline = DispatchTime.now() + .seconds(3)
            if !key.requiresVerification {
                let group = DispatchGroup()
                group.enter()
                DispatchQueue.global().async { test.waitUntilExit(); group.leave() }
                guard group.wait(timeout: deadline) == .success else { test.terminate(); throw AgentError.timedOut }
                guard test.terminationStatus != 0 else { throw AgentError.badPacket }
                let socket = try UnixSocket.connect(to: appPath)
                try socket.writePacket(Data([2]), until: deadline)
                guard try socket.readPacket(until: deadline) == Data([0]) else { throw AgentError.badPacket }
                print("Direct key failed closed on macOS without entering the app approval queue")
                continue
            }
            var claimed = false
            while DispatchTime.now() < deadline {
                let socket = try UnixSocket.connect(to: appPath)
                try socket.writePacket(Data([2]), until: deadline)
                let payload = try socket.readPacket(until: deadline)
                if payload == Data([0]) { usleep(10_000); continue }
                var reader = PacketReader(payload)
                guard try reader.byte() == 2, try reader.integer() > 0, try reader.string() == key.blob,
                      let source = String(data: try reader.string(), encoding: .utf8),
                      source.hasPrefix("ssh-add (PID \(test.processIdentifier)) <- "),
                      source.contains("(PID \(getpid()))") else {
                    throw AgentError.badPacket
                }
                let raw: Data
                switch key.algorithm {
                case .p256: raw = try p256.signature(for: reader.rest).rawRepresentation
                case .p384: raw = try p384.signature(for: reader.rest).rawRepresentation
                }
                try socket.writePacket(Data([1]) + raw, until: deadline)
                claimed = true
                break
            }
            guard claimed else { test.terminate(); throw AgentError.timedOut }
            test.waitUntilExit()
            guard test.terminationStatus == 0 else { throw AgentError.badPacket }
            print("OpenSSH verified \(key.comment)")
        }

        let rejected = try sshAdd(["-T", directory + "/p256.pub"])
        let deadline = DispatchTime.now() + .seconds(3)
        while DispatchTime.now() < deadline {
            let socket = try UnixSocket.connect(to: appPath)
            try socket.writePacket(Data([2]), until: deadline)
            let payload = try socket.readPacket(until: deadline)
            if payload == Data([0]) { usleep(10_000); continue }
            guard payload.first == 2 else { throw AgentError.badPacket }
            try socket.writePacket(Data([2]), until: deadline)
            rejected.waitUntilExit()
            guard rejected.terminationStatus != 0 else { throw AgentError.badPacket }
            print("Explicit app rejection returned an OpenSSH failure")
            return
        }
        rejected.terminate()
        throw AgentError.timedOut
    }
}
