import CryptoKit
import Darwin
import Foundation

private final class SigningRequest {
    let data: Data
    let deadline = DispatchTime.now() + .seconds(30)
    let finished = DispatchSemaphore(value: 0)

    // Both fields are protected by Agent.lock.
    var claimed = false
    var signature: Data?

    init(data: Data) { self.data = data }
}

private final class Agent: @unchecked Sendable {
    private let lock = NSLock()
    private var pending: SigningRequest?
    private var appLaunchPID: pid_t = 0
    private let directory: String
    private let launcher: String?

    init(directory: String, launcher: String?) {
        self.directory = directory
        self.launcher = launcher
    }

    func serveSSH(_ socket: UnixSocket) throws {
        let peer = try socket.peerUID()
        guard peer == geteuid() || peer == 0 else { throw AgentError.wrongUser }
        while true {
            let packet = try socket.readPacket(until: .now() + .seconds(120))
            let response = (try? respond(to: packet, on: socket)) ?? Wire.failure
            try socket.writePacket(response, until: .now() + .seconds(2))
        }
    }

    private func respond(to packet: Data, on socket: UnixSocket) throws -> Data {
        var reader = PacketReader(packet)
        switch try reader.byte() {
        case 11 where reader.isEmpty:
            guard let identity = loadIdentity() else { return Data([12]) + Wire.integer(0) }
            return Data([12]) + Wire.integer(1) + Wire.string(identity.blob) + Wire.string(Wire.comment)
        case 13:
            let blob = try reader.string()
            let data = try reader.string()
            guard try reader.integer() == 0, reader.isEmpty,
                  let identity = loadIdentity(), identity.blob == blob,
                  let raw = requestSignature(data, on: socket),
                  let signature = try? P256.Signing.ECDSASignature(rawRepresentation: raw),
                  identity.key.isValidSignature(signature, for: data) else { return Wire.failure }
            return Wire.signatureReply(signature)
        default:
            return Wire.failure
        }
    }

    private func loadIdentity() -> (blob: Data, key: P256.Signing.PublicKey)? {
        guard let line = try? String(contentsOf: AgentPaths.publicKey(in: directory), encoding: .utf8),
              line.utf8.count <= 512 else { return nil }
        let fields = line.split(whereSeparator: \.isWhitespace)
        guard fields.count >= 2, fields[0] == Wire.algorithm,
              let blob = Data(base64Encoded: String(fields[1])),
              let key = try? Wire.publicKey(from: blob) else { return nil }
        return (blob, key)
    }

    private func requestSignature(_ data: Data, on socket: UnixSocket) -> Data? {
        let request = SigningRequest(data: data)
        guard lock.withLock({
            guard pending == nil else { return false }
            pending = request
            return true
        }) else { return nil }
        defer { lock.withLock { pending = nil } }

        if let launcher { openApp(using: launcher) }
        while DispatchTime.now() < request.deadline, !socket.disconnected {
            let check = min(request.deadline, .now() + .milliseconds(250))
            if request.finished.wait(timeout: check) == .success {
                return lock.withLock { request.signature }
            }
        }
        return nil
    }

    func serveApp(_ socket: UnixSocket) throws {
        guard try socket.peerUID() == geteuid() else { throw AgentError.wrongUser }
        let handshake = DispatchTime.now() + .seconds(1)
        guard try socket.readPacket(until: handshake) == Data([1]) else { throw AgentError.badPacket }

        let claim: (SigningRequest, UInt32)? = lock.withLock {
            guard let pending, !pending.claimed else { return nil }
            let now = DispatchTime.now().uptimeNanoseconds
            guard pending.deadline.uptimeNanoseconds > now else { return nil }
            let milliseconds = (pending.deadline.uptimeNanoseconds - now) / 1_000_000
            guard milliseconds >= 500 else { return nil }
            pending.claimed = true
            return (pending, UInt32(milliseconds))
        }
        guard let (request, milliseconds) = claim else {
            try socket.writePacket(Data([0]), until: handshake)
            return
        }

        var signature: Data?
        defer {
            lock.withLock {
                guard pending === request, DispatchTime.now() < request.deadline else { return }
                request.signature = signature
                request.finished.signal()
            }
        }
        try socket.writePacket(Data([1]) + Wire.integer(milliseconds) + request.data, until: handshake)
        let reply = try socket.readPacket(until: request.deadline)
        if reply.count == 65, reply.first == 1 {
            signature = Data(reply.dropFirst())
        }
    }

    private func openApp(using launcher: String) {
        lock.withLock {
            guard appLaunchPID == 0 else { return }
            let args = [launcher, "--bundleid", AgentPaths.bundleID].map { value in
                value.withCString { strdup($0) }
            }
            defer { args.forEach { free($0) } }
            guard args.allSatisfy({ $0 != nil }) else {
                NSLog("uiopen arguments could not be allocated")
                return
            }
            var arguments = args + [nil]
            var environment: [UnsafeMutablePointer<CChar>?] = [nil]
            var pid: pid_t = 0
            let status = posix_spawn(&pid, launcher, nil, nil, &arguments, &environment)
            guard status == 0 else {
                NSLog("uiopen failed to start: %d", status)
                return
            }
            let child = pid
            appLaunchPID = pid
            DispatchQueue.global().async {
                var status: Int32 = 0
                while waitpid(child, &status, 0) == -1 && errno == EINTR {}
                if status != 0 { NSLog("uiopen exited with wait status %d", status) }
                self.lock.withLock { self.appLaunchPID = 0 }
            }
        }
    }
}

private func listen(_ socket: UnixSocket, capacity: Int, handler: @escaping (UnixSocket) throws -> Void) -> DispatchSourceRead {
    let queue = DispatchQueue(label: "org.local.sepsshagent.accept")
    let source = DispatchSource.makeReadSource(fileDescriptor: socket.fd, queue: queue)
    let slots = DispatchSemaphore(value: capacity)
    source.setEventHandler {
        while let client = try? socket.accept() {
            guard slots.wait(timeout: .now()) == .success else { continue }
            DispatchQueue.global(qos: .userInitiated).async {
                defer { slots.signal() }
                try? handler(client)
            }
        }
    }
    source.resume()
    return source
}

@main
enum Daemon {
    static func main() throws {
        let args = Array(CommandLine.arguments.dropFirst())
        guard args.count <= 2 else {
            fputs("usage: sepsshagentd [state-directory [uiopen-path]]\n", stderr)
            exit(2)
        }
        let directory = args.first ?? AgentPaths.directory
        let launcher = args.count == 2 ? args[1] : nil
        if let launcher, !launcher.hasPrefix("/") { throw AgentError.badPacket }

        umask(0o077)
        try AgentPaths.prepareDirectory(directory)
        let lock = open(directory + "/daemon.lock", O_CREAT | O_CLOEXEC | O_NOFOLLOW | O_RDWR, 0o600)
        guard lock >= 0, flock(lock, LOCK_EX | LOCK_NB) == 0 else { throw AgentError.system(errno) }

        let agent = Agent(directory: directory, launcher: launcher)
        let ssh = try UnixSocket.listener(at: AgentPaths.socket("agent", in: directory))
        let app = try UnixSocket.listener(at: AgentPaths.socket("app", in: directory))
        let listeners = [
            listen(ssh, capacity: 16, handler: agent.serveSSH),
            listen(app, capacity: 4, handler: agent.serveApp)
        ]
        NSLog("SSH agent is listening at %@", AgentPaths.socket("agent", in: directory))
        withExtendedLifetime(listeners) { dispatchMain() }
    }
}
