import CryptoKit
import Darwin
import Foundation

private final class SigningRequest {
    let data: Data
    let identity: Identity
    let source: String
    let deadline = DispatchTime.now() + .seconds(30)
    let finished = DispatchSemaphore(value: 0)

    // Both fields are protected by Agent.lock.
    var claimed = false
    var signature: Data?
    var rejected = false

    init(data: Data, identity: Identity, source: String) {
        self.data = data
        self.identity = identity
        self.source = source
    }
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
            let identities = try Identity.load(in: directory)
            guard identities.count <= Identity.limit else { throw AgentError.badPacket }
            return identities.reduce(into: Data([12]) + Wire.integer(UInt32(identities.count))) { result, identity in
                result += Wire.string(identity.blob) + Wire.string(identity.comment)
            }
        case 13:
            let blob = try reader.string()
            let data = try reader.string()
            guard try reader.integer() == 0, reader.isEmpty,
                  let identity = try Identity.load(in: directory).first(where: { $0.blob == blob }) else { return Wire.failure }
            if !identity.requiresVerification {
                #if os(iOS)
                do {
                    if let error = SEPCheckSignatureNotification(AgentPaths.bundleID, nil) {
                        return directFailure(error, for: identity)
                    }
                    guard !socket.disconnected else { return Wire.failure }
                    let raw = try Signer.sign(data, with: identity, context: nil)
                    let reply = try Wire.verifiedReply(raw, for: data, identity: identity)
                    guard !socket.disconnected else { return Wire.failure }
                    if let error = SEPCheckSignatureNotification(AgentPaths.bundleID, "\(identity.comment) · \(identity.fingerprint)") {
                        return directFailure(error, for: identity)
                    }
                    try? FileManager.default.removeItem(at: AgentPaths.signingError(in: directory))
                    return reply
                } catch {
                    return directFailure(error.localizedDescription, for: identity)
                }
                #else
                return Wire.failure
                #endif
            }
            return requestSignature(data, identity: identity, on: socket) ?? Wire.failure
        default:
            return Wire.failure
        }
    }

    private func directFailure(_ reason: String, for identity: Identity) -> Data {
        let message = "Direct signing failed for \(identity.comment): \(reason)"
        NSLog("%@", message)
        try? message.write(to: AgentPaths.signingError(in: directory), atomically: true, encoding: .utf8)
        return Wire.failure
    }

    private func requestSignature(_ data: Data, identity: Identity, on socket: UnixSocket) -> Data? {
        let source = socket.peerProcessChain()
        let sourceFits = 13 + identity.blob.count + data.count + source.utf8.count <= Wire.maxPacket
        let request = SigningRequest(data: data, identity: identity, source: sourceFits ? source : "")
        guard lock.withLock({
            guard pending == nil else { return false }
            pending = request
            return true
        }) else { return nil }
        defer { lock.withLock { pending = nil } }

        var previousApp: String?
        if let launcher {
            #if os(iOS)
            if FileManager.default.fileExists(atPath: AgentPaths.returnToPreviousApp(in: directory).path),
               let current = frontmostApplication(), current != AgentPaths.bundleID, current != "com.apple.springboard" {
                previousApp = current
            }
            #endif
            if !openApp(AgentPaths.bundleID, using: launcher) { previousApp = nil }
        }
        while DispatchTime.now() < request.deadline, !socket.disconnected {
            let check = min(request.deadline, .now() + .milliseconds(250))
            if request.finished.wait(timeout: check) == .success {
                guard !socket.disconnected, DispatchTime.now() < request.deadline else { return nil }
                let (signature, rejected) = lock.withLock { (request.signature, request.rejected) }
                let reply = signature.flatMap { try? Wire.verifiedReply($0, for: data, identity: identity) }
                #if os(iOS)
                if reply != nil || rejected, let previousApp, let launcher,
                   FileManager.default.fileExists(atPath: AgentPaths.returnToPreviousApp(in: directory).path),
                   frontmostApplication() == AgentPaths.bundleID {
                    _ = openApp(previousApp, using: launcher)
                }
                #endif
                return reply
            }
        }
        return nil
    }

    func serveApp(_ socket: UnixSocket) throws {
        guard try socket.peerUID() == geteuid() else { throw AgentError.wrongUser }
        let handshake = DispatchTime.now() + .seconds(1)
        guard try socket.readPacket(until: handshake) == Data([2]) else { throw AgentError.badPacket }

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
        var rejected = false
        defer {
            lock.withLock {
                guard pending === request, DispatchTime.now() < request.deadline else { return }
                request.signature = signature
                request.rejected = rejected
                request.finished.signal()
            }
        }
        let header = Data([2]) + Wire.integer(milliseconds) + Wire.string(request.identity.blob) + Wire.string(request.source)
        try socket.writePacket(header + request.data,
                               until: handshake)
        let reply = try socket.readPacket(until: request.deadline)
        if reply.count == 1 + 2 * request.identity.algorithm.componentSize, reply.first == 1 {
            signature = Data(reply.dropFirst())
        }
        rejected = reply == Data([2])
    }

    private func openApp(_ bundleID: String, using launcher: String) -> Bool {
        lock.withLock {
            guard appLaunchPID == 0 else { return false }
            let args = [launcher, "--bundleid", bundleID].map { value in
                value.withCString { strdup($0) }
            }
            defer { args.forEach { free($0) } }
            guard args.allSatisfy({ $0 != nil }) else {
                NSLog("uiopen arguments could not be allocated")
                return false
            }
            var arguments = args + [nil]
            var environment: [UnsafeMutablePointer<CChar>?] = [nil]
            var pid: pid_t = 0
            let status = posix_spawn(&pid, launcher, nil, nil, &arguments, &environment)
            guard status == 0 else {
                NSLog("uiopen failed to start: %d", status)
                return false
            }
            let child = pid
            appLaunchPID = pid
            DispatchQueue.global().async {
                var status: Int32 = 0
                while waitpid(child, &status, 0) == -1 && errno == EINTR {}
                if status != 0 { NSLog("uiopen exited with wait status %d", status) }
                self.lock.withLock { self.appLaunchPID = 0 }
            }
            return true
        }
    }
}

private extension UnixSocket {
    func peerProcessChain() -> String {
        var pid: pid_t = 0
        var length = socklen_t(MemoryLayout<pid_t>.size)
        guard getsockopt(fd, SOL_LOCAL, LOCAL_PEERPID, &pid, &length) == 0,
              length == MemoryLayout<pid_t>.size, pid > 0 else { return "" }
        let peerPID = pid
        var chain: [String] = []
        var visited: Set<pid_t> = []
        while pid > 1, chain.count < 6, visited.insert(pid).inserted {
            var process = kinfo_proc()
            var size = MemoryLayout<kinfo_proc>.size
            var mib = [CTL_KERN, KERN_PROC, KERN_PROC_PID, pid]
            guard sysctl(&mib, UInt32(mib.count), &process, &size, nil, 0) == 0,
                  size == MemoryLayout<kinfo_proc>.size, process.kp_proc.p_pid == pid else { break }
            let name = withUnsafeBytes(of: process.kp_proc.p_comm) { bytes in
                String(decoding: bytes.prefix { $0 != 0 }, as: UTF8.self)
                    .unicodeScalars.filter { !CharacterSet.controlCharacters.contains($0) }
            }
            guard !name.isEmpty else { break }
            chain.append("\(String(String.UnicodeScalarView(name))) (PID \(pid))")
            pid = process.kp_eproc.e_ppid
        }
        return chain.isEmpty ? "PID \(peerPID) (name unavailable)" : chain.joined(separator: " <- ")
    }
}

#if os(iOS)
private let frontmostApplicationAPI: (@convention(c) () -> Unmanaged<CFString>?)? = {
    let path = "/System/Library/PrivateFrameworks/SpringBoardServices.framework/SpringBoardServices"
    guard let framework = dlopen(path, RTLD_LAZY),
          let symbol = dlsym(framework, "SBSCopyFrontmostApplicationDisplayIdentifier") else { return nil }
    return unsafeBitCast(symbol, to: (@convention(c) () -> Unmanaged<CFString>?).self)
}()

private func frontmostApplication() -> String? {
    guard let id = frontmostApplicationAPI?()?.takeRetainedValue() else { return nil }
    let value = id as String
    return value.isEmpty ? nil : value
}
#endif

private func listen(_ socket: UnixSocket, capacity: Int, handler: @escaping (UnixSocket) throws -> Void) -> DispatchSourceRead {
    let queue = DispatchQueue(label: "com.feiyehua.sepsshagent.accept")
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
        #if os(iOS)
        if args == ["--frontmost"] {
            guard let id = frontmostApplication() else {
                fputs("SpringBoard did not return a frontmost application\n", stderr)
                exit(1)
            }
            print(id)
            return
        }
        #endif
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
