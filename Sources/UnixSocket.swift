import Darwin
import Foundation

final class UnixSocket: @unchecked Sendable {
    let fd: Int32

    private init(_ fd: Int32) throws {
        guard fd >= 0 else { throw AgentError.system(errno) }
        // Set these before assigning fd so a failure has a single owner for close().
        var enabled: Int32 = 1
        guard fcntl(fd, F_SETFD, FD_CLOEXEC) == 0,
              fcntl(fd, F_SETFL, O_NONBLOCK) == 0,
              setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &enabled, socklen_t(4)) == 0 else {
            let error = errno
            Darwin.close(fd)
            throw AgentError.system(error)
        }
        self.fd = fd
    }

    deinit { Darwin.close(fd) }

    static func listener(at path: String) throws -> UnixSocket {
        let socket = try UnixSocket(Darwin.socket(AF_UNIX, SOCK_STREAM, 0))
        var info = stat()
        if lstat(path, &info) == 0 {
            guard info.st_mode & S_IFMT == S_IFSOCK, info.st_uid == geteuid(),
                  unlink(path) == 0 else { throw AgentError.wrongUser }
        } else if errno != ENOENT {
            throw AgentError.system(errno)
        }
        try withAddress(path) { address, length in
            guard bind(socket.fd, address, length) == 0, listen(socket.fd, 16) == 0 else {
                throw AgentError.system(errno)
            }
        }
        return socket
    }

    static func connect(to path: String) throws -> UnixSocket {
        let socket = try UnixSocket(Darwin.socket(AF_UNIX, SOCK_STREAM, 0))
        try withAddress(path) { address, length in
            if Darwin.connect(socket.fd, address, length) == 0 { return }
            guard errno == EINPROGRESS else { throw AgentError.system(errno) }
            try socket.wait(for: Int16(POLLOUT), until: .now() + .seconds(1))
            var error: Int32 = 0
            var count = socklen_t(MemoryLayout.size(ofValue: error))
            guard getsockopt(socket.fd, SOL_SOCKET, SO_ERROR, &error, &count) == 0 else {
                throw AgentError.system(errno)
            }
            guard error == 0 else { throw AgentError.system(error) }
        }
        return socket
    }

    func accept() throws -> UnixSocket {
        try UnixSocket(Darwin.accept(fd, nil, nil))
    }

    func peerUID() throws -> uid_t {
        var uid: uid_t = 0
        var gid: gid_t = 0
        guard getpeereid(fd, &uid, &gid) == 0 else { throw AgentError.system(errno) }
        return uid
    }

    func readPacket(until deadline: DispatchTime) throws -> Data {
        var header = PacketReader(try read(4, until: deadline))
        let count = Int(try header.integer())
        guard count > 0, count <= Wire.maxPacket else { throw AgentError.badPacket }
        return try read(count, until: deadline)
    }

    func writePacket(_ data: Data, until deadline: DispatchTime) throws {
        let packet = Wire.string(data)
        try packet.withUnsafeBytes { bytes in
            guard let start = bytes.baseAddress else { throw AgentError.badPacket }
            var sent = 0
            while sent < bytes.count {
                try wait(for: Int16(POLLOUT), until: deadline)
                let result = Darwin.write(fd, start + sent, bytes.count - sent)
                if result > 0 {
                    sent += result
                } else if result == 0 || (errno != EAGAIN && errno != EINTR) {
                    throw AgentError.disconnected
                }
            }
        }
    }

    // A non-consuming check lets the daemon cancel an abandoned approval.
    var disconnected: Bool {
        var byte: UInt8 = 0
        let result = recv(fd, &byte, 1, MSG_PEEK | MSG_DONTWAIT)
        return result == 0 || (result < 0 && errno != EAGAIN && errno != EINTR)
    }

    private func read(_ count: Int, until deadline: DispatchTime) throws -> Data {
        var data = Data(count: count)
        try data.withUnsafeMutableBytes { (bytes: UnsafeMutableRawBufferPointer) in
            guard let start = bytes.baseAddress else { throw AgentError.badPacket }
            var received = 0
            while received < count {
                try wait(for: Int16(POLLIN), until: deadline)
                let result = Darwin.read(fd, start + received, count - received)
                if result > 0 {
                    received += result
                } else if result == 0 || (errno != EAGAIN && errno != EINTR) {
                    throw AgentError.disconnected
                }
            }
        }
        return data
    }

    private func wait(for events: Int16, until deadline: DispatchTime) throws {
        var descriptor = pollfd(fd: fd, events: events, revents: 0)
        while true {
            let now = DispatchTime.now().uptimeNanoseconds
            guard deadline.uptimeNanoseconds > now else { throw AgentError.timedOut }
            let nanoseconds = deadline.uptimeNanoseconds - now
            let milliseconds = Int32(min((nanoseconds - 1) / 1_000_000 + 1, UInt64(Int32.max)))
            let result = poll(&descriptor, 1, milliseconds)
            if result > 0 { return }
            if result == 0 { throw AgentError.timedOut }
            if errno != EINTR { throw AgentError.system(errno) }
        }
    }

    private static func withAddress<T>(_ path: String, _ body: (UnsafePointer<sockaddr>, socklen_t) throws -> T) throws -> T {
        var address = sockaddr_un()
        let name = path.utf8CString
        guard name.count <= MemoryLayout.size(ofValue: address.sun_path) else {
            throw AgentError.system(ENAMETOOLONG)
        }
        address.sun_family = sa_family_t(AF_UNIX)
        let length = socklen_t(MemoryLayout<sockaddr_un>.size)
        address.sun_len = UInt8(length)
        withUnsafeMutableBytes(of: &address.sun_path) { buffer in
            name.withUnsafeBytes { buffer.copyBytes(from: $0) }
        }
        return try withUnsafePointer(to: &address) { pointer in
            try pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                try body($0, length)
            }
        }
    }
}
