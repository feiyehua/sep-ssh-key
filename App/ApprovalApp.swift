import CryptoKit
import LocalAuthentication
import SwiftUI

private struct Approval: Sendable {
    let socket: UnixSocket
    let data: Data
    let deadline: DispatchTime

    static func next() throws -> Self? {
        let socket = try UnixSocket.connect(to: AgentPaths.socket("app"))
        guard try socket.peerUID() == geteuid() else { throw AgentError.wrongUser }
        let start = DispatchTime.now()
        let handshake = start + .seconds(1)
        try socket.writePacket(Data([1]), until: handshake)
        let payload = try socket.readPacket(until: handshake)
        if payload == Data([0]) { return nil }
        var reader = PacketReader(payload)
        guard try reader.byte() == 1 else { throw AgentError.badPacket }
        let milliseconds = try reader.integer()
        guard milliseconds <= 30_000 else { throw AgentError.badPacket }
        return Self(socket: socket, data: Data(payload.dropFirst(5)), deadline: start + .milliseconds(Int(milliseconds)))
    }

    var expired: Bool { DispatchTime.now() >= deadline || socket.disconnected }

    func reply(_ signature: Data?) throws {
        let packet = signature.map { Data([1]) + $0 } ?? Data([0])
        try socket.writePacket(packet, until: min(deadline, .now() + .seconds(1)))
    }
}

@main
struct SEPSSHApp: App {
    var body: some Scene {
        WindowGroup { ApprovalView() }
    }
}

private struct ApprovalView: View {
    @Environment(\.scenePhase) private var phase
    @State private var fingerprint: String?
    @State private var request: Approval?
    @State private var context: LAContext?
    @State private var status = "Publish a Secure Enclave key to get started."

    var body: some View {
        NavigationStack {
            Form {
                Section("Secure Enclave key") {
                    if let fingerprint {
                        Text(fingerprint).font(.footnote.monospaced()).textSelection(.enabled)
                    } else {
                        Button("Create or load SSH key", action: publish)
                    }
                }
                Section("SSH agent") {
                    Text(status)
                    if let request {
                        Text(Data(SHA256.hash(data: request.data)).base64EncodedString())
                            .font(.footnote.monospaced())
                        Button("Sign with Face ID", action: sign).disabled(context != nil)
                        Button("Reject", role: .destructive) { finish(nil, status: "Request rejected.") }
                    }
                }
            }
            .navigationTitle("SEP SSH Agent")
        }
        .task(id: phase) {
            if phase == .active {
                if fingerprint == nil, FileManager.default.fileExists(atPath: AgentPaths.publicKey().path) {
                    publish()
                }
                await poll()
            }
            if phase == .background { finish(nil, status: "Request canceled.") }
        }
    }

    private func publish() {
        do {
            fingerprint = try Signer.publishIdentity()
            status = "Key ready. Waiting for the SSH agent."
        } catch {
            status = "Key setup failed: \(error)"
        }
    }

    private func poll() async {
        while !Task.isCancelled {
            if let request, request.expired {
                finish(nil, status: "SSH request expired.")
            } else if fingerprint != nil, request == nil {
                do {
                    let next = try await Task.detached { try Approval.next() }.value
                    if Task.isCancelled { return }
                    if let next {
                        request = next
                        status = "Approve only a request you just initiated."
                    } else if status == "Key ready. Waiting for the SSH agent." || status == "Cannot reach the SSH agent." {
                        status = "Waiting for SSH requests."
                    }
                } catch {
                    if Task.isCancelled { return }
                    status = "Cannot reach the SSH agent."
                }
            }
            try? await Task.sleep(nanoseconds: 350_000_000)
        }
    }

    private func sign() {
        guard let request, !request.expired, context == nil, phase == .active else { return }
        let authentication = LAContext()
        authentication.localizedReason = "Approve this SSH signature"
        authentication.localizedFallbackTitle = ""
        authentication.touchIDAuthenticationAllowableReuseDuration = 0
        context = authentication
        Task { @MainActor in
            let result = await Task.detached {
                Result { try Signer.signature(for: request.data, context: authentication) }
            }.value
            guard context === authentication else { return }
            switch result {
            case .success(let signature): finish(signature, status: "SSH signature sent.")
            case .failure(let error): finish(nil, status: "Signing failed: \(error.localizedDescription)")
            }
        }
    }

    private func finish(_ signature: Data?, status message: String) {
        guard let request else { return }
        self.request = nil
        context?.invalidate()
        context = nil
        do {
            try request.reply(signature)
            status = message
        } catch {
            status = "SSH request ended."
        }
    }
}
