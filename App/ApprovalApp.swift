import LocalAuthentication
import SwiftUI
import UserNotifications

private struct Approval: Sendable {
    let socket: UnixSocket
    let data: Data
    let blob: Data
    let source: String
    let deadline: DispatchTime

    static func next() throws -> Self? {
        let socket = try UnixSocket.connect(to: AgentPaths.socket("app"))
        guard try socket.peerUID() == geteuid() else { throw AgentError.wrongUser }
        let start = DispatchTime.now()
        let handshake = start + .seconds(1)
        try socket.writePacket(Data([2]), until: handshake)
        let payload = try socket.readPacket(until: handshake)
        if payload == Data([0]) { return nil }
        var reader = PacketReader(payload)
        guard try reader.byte() == 2 else { throw AgentError.badPacket }
        let milliseconds = try reader.integer()
        guard milliseconds <= 30_000 else { throw AgentError.badPacket }
        let blob = try reader.string()
        guard let source = String(data: try reader.string(), encoding: .utf8) else { throw AgentError.badPacket }
        return Self(socket: socket, data: reader.rest, blob: blob, source: source, deadline: start + .milliseconds(Int(milliseconds)))
    }

    var expired: Bool { DispatchTime.now() >= deadline || socket.disconnected }

    func reply(_ signature: Data?, rejected: Bool) throws {
        let packet = signature.map { Data([1]) + $0 } ?? Data([rejected ? 2 : 0])
        try socket.writePacket(packet, until: min(deadline, .now() + .seconds(1)))
    }
}

@main
struct SEPSSHApp: App {
    @UIApplicationDelegateAdaptor(NotificationDelegate.self) private var notifications
    var body: some Scene {
        WindowGroup { ApprovalView() }
    }
}

final class NotificationDelegate: NSObject, UIApplicationDelegate, UNUserNotificationCenterDelegate {
    func application(_ application: UIApplication, didFinishLaunchingWithOptions options: [UIApplication.LaunchOptionsKey: Any]? = nil) -> Bool {
        UNUserNotificationCenter.current().delegate = self
        return true
    }

    func userNotificationCenter(_ center: UNUserNotificationCenter, willPresent notification: UNNotification) async -> UNNotificationPresentationOptions {
        [.banner, .list, .sound]
    }
}

private struct ApprovalView: View {
    @Environment(\.scenePhase) private var phase
    @Environment(\.openURL) private var openURL
    @State private var identities: [Identity] = []
    @State private var request: Approval?
    @State private var showApproval = false
    @State private var context: LAContext?
    @State private var processing = false
    @State private var adding = false
    @State private var editing: Identity?
    @State private var removing: Identity?
    @State private var comment = ""
    @State private var algorithm: KeyAlgorithm = .p256
    @State private var requiresVerification = true
    @State private var status = "Connecting to the SSH agent."
    @State private var latestSigningError: String?
    @State private var presentedError: String?
    @State private var notificationStatus = "Not checked."
    @State private var checkingNotifications = false
    @State private var returnToPreviousApp = false

    var body: some View {
        NavigationStack {
            Form {
                Section("SSH keys") {
                    ForEach(identities) { identity in
                        VStack(alignment: .leading, spacing: 6) {
                            Text(identity.comment).font(.headline)
                            Text(identity.algorithm.name + " (Secure Enclave)").font(.subheadline)
                            Text(identity.requiresVerification ? "Face ID required" : "Direct signing · Time Sensitive alerts")
                                .font(.caption).foregroundStyle(.secondary)
                            Text(identity.fingerprint).font(.footnote.monospaced())
                            Text(identity.exportURL.lastPathComponent).font(.caption.monospaced())
                        }
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .contentShape(Rectangle())
                        .contextMenu {
                            Button("Copy Public Key") { UIPasteboard.general.string = identity.authorizedKey }
                            Button("Copy Public Key Path") { UIPasteboard.general.string = identity.exportURL.path }
                            Divider()
                            Button("Edit Comment") { comment = identity.comment; editing = identity }
                            Button("Delete Key", role: .destructive) { removing = identity }
                        }
                    }
                    Button("Add SSH Key") {
                        comment = ""
                        algorithm = .p256
                        requiresVerification = true
                        adding = true
                    }
                    .disabled(identities.count >= Identity.limit)
                }
                Section("SSH agent") {
                    let socketPath = AgentPaths.socket("agent")
                    VStack(alignment: .leading, spacing: 6) {
                        Text("SSH_AUTH_SOCK").font(.subheadline)
                        Text(socketPath)
                            .font(.footnote.monospaced())
                            .fixedSize(horizontal: false, vertical: true)
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .contentShape(Rectangle())
                    .contextMenu {
                        Button("Copy Socket Path") { UIPasteboard.general.string = socketPath }
                    }
                    Text(status)
                    if let latestSigningError {
                        Text(latestSigningError).foregroundStyle(.red).textSelection(.enabled)
                    }
                    Toggle("Return to previous app after approval", isOn: Binding(
                        get: { returnToPreviousApp }, set: setReturnToPreviousApp
                    ))
                }
                Section("Notifications") {
                    Text(notificationStatus).textSelection(.enabled)
                    Button("Request Notification Permission") { checkNotifications(requestPermission: true) }
                        .disabled(checkingNotifications)
                    Button("Send Time Sensitive Test") { checkNotifications(test: true) }
                        .disabled(checkingNotifications)
                    if let settings = URL(string: UIApplication.openNotificationSettingsURLString) {
                        Button("Open Notification Settings") { openURL(settings) }
                    }
                }
            }
            .navigationTitle("SEP SSH Agent")
        }
        .sheet(isPresented: $adding) {
            NavigationStack {
                Form {
                    TextField("Comment", text: $comment)
                    Picker("Secure Enclave", selection: $algorithm) {
                        Text("P-256").tag(KeyAlgorithm.p256)
                        Text("P-384").tag(KeyAlgorithm.p384)
                    }
                    if algorithm == .p384 {
                        Text("P-384 requires device and iOS support.").font(.footnote)
                    }
                    Toggle("Require Face ID", isOn: $requiresVerification)
                    if !requiresVerification {
                        Text("Anyone with access to the agent socket can use this key. Each signature requires a Time Sensitive notification.")
                            .foregroundStyle(.secondary)
                    }
                }
                .disabled(processing)
                .navigationTitle("New SSH Key")
                .toolbar {
                    ToolbarItem(placement: .cancellationAction) { Button("Cancel") { adding = false }.disabled(processing) }
                    ToolbarItem(placement: .confirmationAction) { Button("Create", action: create).disabled(processing) }
                }
                .interactiveDismissDisabled(processing)
            }
        }
        .alert("Edit Comment", isPresented: Binding(get: { editing != nil }, set: { if !$0 { editing = nil } })) {
            TextField("Comment", text: $comment)
            Button("Save") { if let editing { update { try Signer.rename(editing.id, comment: comment) } } }
            Button("Cancel", role: .cancel) {}
        }
        .alert("Delete SSH key?", isPresented: Binding(get: { removing != nil }, set: { if !$0 { removing = nil } })) {
            Button("Delete", role: .destructive) { if let removing { update { try Signer.delete(removing.id) } } }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("This permanently removes the private key from this device.")
        }
        .alert("SEP SSH Agent", isPresented: Binding(get: { presentedError != nil }, set: { if !$0 { presentedError = nil } })) {
            Button("OK", role: .cancel) {}
        } message: {
            Text(presentedError ?? "")
        }
        .alert("Approve SSH signature?", isPresented: $showApproval, presenting: request) { request in
            Button("Reject", role: .cancel) {
                guard self.request?.socket === request.socket else { return }
                finish(nil, status: "Request rejected.", rejected: true)
            }
            Button("Sign with Face ID") {
                guard self.request?.socket === request.socket else { return }
                if let identity = identities.first(where: { $0.blob == request.blob && $0.requiresVerification }) {
                    sign(identity, request: request)
                } else {
                    finish(nil, status: "The requested key no longer exists.")
                }
            }
        } message: { request in
            let key = identities.first(where: { $0.blob == request.blob })?.comment ?? "Unknown"
            let source = request.source.isEmpty ? "Unknown" : request.source
            Text("Key: \(key)\nLocal process and parents: \(source)")
        }
        .task(id: phase) {
            if phase == .active {
                returnToPreviousApp = FileManager.default.fileExists(atPath: AgentPaths.returnToPreviousApp().path)
                update { try Signer.export(Identity.load()) }
                checkNotifications()
                await poll()
            }
            if phase == .background { finish(nil, status: "Request canceled.") }
        }
    }

    private func setReturnToPreviousApp(_ enabled: Bool) {
        let setting = AgentPaths.returnToPreviousApp()
        do {
            if enabled {
                try AgentPaths.prepareDirectory(AgentPaths.directory)
                try Data().write(to: setting, options: .atomic)
            } else if FileManager.default.fileExists(atPath: setting.path) {
                try FileManager.default.removeItem(at: setting)
            }
            returnToPreviousApp = enabled
        } catch {
            presentedError = error.localizedDescription
        }
    }

    private func checkNotifications(requestPermission: Bool = false, test: Bool = false) {
        guard !checkingNotifications else { return }
        checkingNotifications = true
        Task { @MainActor in
            defer { checkingNotifications = false }
            do {
                try await Signer.checkNotifications(requestPermission: requestPermission, test: test)
                notificationStatus = test ? "iOS accepted the Time Sensitive test notification." : "Time Sensitive notifications enabled."
            } catch {
                notificationStatus = error.localizedDescription
            }
        }
    }

    private func update(_ mutation: () throws -> Void) {
        do {
            try mutation()
            identities = try Identity.load()
        } catch {
            presentedError = error.localizedDescription
        }
    }

    private func create() {
        let remark = comment
        let verify = requiresVerification
        let selected = algorithm
        processing = true
        Task { @MainActor in
            defer { processing = false }
            do {
                try Signer.create(comment: remark, algorithm: selected, requiresVerification: verify)
                identities = try Identity.load()
                adding = false
                if !verify { checkNotifications(requestPermission: true) }
            } catch {
                adding = false
                presentedError = "Could not create key: \(error.localizedDescription)"
            }
        }
    }

    private func poll() async {
        while !Task.isCancelled {
            latestSigningError = try? String(contentsOf: AgentPaths.signingError(), encoding: .utf8)
            if let request, request.expired {
                finish(nil, status: "SSH request expired.")
            } else if request == nil, !processing, !adding, editing == nil, removing == nil, presentedError == nil {
                do {
                    let next = try await Task.detached { try Approval.next() }.value
                    if Task.isCancelled { return }
                    if let next {
                        request = next
                        if identities.contains(where: { $0.blob == next.blob && $0.requiresVerification }) {
                            status = "Waiting for SSH approval."
                            showApproval = true
                        } else { finish(nil, status: "The requested key no longer exists.") }
                    } else if status == "Connecting to the SSH agent." || status == "Cannot reach the SSH agent." {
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

    private func sign(_ identity: Identity, request: Approval) {
        guard identity.requiresVerification, !request.expired, !processing, phase == .active else { return }
        let authentication = LAContext()
        authentication.localizedReason = "Approve this SSH signature"
        authentication.localizedFallbackTitle = ""
        authentication.touchIDAuthenticationAllowableReuseDuration = 0
        context = authentication
        processing = true
        Task { @MainActor in
            defer { processing = false }
            do {
                let signature = try await Task.detached { try Signer.sign(request.data, with: identity, context: authentication) }.value
                guard self.request?.socket === request.socket, !request.expired else { return }
                finish(signature, status: "SSH signature sent.")
            } catch {
                guard self.request?.socket === request.socket else { return }
                finish(nil, status: "Signing failed: \(error.localizedDescription)")
            }
        }
    }

    private func finish(_ signature: Data?, status message: String, rejected: Bool = false) {
        guard let request else { return }
        showApproval = false
        self.request = nil
        context?.invalidate()
        context = nil
        do {
            try request.reply(signature, rejected: rejected)
            status = message
        } catch {
            status = "SSH request ended."
        }
    }
}
