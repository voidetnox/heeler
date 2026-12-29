import Foundation
import HeelerCore
import HeelerChatCore

/// A Rex Host over its built-in Tailscale HTTPS: a TLS channel straight to
/// the server's `wss://` endpoint for the control link, and one more for each
/// data link. The tailnet identity is the credential, so nothing here signs
/// in, and nothing runs on the Host: whatever needs SSH is unavailable.
package actor RexWSSTransport: RexTransport {
    package typealias OpenChannel = @Sendable () async throws -> any ByteChannel

    package static let connectTimeout: Duration = .seconds(10)

    /// `RexTransport.socket` has no WSS meaning; nothing reads it for this transport.
    package nonisolated let socket: RexSocket = {
        guard let socket = RexSocket(path: "/wss") else { preconditionFailure("constant path is valid") }
        return socket
    }()
    package nonisolated let routeID: UUID? = nil
    package nonisolated let foundSocket: RexSocket? = nil
    package nonisolated let foundKernel: String? = nil
    package nonisolated let webSocketTarget: WebSocketTarget
    private let openChannel: OpenChannel
    private let options: RexControlLink.Options
    private let sleep: RexControlLink.Sleep
    private var closed = false
    package private(set) var control: RexControlLink
    private var reconnecting: Task<RexControlLink, any Error>?

    private init(
        target: WebSocketTarget, openChannel: @escaping OpenChannel, control: RexControlLink,
        options: RexControlLink.Options, sleep: @escaping RexControlLink.Sleep
    ) {
        webSocketTarget = target
        self.openChannel = openChannel
        self.control = control
        self.options = options
        self.sleep = sleep
    }

    /// Dials `endpoint` and says hello, with `previous`'s reconnect token when
    /// there is one. Throws `TransportError`.
    package static func connect(
        to endpoint: RexWSSEndpoint,
        resuming previous: RexControlLink? = nil,
        options: RexControlLink.Options = RexControlLink.Options(),
        sleep: @escaping RexControlLink.Sleep = { try await Task.sleep(for: $0) }
    ) async throws -> RexWSSTransport {
        let host = endpoint.host
        let port = endpoint.effectivePort
        return try await connect(
            target: target(for: endpoint),
            openChannel: { try await TLSByteChannel.connect(host: host, port: port, timeout: connectTimeout) },
            resuming: previous, options: options, sleep: sleep)
    }

    package static func connect(
        target: WebSocketTarget,
        openChannel: @escaping OpenChannel,
        resuming previous: RexControlLink? = nil,
        options: RexControlLink.Options = RexControlLink.Options(),
        sleep: @escaping RexControlLink.Sleep = { try await Task.sleep(for: $0) }
    ) async throws -> RexWSSTransport {
        let control = try await openControl(
            target: target, openChannel: openChannel, resuming: previous, options: options, sleep: sleep)
        return RexWSSTransport(
            target: target, openChannel: openChannel, control: control, options: options, sleep: sleep)
    }

    package static func target(for endpoint: RexWSSEndpoint) -> WebSocketTarget {
        WebSocketTarget(authority: endpoint.displayAddress, pathPrefix: endpoint.url.path)
    }

    package var isConnected: Bool {
        get async {
            if closed { return false }
            return await control.isOpen
        }
    }

    package func reconnectControl(resuming: Bool) async throws -> RexControlLink {
        if let reconnecting { return try await reconnecting.value }
        let previous = control
        let task = Task { [target = webSocketTarget, openChannel, options, sleep] in
            if resuming {
                await previous.disconnect()
            } else {
                await previous.close()
            }
            return try await Self.openControl(
                target: target, openChannel: openChannel, resuming: resuming ? previous : nil,
                options: options, sleep: sleep)
        }
        reconnecting = task
        defer { reconnecting = nil }
        let link = try await task.value
        control = link
        return link
    }

    package func openDataChannel() async throws -> any ByteChannel {
        try await Self.channel(openChannel)
    }

    package nonisolated var reads: any RexHostReads { RexWSSUnavailable() }
    package nonisolated var staging: any RexHostStaging { RexWSSUnavailable() }
    package nonisolated var extensionPlacing: any RexHostExtensionPlacing { RexWSSUnavailable() }
    package nonisolated var gitHub: any GitHubHostCLI { RexWSSUnavailable() }
    package nonisolated var browsing: any RexHostBrowsing { RexWSSUnavailable() }

    package func close() async {
        closed = true
        await control.close()
    }

    package func abandon() async {
        closed = true
        await control.disconnect()
    }

    private static func openControl(
        target: WebSocketTarget, openChannel: OpenChannel, resuming previous: RexControlLink?,
        options: RexControlLink.Options, sleep: @escaping RexControlLink.Sleep
    ) async throws -> RexControlLink {
        let channel = try await channel(openChannel)
        do {
            return try await RexControlLink.open(
                over: channel, target: target, resuming: previous, options: options, sleep: sleep)
        } catch let error as RexControlError {
            throw TransportError(rexControl: error)
        } catch is CancellationError {
            throw TransportError.cancelled
        }
    }

    private static func channel(_ open: OpenChannel) async throws -> any ByteChannel {
        do {
            return try await open()
        } catch let error as TLSByteChannelError {
            throw TransportError(tlsChannel: error)
        } catch is CancellationError {
            throw TransportError.cancelled
        }
    }
}

extension TransportError {
    package init(tlsChannel error: TLSByteChannelError) {
        switch error {
        case .dnsFailure(let host):
            self = .rexWSSUnreachable(detail: String(localized: "The address \(host) did not resolve."))
        case .connectionRefused:
            self = .rexWSSUnreachable(detail: String(localized: "The Host refused the connection."))
        case .connectTimedOut:
            self = .rexWSSUnreachable(detail: String(localized: "The Host did not answer in time."))
        case .unreachable(let detail):
            self = .rexWSSUnreachable(detail: detail)
        case .closed:
            self = .rexWSSUnreachable(detail: String(localized: "The connection closed."))
        case .tlsFailure(let detail):
            self = .rexWSSTLSFailed(detail: detail)
        }
    }
}

/// Everything of a Rex Host that needs SSH, which a WSS Host has none of.
/// The UI hides these; this is the backstop if one is reached anyway.
private struct RexWSSUnavailable:
    RexHostReads, RexHostStaging, RexHostExtensionPlacing, GitHubHostCLI, RexHostBrowsing
{
    private static var error: TransportError {
        .hostFeatureUnavailable(feature: String(localized: "Reading this Host over SSH"))
    }

    func readFileSlice(_ range: RemoteFileRange) async throws -> RemoteFileSlice { throw Self.error }
    func readHostFileRange(_ range: RemoteFileRange) async throws -> RemoteFileSlice { throw Self.error }
    func readHostFileHeadAndTailResult(
        path: String, headBytes: Int, tailBytes: Int, expectedSize: UInt64?
    ) async throws -> RemoteFileHeadAndTailResult { throw Self.error }
    func fileStatus(atPath path: String) async throws -> RemoteFileStatus? { throw Self.error }
    func listFiles(_ request: RemoteFileListingRequest) async throws -> RemoteFileListing? { throw Self.error }
    func hostHomeDirectory() async throws -> String { throw Self.error }
    func queryOpenCode(_ query: OpenCodeQuery) async throws -> OpenCodeQueryResponse { throw Self.error }
    func queryDevin(_ query: DevinSessionQuery) async throws -> DevinSessionPage { throw Self.error }
    func foregroundDroid(pid: String, start: String, home: String, cwd: String) async throws
        -> DroidForegroundSession?
    { throw Self.error }
    func readProcesses(_ request: HostProcessReader.Request) async throws -> [String: HostProcessReader.Facts] {
        throw Self.error
    }

    func stageImage(
        _ image: PreparedImage, progress: @escaping @Sendable (AttachmentStageProgress) async -> Void
    ) async throws -> StagedImage { throw Self.error }
    func stageFile(
        _ file: PreparedFile, progress: @escaping @Sendable (AttachmentStageProgress) async -> Void
    ) async throws -> StagedFile { throw Self.error }

    func prepareDroidChatHook(_ action: DroidChatHook.Action) async throws -> String { throw Self.error }
    func placeHeelersExtension(_ contents: Data, inFolder folder: String) async throws { throw Self.error }
    func runGitHubScript(_ script: Data, isMutation: Bool) async throws -> GitExecResult { throw Self.error }

    func remoteHomeDirectory() async throws -> String { throw Self.error }
    func listDirectories(at path: String) async throws -> RemoteDirectoryListing { throw Self.error }
}
