import Foundation
import Network

package enum TLSByteChannelError: Error, Sendable, Equatable {
    case dnsFailure(host: String)
    case connectionRefused
    case tlsFailure(detail: String)
    case connectTimedOut
    case unreachable(detail: String)
    case closed
}

/// TCP (optionally TLS) byte stream on Network.framework. ALPN is pinned to
/// http/1.1 because the WebSocket upgrade is not valid over h2.
package actor TLSByteChannel: ByteChannel {
    private let connection: NWConnection
    private var buffer = Data()
    private var receiving = false
    private var endOfStream = false
    private var failure: (any Error)?
    private var closed = false
    private var waiter: (id: UInt64, continuation: CheckedContinuation<Void, Never>)?
    private var nextWaiterID: UInt64 = 0

    private init(connection: NWConnection) {
        self.connection = connection
    }

    package static func connect(host: String, port: Int, timeout: Duration, tls: Bool = true) async throws -> TLSByteChannel {
        guard let nwPort = NWEndpoint.Port(rawValue: UInt16(clamping: port)), port > 0, port <= 65535 else {
            throw TLSByteChannelError.unreachable(detail: "invalid port \(port)")
        }
        let parameters: NWParameters
        if tls {
            let options = NWProtocolTLS.Options()
            sec_protocol_options_add_tls_application_protocol(options.securityProtocolOptions, "http/1.1")
            host.withCString { sec_protocol_options_set_tls_server_name(options.securityProtocolOptions, $0) }
            parameters = NWParameters(tls: options, tcp: NWProtocolTCP.Options())
        } else {
            parameters = NWParameters(tls: nil, tcp: NWProtocolTCP.Options())
        }
        let connection = NWConnection(host: NWEndpoint.Host(host), port: nwPort, using: parameters)
        let queue = DispatchQueue(label: "heeler.tls-byte-channel")
        let gate = ResumeOnce()

        try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, any Error>) in
                gate.install(continuation)
                connection.stateUpdateHandler = { state in
                    switch state {
                    case .ready:
                        gate.finish(nil)
                    case .waiting(let error), .failed(let error):
                        // Network.framework retries `.waiting` forever; for a one-shot dial that is a failure.
                        gate.finish(Self.map(error, host: host))
                        connection.cancel()
                    case .cancelled:
                        gate.finish(CancellationError())
                    default:
                        break
                    }
                }
                connection.start(queue: queue)
                let nanoseconds = UInt64(clamping: max(0, timeout.components.seconds)) &* 1_000_000_000
                    &+ UInt64(clamping: max(0, timeout.components.attoseconds / 1_000_000_000))
                queue.asyncAfter(deadline: .now() + .nanoseconds(Int(clamping: nanoseconds))) {
                    if gate.finish(TLSByteChannelError.connectTimedOut) { connection.cancel() }
                }
            }
        } onCancel: {
            connection.cancel()
        }
        connection.stateUpdateHandler = nil
        return TLSByteChannel(connection: connection)
    }

    package func write(_ data: Data, timeout: Duration) async throws {
        if closed { throw TLSByteChannelError.closed }
        let connection = connection
        try await withThrowingTaskGroup(of: Void.self) { group in
            group.addTask {
                try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, any Error>) in
                    connection.send(content: data, completion: .contentProcessed { error in
                        if let error { continuation.resume(throwing: Self.map(error, host: "")) } else { continuation.resume() }
                    })
                }
            }
            group.addTask {
                try await Task.sleep(for: timeout)
                // Unblocks the send above (it fails once the connection is cancelled).
                connection.cancel()
                throw ByteChannelError.timedOut
            }
            defer { group.cancelAll() }
            try await group.next()
        }
    }

    package func read(maximumBytes: Int, timeout: Duration) async throws -> Data? {
        precondition(maximumBytes > 0)
        while true {
            if !buffer.isEmpty {
                let chunk = buffer.prefix(maximumBytes)
                buffer = Data(buffer.dropFirst(chunk.count))
                return Data(chunk)
            }
            if let failure { throw failure }
            if endOfStream || closed { return nil }
            try Task.checkCancellation()
            pump()
            let timedOut = await wait(timeout: timeout)
            if timedOut && buffer.isEmpty && failure == nil && !endOfStream && !closed {
                throw ByteChannelError.timedOut
            }
        }
    }

    package func close(timeout: Duration) async throws {
        guard !closed else { return }
        closed = true
        connection.cancel()
        wake()
    }

    /// Keeps at most one receive in flight; a timed-out read leaves it running
    /// and its bytes land in `buffer` for the next read.
    private func pump() {
        guard !receiving, !endOfStream, failure == nil, !closed else { return }
        receiving = true
        connection.receive(minimumIncompleteLength: 1, maximumLength: 64 * 1024) { [self] data, _, isComplete, error in
            Task { await self.received(data: data, isComplete: isComplete, error: error) }
        }
    }

    private func received(data: Data?, isComplete: Bool, error: NWError?) {
        receiving = false
        if let data, !data.isEmpty { buffer.append(data) }
        if let error {
            if !closed { failure = Self.map(error, host: "") }
        } else if isComplete {
            endOfStream = true
        }
        wake()
    }

    /// Returns true when the wait ended by timeout rather than a wake-up.
    private func wait(timeout: Duration) async -> Bool {
        nextWaiterID &+= 1
        let id = nextWaiterID
        let timer = Task { [weak self] in
            try await Task.sleep(for: timeout)
            await self?.expire(id)
        }
        defer { timer.cancel() }
        var expired = false
        await withTaskCancellationHandler {
            await withCheckedContinuation { (continuation: CheckedContinuation<Void, Never>) in
                if Task.isCancelled || !buffer.isEmpty || failure != nil || endOfStream || closed {
                    continuation.resume()
                    return
                }
                waiter = (id, continuation)
            }
        } onCancel: {
            Task { await self.wake() }
        }
        expired = expiredIDs.remove(id) != nil
        return expired
    }

    private var expiredIDs: Set<UInt64> = []

    private func expire(_ id: UInt64) {
        guard let waiter, waiter.id == id else { return }
        expiredIDs.insert(id)
        wake()
    }

    private func wake() {
        let current = waiter
        waiter = nil
        current?.continuation.resume()
    }

    private static func map(_ error: NWError, host: String) -> TLSByteChannelError {
        switch error {
        case .dns:
            return .dnsFailure(host: host)
        case .tls(let status):
            return .tlsFailure(detail: "OSStatus \(status)")
        case .posix(let code):
            if code == .ECONNREFUSED { return .connectionRefused }
            if code == .ECANCELED { return .closed }
            return .unreachable(detail: error.debugDescription)
        default:
            return .unreachable(detail: error.debugDescription)
        }
    }
}

/// Resumes the connect continuation exactly once across handler, timer and cancellation.
private final class ResumeOnce: @unchecked Sendable {
    private let lock = NSLock()
    private var continuation: CheckedContinuation<Void, any Error>?
    private var pending: (any Error)??

    func install(_ continuation: CheckedContinuation<Void, any Error>) {
        lock.lock()
        defer { lock.unlock() }
        if let pending {
            if let error = pending { continuation.resume(throwing: error) } else { continuation.resume() }
        } else {
            self.continuation = continuation
        }
    }

    @discardableResult
    func finish(_ error: (any Error)?) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        guard pending == nil else { return false }
        pending = .some(error)
        guard let continuation else { return true }
        self.continuation = nil
        if let error { continuation.resume(throwing: error) } else { continuation.resume() }
        return true
    }
}
