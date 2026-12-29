import Foundation
import Network
import Testing

@testable import HeelerTransport

/// Loopback TCP server that hands each accepted connection to the test.
private final class Loopback: @unchecked Sendable {
    let listener: NWListener
    private let queue = DispatchQueue(label: "loopback")
    private let lock = NSLock()
    private var accepted: [NWConnection] = []
    private var waiters: [CheckedContinuation<NWConnection, Never>] = []

    init() async throws {
        listener = try NWListener(using: NWParameters(tls: nil, tcp: NWProtocolTCP.Options()), on: .any)
        listener.newConnectionHandler = { [self] connection in
            connection.start(queue: queue)
            lock.lock()
            if waiters.isEmpty { accepted.append(connection); lock.unlock() } else {
                let waiter = waiters.removeFirst(); lock.unlock(); waiter.resume(returning: connection)
            }
        }
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, any Error>) in
            let once = OnceBox()
            listener.stateUpdateHandler = { state in
                switch state {
                case .ready: if once.take() { continuation.resume() }
                case .failed(let error): if once.take() { continuation.resume(throwing: error) }
                default: break
                }
            }
            listener.start(queue: queue)
        }
    }

    var port: Int { Int(listener.port!.rawValue) }

    func accept() async -> NWConnection {
        await withCheckedContinuation { continuation in
            lock.lock()
            if accepted.isEmpty { waiters.append(continuation); lock.unlock() } else {
                let connection = accepted.removeFirst(); lock.unlock(); continuation.resume(returning: connection)
            }
        }
    }

    func stop() { listener.cancel() }
}

private final class OnceBox: @unchecked Sendable {
    private let lock = NSLock()
    private var used = false
    func take() -> Bool { lock.lock(); defer { lock.unlock() }; if used { return false }; used = true; return true }
}

private func send(_ connection: NWConnection, _ data: Data) async {
    await withCheckedContinuation { (continuation: CheckedContinuation<Void, Never>) in
        connection.send(content: data, completion: .contentProcessed { _ in continuation.resume() })
    }
}

private func receiveAll(_ connection: NWConnection, count: Int) async -> Data {
    var result = Data()
    while result.count < count {
        let chunk: Data? = await withCheckedContinuation { continuation in
            connection.receive(minimumIncompleteLength: 1, maximumLength: 65536) { data, _, _, _ in continuation.resume(returning: data) }
        }
        guard let chunk else { break }
        result.append(chunk)
    }
    return result
}

@Suite("TLS byte channel")
struct TLSByteChannelTests {
    private static let short: Duration = .seconds(5)

    @Test("write reaches the peer and a reply comes back")
    func echoRoundTrip() async throws {
        let server = try await Loopback()
        defer { server.stop() }
        let channel = try await TLSByteChannel.connect(host: "127.0.0.1", port: server.port, timeout: Self.short, tls: false)
        let peer = await server.accept()
        try await channel.write(Data("ping".utf8), timeout: Self.short)
        #expect(await receiveAll(peer, count: 4) == Data("ping".utf8))
        await send(peer, Data("pong".utf8))
        #expect(try await channel.read(maximumBytes: 64, timeout: Self.short) == Data("pong".utf8))
        try await channel.close(timeout: Self.short)
        peer.cancel()
    }

    @Test("a payload larger than maximumBytes is delivered intact across reads")
    func largePayloadSplitsAcrossReads() async throws {
        let server = try await Loopback()
        defer { server.stop() }
        let channel = try await TLSByteChannel.connect(host: "127.0.0.1", port: server.port, timeout: Self.short, tls: false)
        let peer = await server.accept()
        let payload = Data((0..<200_000).map { UInt8($0 % 251) })
        await send(peer, payload)
        var received = Data()
        while received.count < payload.count {
            let chunk = try #require(try await channel.read(maximumBytes: 1000, timeout: Self.short))
            #expect(chunk.count <= 1000)
            received.append(chunk)
        }
        #expect(received == payload)
        try await channel.close(timeout: Self.short)
        peer.cancel()
    }

    @Test("a read timeout keeps the connection and the next read gets the data")
    func timeoutThenRead() async throws {
        let server = try await Loopback()
        defer { server.stop() }
        let channel = try await TLSByteChannel.connect(host: "127.0.0.1", port: server.port, timeout: Self.short, tls: false)
        let peer = await server.accept()
        for _ in 0..<2 {
            await #expect(throws: ByteChannelError.timedOut) {
                _ = try await channel.read(maximumBytes: 16, timeout: .milliseconds(50))
            }
        }
        await send(peer, Data("late".utf8))
        #expect(try await channel.read(maximumBytes: 16, timeout: Self.short) == Data("late".utf8))
        try await channel.close(timeout: Self.short)
        peer.cancel()
    }

    @Test("peer close reads as end of stream after buffered bytes drain")
    func eofAfterPeerClose() async throws {
        let server = try await Loopback()
        defer { server.stop() }
        let channel = try await TLSByteChannel.connect(host: "127.0.0.1", port: server.port, timeout: Self.short, tls: false)
        let peer = await server.accept()
        await send(peer, Data("bye".utf8))
        peer.cancel()
        var received = Data()
        while let chunk = try await channel.read(maximumBytes: 16, timeout: Self.short) { received.append(chunk) }
        #expect(received == Data("bye".utf8))
        #expect(try await channel.read(maximumBytes: 16, timeout: Self.short) == nil)
        try await channel.close(timeout: Self.short)
    }

    @Test("connecting to a closed port fails")
    func refusedPort() async throws {
        let server = try await Loopback()
        let port = server.port
        server.stop()
        try await Task.sleep(for: .milliseconds(100))
        await #expect(throws: (any Error).self) {
            _ = try await TLSByteChannel.connect(host: "127.0.0.1", port: port, timeout: Self.short, tls: false)
        }
    }
}
