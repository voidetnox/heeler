import Foundation
import Synchronization
import Testing

@testable import HeelerCore
@testable import HeelerChatCore
@testable import HeelerTransport
import HeelerCoreTestSupport
import HeelerTransportTestSupport

/// A Rex Host over WSS on scripted channels: what the upgrade names, a fresh
/// channel for every link, resuming, and what has no meaning without SSH.
/// Hostnames and tokens are invented.
@Suite("Rex WSS transport", .timeLimit(.minutes(1)))
struct RexWSSTransportTests {
    /// Hands out the scripted servers in order, one per channel opened.
    private final class Channels: Sendable {
        private let servers: Mutex<[FakeRexServer]>
        private let opened = Mutex(0)

        init(_ servers: [FakeRexServer]) { self.servers = Mutex(servers) }

        var count: Int { opened.withLock { $0 } }

        var open: RexWSSTransport.OpenChannel {
            { [self] in
                opened.withLock { $0 += 1 }
                guard let next = servers.withLock({ $0.isEmpty ? nil : $0.removeFirst() }) else {
                    throw TLSByteChannelError.connectionRefused
                }
                return next.channel
            }
        }
    }

    private func endpoint(_ string: String) throws -> RexWSSEndpoint {
        try #require(RexWSSEndpoint(string))
    }

    private func connect(
        _ endpoint: RexWSSEndpoint, channels: Channels, resuming: RexControlLink? = nil
    ) async throws -> RexWSSTransport {
        try await RexWSSTransport.connect(
            target: RexWSSTransport.target(for: endpoint), openChannel: channels.open,
            resuming: resuming, options: .testing)
    }

    @Test func theUpgradeNamesTheHostWithoutTheDefaultPort() async throws {
        let server = FakeRexServer()
        let channels = Channels([server])
        async let transport = connect(try endpoint("https://mac.tail1234.ts.net"), channels: channels)
        let request = await server.acceptUpgrade()
        _ = await server.nextHello()
        await server.sendWelcome()
        await (try transport).close()

        #expect(request.field("host") == "mac.tail1234.ts.net")
        #expect(request.requestLine.contains("GET /"))
    }

    @Test func theUpgradeKeepsANonDefaultPortAndThePathPrefix() async throws {
        let server = FakeRexServer()
        let channels = Channels([server])
        async let transport = connect(try endpoint("wss://mac.tail1234.ts.net:8443/rex"), channels: channels)
        let request = await server.acceptUpgrade()
        _ = await server.nextHello()
        await server.sendWelcome()
        let connected = try await transport

        #expect(request.field("host") == "mac.tail1234.ts.net:8443")
        #expect(request.requestLine.hasPrefix("GET /rex/"))
        #expect(connected.webSocketTarget == WebSocketTarget(authority: "mac.tail1234.ts.net:8443", pathPrefix: "/rex"))
        await connected.close()
    }

    @Test func aDataChannelIsAFreshChannel() async throws {
        let control = FakeRexServer()
        let data = FakeRexServer()
        let channels = Channels([control, data])
        async let transport = connect(try endpoint("https://mac.tail1234.ts.net"), channels: channels)
        await control.handshake()
        let connected = try await transport
        #expect(channels.count == 1)

        let channel = try await connected.openDataChannel()

        #expect(channels.count == 2)
        #expect(channel as AnyObject === data.channel as AnyObject)
        await connected.close()
    }

    @Test func reconnectingResumesWithTheTokenOnANewChannel() async throws {
        let first = FakeRexServer()
        let second = FakeRexServer()
        let channels = Channels([first, second])
        async let transport = connect(try endpoint("https://mac.tail1234.ts.net"), channels: channels)
        await first.handshake()
        let connected = try await transport

        async let link = connected.reconnectControl(resuming: true)
        await second.acceptUpgrade()
        let hello = await second.helloText().text
        var welcome = FakeRexServer.Welcome()
        welcome.resumed = true
        await second.sendWelcome(welcome)
        let resumed = try await link

        #expect(channels.count == 2)
        #expect(resumed.resumed)
        #expect(hello.contains("fake-reconnect-token-0001"))
        await connected.close()
    }

    @Test func sshOnlyMembersAreUnavailable() async throws {
        let server = FakeRexServer()
        let channels = Channels([server])
        async let transport = connect(try endpoint("https://mac.tail1234.ts.net"), channels: channels)
        await server.handshake()
        let connected = try await transport

        await #expect(throws: TransportError.self) { try await connected.reads.hostHomeDirectory() }
        await #expect(throws: TransportError.self) { try await connected.browsing.remoteHomeDirectory() }
        await #expect(throws: TransportError.self) {
            try await connected.gitHub.runGitHubScript(Data(), isMutation: false)
        }
        #expect(connected.foundSocket == nil)
        #expect(connected.projects == nil)
        #expect(connected.hostServices == nil)
        #expect(connected.hostHelperConnection == nil)
        await connected.close()
    }

    @Test func aRefusedConnectionReadsAsUnreachable() async throws {
        let channels = Channels([])
        await #expect(throws: TransportError.rexWSSUnreachable(detail: "The Host refused the connection.")) {
            _ = try await connect(try endpoint("https://mac.tail1234.ts.net"), channels: channels)
        }
    }

    @Test(arguments: [
        (TLSByteChannelError.connectTimedOut, true),
        (.dnsFailure(host: "mac.ts.net"), true),
        (.unreachable(detail: "no route"), true),
        (.closed, true),
        (.tlsFailure(detail: "bad certificate"), false),
    ])
    func tlsFailuresMapToWSSErrors(error: TLSByteChannelError, retryable: Bool) {
        let mapped = TransportError(tlsChannel: error)
        #expect(mapped.isRetryable == retryable)
        #expect(!mapped.presentation.message.isEmpty)
    }
}
