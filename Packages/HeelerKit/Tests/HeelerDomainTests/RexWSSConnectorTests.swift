import Foundation
import Testing

@testable import HeelerCore
@testable import HeelerDomain
@testable import HeelerTransport
import HeelerTransportTestSupport

/// A Rex Host reached over WSS is dialed by its endpoint alone.
@MainActor
@Suite("Rex WSS connector", .timeLimit(.minutes(1)))
struct RexWSSConnectorTests {
    @Test func aWSSHostNeverTouchesTheSSHPath() async throws {
        let endpoint = try #require(RexWSSEndpoint("https://mac.tail1234.ts.net"))
        let host = Host.rexWSS(name: "Mac", endpoint: endpoint)
        let connector = FakeTransportConnector(outcome: .connects(pingResult: .failure(.timedOut)))
        let session = ConsoleStore.rexSessionFactory(connector: connector)(host)

        await session.resume()
        for _ in 0..<200 where await connector.rexWSSEndpoints.isEmpty {
            try await Task.sleep(for: .milliseconds(10))
        }
        await session.end()

        #expect(await connector.rexWSSEndpoints == [endpoint])
        #expect(await connector.capturedSettings.isEmpty)
    }

    @Test func noSSHCredentialIsResolvedForAWSSHost() throws {
        let endpoint = try #require(RexWSSEndpoint("https://mac.tail1234.ts.net"))
        let host = Host.rexWSS(name: "Mac", endpoint: endpoint)

        #expect(throws: HostCredentialsError.notAnSSHHost) {
            _ = try HostCredentialsProvider().credentials(for: host)
        }
    }
}
