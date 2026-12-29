import Foundation
import Testing

@testable import HeelerCore
@testable import HeelerTransport

// Real TLS and WebSocket against a Rex server's Tailscale HTTPS endpoint, from a
// device on the same tailnet. Set HEELER_REX_WSS_URL to its `https://` URL
// (`rex api call server.status` prints it); read-only, changes nothing.
@Suite(
    "Rex WSS live",
    .enabled(
        if: ProcessInfo.processInfo.environment["HEELER_REX_WSS_URL"] != nil,
        "requires HEELER_REX_WSS_URL"),
    .timeLimit(.minutes(1)))
struct RexWSSLiveE2ETests {
    @Test func controlLinkAnswersServerStatus() async throws {
        let url = try #require(ProcessInfo.processInfo.environment["HEELER_REX_WSS_URL"])
        let endpoint = try #require(RexWSSEndpoint(url))

        let transport = try await RexWSSTransport.connect(to: endpoint)
        let response = try await transport.control.call("server.status")
        await transport.close()

        #expect(response.method == "server.status")
    }
}
