import Foundation

/// A bidirectional byte stream under the WebSocket and Rex links. SSH channels
/// and TLS/TCP channels both conform, so the links never name a transport.
package protocol ByteChannel: Sendable {
    func write(_ data: Data, timeout: Duration) async throws
    /// `nil` is end of stream. A read that sees no bytes within `timeout`
    /// throws a timeout (`ByteChannelError.timedOut` or `SSHError.timedOut`).
    func read(maximumBytes: Int, timeout: Duration) async throws -> Data?
    func close(timeout: Duration) async throws
}

package enum ByteChannelError: Error, Sendable, Equatable {
    case timedOut
}
