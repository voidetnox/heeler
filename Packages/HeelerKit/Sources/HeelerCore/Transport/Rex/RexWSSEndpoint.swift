import Foundation

/// Where a Rex server answers over its built-in Tailscale HTTPS, reached as a
/// WebSocket instead of through SSH. Authentication is the tailnet identity, so
/// the endpoint carries no credential.
///
/// Stored as a normalized `wss://host[:port][/path]` string: an `https://`
/// input is rewritten to `wss://` so one scheme reaches the connector.
package struct RexWSSEndpoint: Codable, Hashable, Sendable {
    package let url: URL

    package init?(_ string: String) {
        let trimmed = string.trimmingCharacters(in: .whitespacesAndNewlines)
        guard var components = URLComponents(string: trimmed),
            let scheme = components.scheme?.lowercased(),
            scheme == "https" || scheme == "wss",
            let host = components.host, !host.isEmpty,
            components.user == nil, components.password == nil,
            components.query == nil, components.fragment == nil
        else { return nil }
        components.scheme = "wss"
        components.host = host.lowercased()
        if components.path == "/" { components.path = "" }
        guard let url = components.url else { return nil }
        self.url = url
    }

    package var host: String { url.host ?? "" }

    /// nil means the default 443.
    package var port: Int? { url.port }

    package var effectivePort: Int { url.port ?? 443 }

    /// `host`, or `host:port` when not on 443.
    package var displayAddress: String {
        port.map { $0 == 443 ? host : "\(host):\($0)" } ?? host
    }

    package init(from decoder: any Decoder) throws {
        let container = try decoder.singleValueContainer()
        let string = try container.decode(String.self)
        guard let endpoint = RexWSSEndpoint(string) else {
            throw DecodingError.dataCorruptedError(
                in: container, debugDescription: "Invalid Rex WSS endpoint")
        }
        self = endpoint
    }

    package func encode(to encoder: any Encoder) throws {
        var container = encoder.singleValueContainer()
        try container.encode(url.absoluteString)
    }
}
