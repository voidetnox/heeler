import Foundation

/// What the upgrade request names of the server it goes to: the `Host`
/// header's authority and a base path in front of the endpoint's own path.
/// Over an SSH-tunneled socket neither means anything, hence `localhost`.
package struct WebSocketTarget: Sendable, Equatable {
    /// Host, and `:port` only when the port is not the scheme's default.
    package let authority: String
    /// Empty, or starts with `/` and does not end with one.
    package let pathPrefix: String

    package static let localhost = WebSocketTarget(authority: "localhost")

    package init(authority: String, pathPrefix: String = "") {
        self.authority = authority
        self.pathPrefix = pathPrefix
    }
}
