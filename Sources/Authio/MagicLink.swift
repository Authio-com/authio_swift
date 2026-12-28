// MagicLink.swift — email/SMS magic-link flow.
//
//   1. sendMagicLink(destination:redirectURI:) asks the server to send a link.
//   2. The person taps it. The browser opens Authio, which redirects to the
//      app's custom scheme with a one-time code.
//   3. consumeMagicLinkCallback(url:) exchanges that code for a session.

import Foundation

extension Authio.Client {

    /// Send a one-time magic link to `destination`. This call returns once the
    /// request is accepted.
    ///
    /// `redirectURI` is where the person lands after tapping the link. Use a
    /// custom scheme with a name after the slashes (`myapp://auth-callback`) so
    /// iOS routes back into your app.
    public func sendMagicLink(
        destination: String,
        redirectURI: String,
        organizationId: String? = nil
    ) async throws {
        struct Req: Encodable {
            let destination: String
            let redirectUri: String
            let organizationId: String?
            let nonce: String

            enum CodingKeys: String, CodingKey {
                case destination
                case redirectUri    = "redirect_uri"
                case organizationId = "organization_id"
                case nonce          = "client_state_nonce"
            }
        }
        let pending = try PendingSignIn(redirectURI: redirectURI)
        try keychain.add(pending)
        do {
            let _: EmptyResponse = try await http.send(
                "POST",
                "/v1/auth/magic-link/send",
                body: Req(
                    destination: destination,
                    redirectUri: pending.redirectURI,
                    organizationId: organizationId,
                    nonce: pending.nonce
                )
            )
        } catch {
            try? keychain.remove(pending)
            throw error
        }
    }

    /// Exchange a magic-link callback URL for a session. Call this from the
    /// app's `onOpenURL` / Scene delegate URL handler.
    ///
    /// Throws `AuthioError.invalidSignInLink` when this device did not ask for
    /// the link, or asked too long ago. After a network or server failure the
    /// same URL can be passed again.
    public func consumeMagicLinkCallback(url: URL) async throws -> AuthioSession {
        let link = try SignInLink(url)
        guard let pending = try keychain.pendingSignIns().first(where: { $0.nonce == link.nonce })
        else { throw AuthioError.invalidSignInLink }
        do {
            let session = try await redeem(link, for: pending)
            try? keychain.remove(pending)
            return session
        } catch let error as AuthioError {
            if case .requestFailed(let status, _, _, _) = error, (400..<500).contains(status) {
                try? keychain.remove(pending)
            }
            throw error
        }
    }
}
