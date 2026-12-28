// OAuth.swift — third-party identity provider login via
// `ASWebAuthenticationSession`, the system-managed in-app browser that
// shares cookies with Safari (so existing Google/Apple/Microsoft
// sessions are picked up automatically).
//
// Flow:
//   1. Open {apiURL}/v1/auth/oauth/{provider}/authorize in
//      ASWebAuthenticationSession, with `callbackURLScheme` pulled from
//      `redirectURI` (everything before `://`).
//   2. The session resolves with `myapp://auth-callback?code=…` (or
//      `?error=…&error_description=…` on rejection).
//   3. Exchange the one-time code for a session (see PendingSignIn.swift).

#if canImport(AuthenticationServices) && (os(iOS) || os(macOS) || os(visionOS))

import Foundation
import AuthenticationServices

/// Built-in IdPs Authio supports. The wire name matches the path
/// segment in `/v1/auth/oauth/{provider}/authorize`.
public enum OAuthProvider: String, Sendable {
    case google, microsoft, apple, github, slack, gitlab, linkedin
}

extension Authio.Client {

    /// Run an OAuth login via system-provided in-app browser.
    ///
    /// - Parameter provider: which IdP.
    /// - Parameter redirectURI: must use a custom URL scheme registered
    ///   for the app (e.g. `myapp://auth-callback`). The scheme is what
    ///   ASWebAuthenticationSession watches to know the flow finished.
    /// - Parameter presentationAnchor: the window to anchor the browser
    ///   sheet on.
    /// - Parameter prefersEphemeralWebBrowserSession: when true, the
    ///   sheet uses a private session that doesn't share cookies with
    ///   Safari — useful for "use a different account" buttons.
    public func signInWithOAuth(
        provider: OAuthProvider,
        redirectURI: String,
        presentationAnchor: ASPresentationAnchor,
        prefersEphemeralWebBrowserSession: Bool = false
    ) async throws -> AuthioSession {
        let pending = try PendingSignIn(redirectURI: redirectURI)
        guard let authURL = oauthURL(provider: provider, pending: pending) else {
            throw AuthioError.oauthRejected(code: "invalid_url", description: nil)
        }
        let callbackURL = try await OAuthWebSession.run(
            url: authURL,
            scheme: pending.redirectURI.components(separatedBy: "://")[0],
            anchor: presentationAnchor,
            ephemeral: prefersEphemeralWebBrowserSession
        )
        return try await redeem(SignInLink(callbackURL), for: pending)
    }

    /// The browser can't send our headers, so the project goes in the URL.
    func oauthURL(provider: OAuthProvider, pending: PendingSignIn) -> URL? {
        var url = URLComponents(
            string: http.baseURL.absoluteString + "/v1/auth/oauth/\(provider.rawValue)/authorize"
        )
        url?.queryItems = [
            URLQueryItem(name: "redirect_uri",       value: pending.redirectURI),
            URLQueryItem(name: "project_id",         value: http.projectId),
            URLQueryItem(name: "client_state_nonce", value: pending.nonce),
        ]
        return url?.url
    }
}

// =====================================================================
// ASWebAuthenticationSession ↔ async/await bridge.
//
// Similar pattern to PasskeyCeremony: a self-retaining presentation
// provider that holds the session strongly until the callback fires.
// =====================================================================

private enum OAuthWebSession {

    static func run(
        url: URL,
        scheme: String,
        anchor: ASPresentationAnchor,
        ephemeral: Bool
    ) async throws -> URL {
        try await withCheckedThrowingContinuation { cont in
            Task { @MainActor in
                let presenter = PresentationProvider(anchor: anchor)
                let session = ASWebAuthenticationSession(
                    url: url,
                    callbackURLScheme: scheme
                ) { callbackURL, error in
                    _ = presenter // keep alive until callback fires
                    if let error {
                        if let asErr = error as? ASWebAuthenticationSessionError,
                           asErr.code == .canceledLogin {
                            cont.resume(throwing: AuthioError.oauthRejected(
                                code: "user_cancelled",
                                description: nil
                            ))
                            return
                        }
                        cont.resume(throwing: AuthioError.oauthRejected(
                            code: "web_session_failed",
                            description: error.localizedDescription
                        ))
                        return
                    }
                    guard let url = callbackURL else {
                        cont.resume(throwing: AuthioError.oauthRejected(
                            code: "missing_callback",
                            description: nil
                        ))
                        return
                    }
                    cont.resume(returning: url)
                }
                session.presentationContextProvider = presenter
                session.prefersEphemeralWebBrowserSession = ephemeral
                _ = session.start()
            }
        }
    }
}

private final class PresentationProvider:
    NSObject,
    ASWebAuthenticationPresentationContextProviding,
    @unchecked Sendable
{
    let anchor: ASPresentationAnchor
    init(anchor: ASPresentationAnchor) { self.anchor = anchor }
    func presentationAnchor(
        for session: ASWebAuthenticationSession
    ) -> ASPresentationAnchor {
        return anchor
    }
}

#endif
