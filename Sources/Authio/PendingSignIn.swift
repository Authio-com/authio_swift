// PendingSignIn.swift — the return leg of email-link and OAuth sign-in.
//
// Both leave the app and come back as a deep link carrying a one-time `code`
// and the `client_state_nonce` we sent out. A link is only accepted when this
// device started that sign-in, so nobody can sign a person into the wrong
// account by sending them a link.

import Foundation

struct PendingSignIn: Codable, Equatable {
    let nonce: String
    let redirectURI: String
    let expiresAt: Date

    /// Links live 10 minutes on the server, and the code after them 90 seconds.
    init(redirectURI: String) throws {
        self.redirectURI = try Self.canonical(redirectURI)
        // SystemRandomNumberGenerator is cryptographically secure.
        self.nonce = Data((0..<16).map { _ in UInt8.random(in: .min ... .max) })
            .base64URLEncodedString()
        self.expiresAt = Date().addingTimeInterval(15 * 60)
    }

    /// The form of a redirect URI the server stores: no query or fragment,
    /// scheme and host in lower case. A code is only redeemed on an exact match.
    static func canonical(_ uri: String) throws -> String {
        let base = uri.prefix { $0 != "?" && $0 != "#" }
        guard let sep = base.range(of: "://"), sep.lowerBound > base.startIndex else {
            throw AuthioError.invalidRedirectURI(uri)
        }
        let rest = base[sep.upperBound...]
        let host = rest.prefix { $0 != "/" }
        guard !host.isEmpty else { throw AuthioError.invalidRedirectURI(uri) }
        return base[..<sep.lowerBound].lowercased() + "://" + host.lowercased()
            + rest[host.endIndex...]
    }
}

/// The parts of the deep link that ends a sign-in.
struct SignInLink {
    let code: String
    let nonce: String

    init(_ url: URL) throws {
        let items = URLComponents(url: url, resolvingAgainstBaseURL: false)?.queryItems ?? []
        func q(_ name: String) -> String? {
            items.first { $0.name == name }?.value.flatMap { $0.isEmpty ? nil : $0 }
        }
        if let error = q("error") {
            throw AuthioError.oauthRejected(code: error, description: q("error_description"))
        }
        guard let code = q("code"), let nonce = q("client_state_nonce") else {
            throw AuthioError.invalidSignInLink
        }
        self.code = code
        self.nonce = nonce
    }
}

extension Authio.Client {

    /// Exchange the link's one-time code for a session.
    func redeem(_ link: SignInLink, for pending: PendingSignIn) async throws -> AuthioSession {
        guard link.nonce == pending.nonce else { throw AuthioError.invalidSignInLink }
        struct Req: Encodable {
            let code: String
            let redirectUri: String
            let nonce: String
            enum CodingKeys: String, CodingKey {
                case code
                case redirectUri = "redirect_uri"
                case nonce       = "client_state_nonce"
            }
        }
        let env: SessionEnvelopeDTO = try await http.send(
            "POST",
            "/v1/auth/session-handoff/exchange",
            body: Req(code: link.code, redirectUri: pending.redirectURI, nonce: link.nonce)
        )
        return env.toSession()
    }
}

// Email links are kept in the Keychain: iOS may close the app while the person
// is in their mail app.
extension AuthioKeychain {
    private static let pendingAccount = "authio.pending-sign-ins"
    private static let maxPending = 5

    func pendingSignIns() throws -> [PendingSignIn] {
        guard let data = try read(account: Self.pendingAccount),
              let all = try? AuthioJSON.decoder.decode([PendingSignIn].self, from: data)
        else { return [] }
        return all.filter { $0.expiresAt > Date() }
    }

    func add(_ pending: PendingSignIn) throws {
        let all = try pendingSignIns() + [pending]
        try write(
            AuthioJSON.encoder.encode(Array(all.suffix(Self.maxPending))),
            account: Self.pendingAccount
        )
    }

    func remove(_ pending: PendingSignIn) throws {
        let rest = try pendingSignIns().filter { $0.nonce != pending.nonce }
        if rest.isEmpty {
            try delete(account: Self.pendingAccount)
        } else {
            try write(AuthioJSON.encoder.encode(rest), account: Self.pendingAccount)
        }
    }
}
