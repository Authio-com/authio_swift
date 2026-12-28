// The return leg of email-link and OAuth sign-in.

import XCTest
@testable import Authio

final class PendingSignInTests: XCTestCase {

    private var keychain: AuthioKeychain!
    private var mock: MockURLSession!
    private var client: Authio.Client!

    private let envelope = Data("""
    {
      "session_id": "sess_1", "access_token": "at_1", "refresh_token": "rt_1",
      "expires_at": "2030-01-01T00:00:00.123456789Z",
      "user": {"id": "user_1", "project_id": "p", "email": "x@y.com", "email_verified": true},
      "memberships": [], "session_policy": {"kind": "a field this version does not know"}
    }
    """.utf8)

    override func setUpWithError() throws {
        keychain = AuthioKeychain(service: "com.authio.session.tests.\(UUID().uuidString)")
        mock = MockURLSession()
        client = try newClient()
    }

    override func tearDown() {
        for p in (try? keychain.pendingSignIns()) ?? [] { try? keychain.remove(p) }
    }

    private func newClient() throws -> Authio.Client {
        try Authio.Client(
            publishableKey: "pk_test_x", projectId: "proj_test",
            apiURL: URL(string: "https://identity.authio.com")!,
            session: mock, keychain: keychain
        )
    }

    private func body(_ request: URLRequest?) throws -> [String: String] {
        let data = try XCTUnwrap(request?.httpBody)
        return try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: String])
    }

    /// Ask for a link; returns the URL the browser opens after it is tapped.
    private func requestLink() async throws -> URL {
        mock.responses.append((202, Data("{}".utf8)))
        try await client.sendMagicLink(destination: "x@y.com", redirectURI: "MyApp://Auth/Done?a=1")
        let sent = try body(mock.requests.last)
        XCTAssertEqual(sent["redirect_uri"], "myapp://auth/Done")
        return URL(string: "myapp://auth/Done?code=c1&client_state_nonce=\(sent["client_state_nonce"]!)")!
    }

    private func assertRefused(_ url: URL, _ code: String = "invalid_sign_in_link",
                               file: StaticString = #filePath, line: UInt = #line) async {
        do {
            _ = try await client.consumeMagicLinkCallback(url: url)
            XCTFail("expected throw", file: file, line: line)
        } catch {
            XCTAssertEqual((error as? AuthioError)?.code, code, file: file, line: line)
        }
    }

    func testEmailLinkSignsInOnceEvenAfterTheAppWasClosed() async throws {
        let url = try await requestLink()
        client = try newClient()
        mock.responses.append((200, envelope))
        let session = try await client.consumeMagicLinkCallback(url: url)
        XCTAssertEqual(session.accessToken, "at_1")
        XCTAssertEqual(session.userId, "user_1")

        let request = try XCTUnwrap(mock.requests.last)
        XCTAssertEqual(request.url?.path, "/v1/auth/session-handoff/exchange")
        let sent = try body(request)
        XCTAssertEqual(sent["code"], "c1")
        XCTAssertEqual(sent["redirect_uri"], "myapp://auth/Done")
        await assertRefused(url)
    }

    func testRefusesALinkThisDeviceNeverAskedFor() async throws {
        _ = try await requestLink()
        let before = mock.requests.count
        await assertRefused(URL(string: "myapp://auth/Done?code=c1&client_state_nonce=other")!)
        await assertRefused(URL(string: "myapp://auth/Done?code=c1")!)
        await assertRefused(URL(string: "myapp://auth/Done?error=access_denied")!, "access_denied")
        XCTAssertEqual(mock.requests.count, before)
    }

    func testTheSameLinkCanBeRetriedAfterAFailure() async throws {
        let url = try await requestLink()
        for status in [429, 503] {
            mock.responses.append((status, Data(#"{"code":"try_again"}"#.utf8)))
            await assertRefused(url, "try_again")
        }
        mock.responses.append((200, envelope))
        _ = try await client.consumeMagicLinkCallback(url: url)
    }

    func testAnExtraSignInStepIsReported() async throws {
        let url = try await requestLink()
        mock.responses.append((200, Data(#"{"decision":"step_up","challenge_id":"sup_1"}"#.utf8)))
        await assertRefused(url, "step_up_required")
    }

    func testRedirectNeedsANameAfterTheSlashes() {
        for uri in ["myapp:///auth", "myapp", "://auth"] {
            XCTAssertThrowsError(try PendingSignIn(redirectURI: uri)) {
                XCTAssertEqual(($0 as? AuthioError)?.code, "invalid_redirect_uri")
            }
        }
    }

    #if canImport(AuthenticationServices) && (os(iOS) || os(macOS) || os(visionOS))
    func testOAuth() async throws {
        let pending = try PendingSignIn(redirectURI: "myapp://auth")
        let url = try XCTUnwrap(client.oauthURL(provider: .google, pending: pending))
        XCTAssertEqual(url.path, "/v1/auth/oauth/google/authorize")
        let items = URLComponents(url: url, resolvingAgainstBaseURL: false)?.queryItems ?? []
        XCTAssertEqual(items.first { $0.name == "project_id" }?.value, "proj_test")
        XCTAssertEqual(items.first { $0.name == "client_state_nonce" }?.value, pending.nonce)

        mock.responses.append((200, envelope))
        let callback = URL(string: "myapp://auth?code=c1&client_state_nonce=\(pending.nonce)")!
        let session = try await client.redeem(SignInLink(callback), for: pending)
        XCTAssertEqual(session.sessionId, "sess_1")
    }
    #endif
}
