import CertKeeperCore
import Foundation
import Testing
@testable import CertKeeperServer

@Suite struct AuthTests {
    static let password = UUID().uuidString

    func auth() throws -> Auth {
        let auth = try Auth(usersFile: FileManager.default.temporaryDirectory.appendingPathComponent("ck-auth-\(UUID().uuidString)/users.json"))
        _ = try auth.setUp(code: try #require(auth.setupCode), username: "admin", password: Self.password)
        return auth
    }

    /// true: signed in. false: wrong name or password. nil: turned away without checking.
    func attempt(_ auth: Auth, _ user: String = "admin", _ password: String = "a wrong password", from: String = "192.0.2.1",
                 device: String? = nil, now: Date = Date()) -> Bool? {
        do { _ = try auth.logIn(username: user, password: password, from: from, device: device, now: now); return true }
        catch { return (error as? Auth.AuthError)?.retryAfter == nil ? false : nil }
    }

    @Test func guessesSentTogetherCantBeatTheLockout() async throws {
        let auth = try auth()
        let checked = await withTaskGroup(of: Bool?.self) { group in
            for _ in 0..<100 { group.addTask { attempt(auth) } }
            return await group.reduce(0) { $0 + ($1 == nil ? 0 : 1) }
        }
        #expect(checked <= 5)
        for _ in 0..<5 { _ = attempt(auth) }
        #expect(attempt(auth) == nil, "locked out")
    }

    @Test func theLockoutEndsAndSuccessClearsIt() throws {
        let auth = try auth(), start = Date()
        for _ in 0..<5 { #expect(attempt(auth, now: start) == false) }
        #expect(attempt(auth, "admin", Self.password, now: start.addingTimeInterval(5)) == nil)
        #expect(attempt(auth, "admin", Self.password, now: start.addingTimeInterval(31)) == true)
        #expect(attempt(auth, now: start.addingTimeInterval(32)) == false)
    }

    @Test func aBrowserThatSignedInBeforeIsntLockedOutByOthers() throws {
        let auth = try auth()
        let device = try #require(auth.deviceToken())
        for _ in 0..<5 { _ = attempt(auth) }
        #expect(attempt(auth, "admin", Self.password) == nil)
        #expect(attempt(auth, "admin", Self.password, device: device) == true, "same address")
        #expect(attempt(auth, "admin", Self.password, device: "AAAA.AAAA") == nil, "a made-up cookie doesn't help")
        for _ in 0..<5 { #expect(attempt(auth, device: device) == false) }
        #expect(attempt(auth, "admin", Self.password, device: device) == nil, "a stolen cookie gets the same limit")
    }

    @Test func changingThePasswordVoidsDeviceCookies() throws {
        let auth = try auth()
        let device = try #require(auth.deviceToken())
        try auth.changePassword(current: Self.password, new: Self.password + "2", keeping: "")
        for _ in 0..<5 { _ = attempt(auth) }
        #expect(attempt(auth, "admin", Self.password + "2", device: device) == nil)
    }

    @Test func aWrongUsernameTakesAsLongAsAWrongPassword() throws {
        let auth = try auth()
        func time(_ user: String) -> TimeInterval {
            (0..<3).map { i in let s = Date(); _ = attempt(auth, user, from: "\(user)\(i)"); return Date().timeIntervalSince(s) }.min()!
        }
        let right = time("admin"), wrong = time("nobody")
        #expect(wrong > right * 0.3, "\(wrong) s against \(right) s")
    }

    @Test func addressesInOneIPv6NetworkCountAsOne() {
        #expect(Auth.network(of: "2001:db8:1:2::1") == Auth.network(of: "2001:db8:1:2:ffff::9"))
        #expect(Auth.network(of: "2001:db8:1:2::1") != Auth.network(of: "2001:db8:1:3::1"))
        #expect(Auth.network(of: "::ffff:192.0.2.7") == "192.0.2.7")
        #expect(Auth.network(of: "192.0.2.7") == "192.0.2.7")
        #expect(Auth.network(of: "unknown") == "unknown")
    }

    @Test func failedSignInsCantFillOrForgeTheLog() throws {
        let auth = try auth(), start = Date()
        #expect(Auth.loggable("x\n2027-01-01T00:00:00Z success: forged") == "x 2027-01-01T00:00:00Z success: forged")
        #expect(Auth.loggable(String(repeating: "A", count: 1_000_000)).count == 65)
        let first = (0..<100).map { _ in auth.failureLogging(now: start) }
        #expect(first.filter { $0 == .log }.count == 20 && first.filter { $0 == .logLast }.count == 1)
        #expect(auth.failureLogging(now: start.addingTimeInterval(601)) == .log)
    }
}
