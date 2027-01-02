import Crypto
import _CryptoExtras
import CertKeeperCore
import Foundation

/// The single administrator account, sessions and login throttling.
///
/// On first start there's no account: the server prints a one-time setup code in its log, and the
/// first visitor needs that code to create the account, so nobody else on the network can claim it.
/// To reset a forgotten password, delete users.json and restart: a new setup code is printed.
final class Auth: @unchecked Sendable {
    struct User: Codable {
        var username: String
        /// "pbkdf2-sha256$<rounds>$<salt b64>$<hash b64>"
        var passwordHash: String
    }

    struct AuthError: LocalizedError {
        let message: String
        let retryAfter: Int?
        init(_ message: String, retryAfter: Int? = nil) { self.message = message; self.retryAfter = retryAfter }
        var errorDescription: String? { message }
    }

    static let minimumPasswordLength = 10
    static let sessionLifetime: TimeInterval = 12 * 3600
    static let rounds = 600_000

    private let url: URL
    private let lock = NSLock()
    private var user: User?
    private(set) var setupCode: String?
    /// Keyed by the token's SHA-256, so a memory dump doesn't hand out usable tokens.
    private var sessions: [String: (username: String, expires: Date)] = [:]
    /// Recent sign-in attempts that haven't succeeded, by browser or address (see `logIn`).
    private var failures: [String: (count: Int, lockedUntil: Date, last: Date)] = [:]
    private var checksRunning = 0
    private var failureLog: (since: Date, count: Int) = (.distantPast, 0)

    /// Passwords checked at once for browsers that never signed in. Each check keeps a core busy.
    static let maxChecks = 4
    static let maxTracked = 10_000

    init(usersFile: URL) throws {
        url = usersFile
        if FileManager.default.fileExists(atPath: usersFile.path) {
            user = try JSONDecoder().decode(User.self, from: Data(contentsOf: usersFile))
        } else {
            setupCode = Self.makeSetupCode()
        }
    }

    var needsSetup: Bool { lock.lock(); defer { lock.unlock() }; return user == nil }
    var username: String? { lock.lock(); defer { lock.unlock() }; return user?.username }

    /// Creates the account; returns a session token.
    func setUp(code: String, username: String, password: String) throws -> String {
        let name = username.trimmingCharacters(in: .whitespaces)
        guard !name.isEmpty else { throw AuthError("Choose a username") }
        try Self.checkStrength(password)
        lock.lock()
        defer { lock.unlock() }
        guard user == nil, let expected = setupCode else { throw AuthError("CertKeeper is already set up") }
        guard Self.normalizeCode(code) == Self.normalizeCode(expected) else {
            throw AuthError("That setup code isn't right. It's printed in CertKeeper's log.")
        }
        let created = User(username: name, passwordHash: try Self.hash(password))
        try FileSecurity.writePrivate(try JSONEncoder().encode(created), to: url)
        user = created
        setupCode = nil
        return newSession(for: name)
    }

    /// Checks the password; returns a session token. Repeated failures lock the sender out for a while
    /// (30 s after five, doubling up to 15 minutes). A browser that has signed in before presents its
    /// device cookie and is counted on its own, so someone guessing from the same address (everyone,
    /// behind a reverse proxy) can't lock it out. Everyone else is counted by address.
    func logIn(username: String, password: String, from address: String, device: String? = nil, now: Date = Date()) throws -> String {
        lock.lock()
        guard let current = user else { lock.unlock(); throw AuthError("Wrong username or password") }
        let known = device.flatMap { Self.verifyDevice($0, for: current) ? $0 : nil }
        let key = known.map { "device " + $0 } ?? Self.network(of: address)
        if let f = failures[key], f.lockedUntil > now {
            lock.unlock()
            let wait = Int(f.lockedUntil.timeIntervalSince(now).rounded(.up))
            throw AuthError("Too many failed logins. Try again in \(wait) seconds.", retryAfter: wait)
        }
        guard known != nil || checksRunning < Self.maxChecks else {
            lock.unlock()
            throw AuthError("Too many sign-ins at once. Try again in a moment.", retryAfter: 1)
        }
        // Counted as a failure before the password is checked, so that guesses sent together can't all
        // get in ahead of the lockout. Success clears it.
        let count = (failures[key]?.count ?? 0) + 1
        let lockout = count >= 5 ? min(30 * pow(2, Double(min(count, 20) - 5)), 900) : 0
        failures[key] = (count, now.addingTimeInterval(lockout), now)
        pruneFailures(now: now)
        checksRunning += 1
        lock.unlock()

        // Outside the lock, because PBKDF2 takes a moment. The password is checked even when the
        // username is wrong, or the quicker answer would tell which names exist.
        let passwordOK = Self.verify(password, against: current.passwordHash)
        lock.lock()
        defer { lock.unlock() }
        checksRunning -= 1
        guard passwordOK, username == current.username, user?.passwordHash == current.passwordHash else {
            throw AuthError("Wrong username or password")
        }
        failures[key] = nil
        return newSession(for: current.username)
    }

    /// Call with `lock` held. Forgets senders that have been quiet for an hour, and the oldest ones
    /// when there are too many.
    private func pruneFailures(now: Date) {
        guard failures.count > 1000 else { return }
        failures = failures.filter { now.timeIntervalSince($0.value.last) < 3600 }
        guard failures.count > Self.maxTracked else { return }
        for (key, _) in failures.sorted(by: { $0.value.last < $1.value.last }).prefix(failures.count - Self.maxTracked / 2) { failures[key] = nil }
    }

    /// The address, or for IPv6 its /64 network, since one machine can use any address in it.
    static func network(of address: String) -> String {
        var bytes = [UInt8](repeating: 0, count: 16)
        let plain = address.split(separator: "%").first.map(String.init) ?? address
        guard plain.contains(":"), inet_pton(AF_INET6, plain, &bytes) == 1 else { return address }
        if bytes[..<10].allSatisfy({ $0 == 0 }) && bytes[10] == 0xff && bytes[11] == 0xff {
            return bytes[12...].map(String.init).joined(separator: ".")
        }
        return Data(bytes[..<8]).base64EncodedString() + "/64"
    }

    // MARK: Device cookies

    /// A cookie value proving that a browser has signed in. It's signed with a key derived from the
    /// password hash: nothing needs storing, and changing the password voids it.
    func deviceToken() -> String? {
        lock.lock()
        defer { lock.unlock() }
        guard let user else { return nil }
        let id = Self.randomBytes(16).base64URL
        return id + "." + Self.deviceSignature(id, for: user)
    }

    private static func verifyDevice(_ token: String, for user: User) -> Bool {
        let parts = token.split(separator: ".").map(String.init)
        guard parts.count == 2, parts[0].count <= 32 else { return false }
        let expected = Array(deviceSignature(parts[0], for: user).utf8), actual = Array(parts[1].utf8)
        return actual.count == expected.count && zip(actual, expected).reduce(0) { $0 | ($1.0 ^ $1.1) } == 0
    }

    private static func deviceSignature(_ id: String, for user: User) -> String {
        let key = SymmetricKey(data: SHA256.hash(data: Data("certkeeper device cookie\n\(user.passwordHash)".utf8)))
        return Data(HMAC<SHA256>.authenticationCode(for: Data(id.utf8), using: key)).base64URL
    }

    // MARK: Logging failures

    enum FailureLogging { case log, logLast, skip }

    /// Whether to log a failed sign-in: at most 20 in ten minutes, so that guessing can't push
    /// everything else out of the activity log.
    func failureLogging(now: Date = Date()) -> FailureLogging {
        lock.lock()
        defer { lock.unlock() }
        if now.timeIntervalSince(failureLog.since) > 600 { failureLog = (now, 0) }
        failureLog.count += 1
        return failureLog.count <= 20 ? .log : failureLog.count == 21 ? .logLast : .skip
    }

    /// Text typed by someone who isn't signed in, made safe to log: one line, at most 64 characters.
    static func loggable(_ s: String) -> String {
        let line = DeployScripts.oneLine(String(s.prefix(65)))
        return line.count > 64 ? line.prefix(64) + "…" : line
    }

    /// The signed-in username for a session token, extending the session.
    func session(_ token: String) -> String? {
        let key = Self.tokenKey(token)
        lock.lock()
        defer { lock.unlock() }
        guard let s = sessions[key], s.expires > Date() else {
            sessions[key] = nil
            return nil
        }
        sessions[key] = (s.username, Date().addingTimeInterval(Self.sessionLifetime))
        return s.username
    }

    func logOut(_ token: String) {
        lock.lock()
        sessions[Self.tokenKey(token)] = nil
        lock.unlock()
    }

    /// Changes the password and ends every other session.
    func changePassword(current: String, new: String, keeping token: String) throws {
        try Self.checkStrength(new)
        lock.lock()
        let existing = user
        lock.unlock()
        guard let existing, Self.verify(current, against: existing.passwordHash) else {
            throw AuthError("The current password isn't right")
        }
        let updated = User(username: existing.username, passwordHash: try Self.hash(new))
        try FileSecurity.writePrivate(try JSONEncoder().encode(updated), to: url)
        lock.lock()
        user = updated
        let keep = Self.tokenKey(token)
        sessions = sessions.filter { $0.key == keep }
        lock.unlock()
    }

    // MARK: - Helpers

    /// Call with `lock` held.
    private func newSession(for username: String) -> String {
        let token = Self.randomBytes(32).base64URL
        sessions = sessions.filter { $0.value.expires > Date() }
        sessions[Self.tokenKey(token)] = (username, Date().addingTimeInterval(Self.sessionLifetime))
        return token
    }

    static func checkStrength(_ password: String) throws {
        guard password.count >= minimumPasswordLength else {
            throw AuthError("Use a password of at least \(minimumPasswordLength) characters")
        }
    }

    static func hash(_ password: String) throws -> String {
        let salt = randomBytes(16)
        let key = try KDF.Insecure.PBKDF2.deriveKey(from: Array(password.utf8), salt: salt, using: .sha256,
                                                    outputByteCount: 32, rounds: rounds)
        let hash = key.withUnsafeBytes { Data($0) }
        return "pbkdf2-sha256$\(rounds)$\(salt.base64EncodedString())$\(hash.base64EncodedString())"
    }

    static func verify(_ password: String, against stored: String) -> Bool {
        let parts = stored.split(separator: "$").map(String.init)
        guard parts.count == 4, parts[0] == "pbkdf2-sha256", let rounds = Int(parts[1]), rounds > 0,
              let salt = Data(base64Encoded: parts[2]), let expected = Data(base64Encoded: parts[3]),
              let key = try? KDF.Insecure.PBKDF2.deriveKey(from: Array(password.utf8), salt: salt, using: .sha256,
                                                           outputByteCount: expected.count, unsafeUncheckedRounds: rounds)
        else { return false }
        let actual = key.withUnsafeBytes { Data($0) }
        // Constant time: every byte is compared whatever the first difference.
        guard actual.count == expected.count else { return false }
        return zip(actual, expected).reduce(0) { $0 | ($1.0 ^ $1.1) } == 0
    }

    static func tokenKey(_ token: String) -> String {
        Data(SHA256.hash(data: Data(token.utf8))).base64EncodedString()
    }

    static func randomBytes(_ count: Int) -> Data {
        Data(SymmetricKey(size: SymmetricKeySize(bitCount: count * 8)).withUnsafeBytes { Array($0) })
    }

    /// 12 characters from an alphabet without look-alikes (0/O, 1/I/L), shown as XXXX-XXXX-XXXX.
    static func makeSetupCode() -> String {
        let alphabet = Array("ABCDEFGHJKMNPQRSTUVWXYZ23456789")
        let chars = randomBytes(12).map { alphabet[Int($0) % alphabet.count] }
        return stride(from: 0, to: 12, by: 4).map { String(chars[$0..<$0 + 4]) }.joined(separator: "-")
    }

    static func normalizeCode(_ s: String) -> String {
        s.uppercased().filter { $0.isLetter || $0.isNumber }
    }
}

extension Data {
    var base64URL: String {
        base64EncodedString().replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }
}
