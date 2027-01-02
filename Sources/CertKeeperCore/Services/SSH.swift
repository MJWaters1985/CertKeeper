import Foundation

/// Runs commands on remote hosts using the system OpenSSH client, so ~/.ssh/config,
/// ssh-agent, hardware keys and known_hosts all work as they do in Terminal.
///
/// Scripts are sent on stdin to `sh -s`, which avoids remote quoting problems.
public struct SSHRunner: Sendable {
    public struct Result: Sendable {
        public let status: Int32
        public let stdout: String
        public let stderr: String
        /// The remote command ssh ran (never includes the password, which goes on stdin).
        public var remoteCommand: String = ""
        public var succeeded: Bool { status == 0 }
    }

    public struct SSHError: LocalizedError {
        public let message: String
        public let result: Result?
        public var errorDescription: String? { message }
    }

    public var sshPath = "/usr/bin/ssh"
    public var connectTimeout = 15
    /// Executable ssh calls (via SSH_ASKPASS) to obtain a login password. It must answer using
    /// `AskPass.response(prompt:environment:)`; the CertKeeper binary does this when launched with
    /// CK_ASKPASS_HOST set.
    public var askpassPath: String?
    /// Looks up a host's stored password. AppModel points it at its secret store.
    public var passwordLookup: @Sendable (UUID) -> String? = { _ in nil }

    /// `sh -s` reads its script from stdin, and dash (Ubuntu/Debian's /bin/sh) reads a pipe ahead in
    /// blocks, so any command in the script that also reads stdin swallows the rest of the script,
    /// which then silently never runs (that hid UniFi OS Server from discovery). A brace group must be
    /// read completely before it runs, and `</dev/null` gives every command inside an empty stdin.
    public static func shielded(_ script: String) -> String {
        "{\n\(script)\n} </dev/null\n"
    }

    /// Writing to a pipe whose reader has exited raises SIGPIPE, which kills the process by default.
    /// A remote script that exits early (e.g. a failed precondition) closes ssh's stdin while a large
    /// script is still being written, so processes driving SSHRunner must ignore it. Idempotent.
    public static func ignoreSIGPIPE() { signal(SIGPIPE, SIG_IGN) }

    public init(askpassPath: String? = nil) {
        self.askpassPath = askpassPath
    }

    static var controlDirectory: URL {
        let base = FileManager.default.urls(for: .cachesDirectory, in: .userDomainMask)[0]
        return base.appendingPathComponent("CertKeeper", isDirectory: true)
    }

    func usesPasswordLogin(_ host: ManagedHost) -> Bool {
        host.passwordLogin && askpassPath != nil && passwordLookup(host.id) != nil
    }

    func arguments(for host: ManagedHost, remoteCommand: String) -> [String] {
        var args: [String] = []
        if usesPasswordLogin(host) {
            args += [
                "-o", "BatchMode=no",
                "-o", "PreferredAuthentications=publickey,keyboard-interactive,password",
                "-o", "NumberOfPasswordPrompts=1",
            ]
        } else {
            args += ["-o", "BatchMode=yes"]
        }
        args += [
            "-o", "ConnectTimeout=\(connectTimeout)",
            "-o", "StrictHostKeyChecking=accept-new",
            "-o", "ServerAliveInterval=15",
            "-o", "ControlMaster=auto",
            "-o", "ControlPath=\(Self.controlDirectory.path)/cm-%C",
            "-o", "ControlPersist=60",
            "-p", String(host.port),
        ]
        if !host.identityFile.isEmpty {
            args += ["-i", (host.identityFile as NSString).expandingTildeInPath, "-o", "IdentitiesOnly=yes"]
        }
        let target = host.username.isEmpty ? host.address : "\(host.username)@\(host.address)"
        args += ["--", target, remoteCommand]  // "--": the target is never read as an option
        return args
    }

    func environment(for host: ManagedHost) -> [String: String] {
        var env = ProcessInfo.processInfo.environment
        if usesPasswordLogin(host), let askpassPath {
            env["SSH_ASKPASS"] = askpassPath
            env["SSH_ASKPASS_REQUIRE"] = "force"
            env[AskPass.hostVariable] = host.id.uuidString
            // Only for this ssh process and its helper; only the same user (or root) can read a
            // process's environment.
            env[AskPass.passwordVariable] = passwordLookup(host.id)
        }
        return env
    }

    /// Runs `script` with `sh` on the host, elevated through sudo when the host asks for it.
    public func run(_ script: String, on host: ManagedHost, privileged: Bool = true, timeout: TimeInterval = 300) async throws -> Result {
        try? FileManager.default.createDirectory(at: Self.controlDirectory, withIntermediateDirectories: true)
        var remote = "sh -s"
        var input = Self.shielded(script)
        if privileged && host.useSudo {
            if let password = passwordLookup(host.id), try await !passwordlessSudo(host) {
                // -k forces a prompt even with cached credentials, so the first stdin line is always
                // consumed as the password and never reaches sh. NOPASSWD was ruled out above.
                remote = "sudo -k -S -p '' sh -s"
                input = password + "\n" + Self.shielded(script)
            } else {
                remote = "sudo -n sh -s"
            }
        }
        var result = try await Self.execute(sshPath, arguments(for: host, remoteCommand: remote),
                                            environment: environment(for: host), stdin: input, timeout: timeout)
        result.remoteCommand = remote
        return result
    }

    /// Whether `sudo -n` works for this host's user (cached per host for the session).
    func passwordlessSudo(_ host: ManagedHost) async throws -> Bool {
        if let cached = SudoCache.shared.get(host) { return cached }
        let r = try await Self.execute(sshPath, arguments(for: host, remoteCommand: "sudo -n true"),
                                       environment: environment(for: host), stdin: "", timeout: 60)
        if r.status == 255 {
            var message = "SSH to \(host.name) failed: \(r.stderr.trimmingCharacters(in: .whitespacesAndNewlines))"
            if Self.hostKeyChanged(r) { message += "\n\n" + Self.hostKeyChangedHint }
            throw SSHError(message: message, result: r)
        }
        SudoCache.shared.set(host, r.succeeded)
        return r.succeeded
    }

    /// Like `run`, but throws when the script exits non-zero.
    public func runChecked(_ script: String, on host: ManagedHost, privileged: Bool = true, timeout: TimeInterval = 300) async throws -> Result {
        let r = try await run(script, on: host, privileged: privileged, timeout: timeout)
        guard r.succeeded else {
            let detail = [r.stderr, r.stdout].map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
                .filter { !$0.isEmpty }.joined(separator: "\n")
            var message = "Remote command on \(host.name) failed (exit \(r.status))\n\(detail)"
            if Self.hostKeyChanged(r) { message += "\n\n" + Self.hostKeyChangedHint }
            throw SSHError(message: message, result: r)
        }
        return r
    }

    // MARK: - Host keys

    public var keygenPath = "/usr/bin/ssh-keygen"
    /// The known_hosts file ssh pins host keys in (its default, ~/.ssh/known_hosts).
    public var knownHostsFile: String = {
        let home = ProcessInfo.processInfo.environment["HOME"] ?? NSHomeDirectory()
        return URL(fileURLWithPath: home).appendingPathComponent(".ssh/known_hosts").path
    }()

    static let hostKeyChangedHint = "If you expected this (the host was reinstalled or got a new SSH key), check the new "
        + "fingerprint on the host itself, then use Forget host key on the host's page."

    static func hostKeyChanged(_ r: Result) -> Bool {
        r.status == 255 && r.stderr.contains("REMOTE HOST IDENTIFICATION HAS CHANGED")
    }

    /// The name ssh files a host's key under in known_hosts: the address, or [address]:port when the
    /// port isn't 22. ssh lowercases host names before looking them up.
    public static func knownHostsName(for host: ManagedHost) -> String {
        let address = host.address.lowercased()
        return host.port == 22 ? address : "[\(address)]:\(host.port)"
    }

    /// The fingerprints of the keys pinned for this host (e.g. "ED25519 SHA256:…"), hashed entries included.
    public func pinnedHostKeys(for host: ManagedHost) throws -> [String] {
        guard FileManager.default.fileExists(atPath: knownHostsFile) else { return [] }
        let r = try LocalCommand.run(keygenPath, ["-l", "-F", Self.knownHostsName(for: host), "-f", knownHostsFile], timeout: 30)
        // Exit 1 just means no entry.
        guard r.succeeded else { return [] }
        return String(decoding: r.stdout, as: UTF8.self).split(whereSeparator: \.isNewline)
            .filter { !$0.hasPrefix("#") }
            .map { $0.split(separator: " ").dropFirst().joined(separator: " ") }
            .filter { !$0.isEmpty }
    }

    /// Removes every key pinned for this host, so the next connection trusts whatever key it presents.
    /// Returns the fingerprints that were removed. ssh-keygen keeps the previous file as known_hosts.old.
    @discardableResult
    public func forgetHostKey(for host: ManagedHost) throws -> [String] {
        let pinned = try pinnedHostKeys(for: host)
        guard !pinned.isEmpty else { return [] }
        let r = try LocalCommand.run(keygenPath, ["-R", Self.knownHostsName(for: host), "-f", knownHostsFile], timeout: 30)
        guard r.succeeded else {
            throw SSHError(message: "Couldn't remove the host key: \(String(decoding: r.stderr, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines))", result: nil)
        }
        return pinned
    }

    static func execute(_ path: String, _ args: [String], environment: [String: String]? = nil, stdin: String, timeout: TimeInterval) async throws -> Result {
        // CleanSpawn rather than Process, on a thread of its own rather than Dispatch's shared pool,
        // which a long ssh session would otherwise hold for minutes: see CleanSpawn.
        return try await withCheckedThrowingContinuation { continuation in
            let t = Thread {
                continuation.resume(with: Swift.Result {
                    let r = try CleanSpawn.run(path, args, environment: environment, stdin: Data(stdin.utf8), timeout: timeout)
                    return Result(status: r.status, stdout: String(decoding: r.stdout, as: UTF8.self),
                                  stderr: String(decoding: r.stderr, as: UTF8.self))
                })
            }
            t.stackSize = 512 * 1024
            t.start()
        }
    }
}

/// Remembers whether each host allows `sudo -n`, keyed by the settings that affect it.
final class SudoCache: @unchecked Sendable {
    static let shared = SudoCache()
    private let lock = NSLock()
    private var values: [String: Bool] = [:]
    private func key(_ h: ManagedHost) -> String { "\(h.id)|\(h.username)|\(h.address)|\(h.port)" }
    func get(_ h: ManagedHost) -> Bool? { lock.lock(); defer { lock.unlock() }; return values[key(h)] }
    func set(_ h: ManagedHost, _ v: Bool) { lock.lock(); values[key(h)] = v; lock.unlock() }
    func reset() { lock.lock(); values.removeAll(); lock.unlock() }
}

/// SSH_ASKPASS responder. ssh runs the askpass program with the prompt as its argument and reads
/// the answer from stdout; CertKeeper's own binary plays that role when CK_ASKPASS_HOST is set, and
/// SSHRunner hands it the password in CK_ASKPASS_PASSWORD.
public enum AskPass {
    public static let hostVariable = "CK_ASKPASS_HOST"
    public static let passwordVariable = "CK_ASKPASS_PASSWORD"

    /// Returns the password for password prompts only — never for passphrases or host-key questions.
    public static func response(prompt: String, environment: [String: String]) -> String? {
        guard let raw = environment[hostVariable], UUID(uuidString: raw) != nil else { return nil }
        let p = prompt.lowercased()
        guard p.contains("password"), !p.contains("passphrase") else { return nil }
        return environment[passwordVariable]
    }
}

/// Shell quoting helper for values interpolated into remote scripts.
public func shellQuote(_ s: String) -> String {
    "'" + s.replacingOccurrences(of: "'", with: "'\\''") + "'"
}
