import Foundation
import Testing
@testable import CertKeeperCore

/// Forget host key, against a real ssh-keygen and a scratch known_hosts file.
@Suite struct HostKeyTests {
    /// A scratch folder with a known_hosts file pinning one key for each of `names`.
    func knownHosts(_ names: [String], hashed: Bool = false) throws -> (SSHRunner, URL) {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("ck-hostkeys-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        var lines: [String] = []
        for (i, name) in names.enumerated() {
            let key = dir.appendingPathComponent("key\(i)")
            let r = try LocalCommand.run("/usr/bin/ssh-keygen", ["-q", "-t", "ed25519", "-N", "", "-f", key.path])
            #expect(r.succeeded)
            let pub = try String(contentsOf: key.appendingPathExtension("pub"), encoding: .utf8)
                .split(separator: " ").prefix(2).joined(separator: " ")
            lines.append("\(name) \(pub)")
        }
        let file = dir.appendingPathComponent("known_hosts")
        try (lines.joined(separator: "\n") + "\n").write(to: file, atomically: true, encoding: .utf8)
        if hashed {
            #expect(try LocalCommand.run("/usr/bin/ssh-keygen", ["-H", "-f", file.path]).succeeded)
        }
        var ssh = SSHRunner()
        ssh.knownHostsFile = file.path
        return (ssh, dir)
    }

    @Test func knownHostsNameIncludesNonStandardPorts() {
        var host = ManagedHost(name: "kvm", address: "KVM.example.com")
        #expect(SSHRunner.knownHostsName(for: host) == "kvm.example.com")
        host.port = 2222
        #expect(SSHRunner.knownHostsName(for: host) == "[kvm.example.com]:2222")
    }

    @Test(arguments: [false, true])
    func forgetsOnlyThatHostsKey(hashed: Bool) throws {
        let (ssh, dir) = try knownHosts(["kvm.example.com", "nas.example.com", "[kvm.example.com]:2222"], hashed: hashed)
        defer { try? FileManager.default.removeItem(at: dir) }
        let kvm = ManagedHost(name: "kvm", address: "kvm.example.com")
        let nas = ManagedHost(name: "nas", address: "nas.example.com")
        var kvmAlt = kvm; kvmAlt.port = 2222

        let before = try ssh.pinnedHostKeys(for: kvm)
        #expect(before.count == 1)
        #expect(before[0].hasPrefix("ED25519 SHA256:"))

        #expect(try ssh.forgetHostKey(for: kvm) == before)
        #expect(try ssh.pinnedHostKeys(for: kvm).isEmpty)
        #expect(try ssh.pinnedHostKeys(for: nas).count == 1)
        #expect(try ssh.pinnedHostKeys(for: kvmAlt).count == 1)
        // Nothing left to forget.
        #expect(try ssh.forgetHostKey(for: kvm).isEmpty)
    }

    @Test func noKnownHostsFileMeansNothingPinned() throws {
        var ssh = SSHRunner()
        ssh.knownHostsFile = "/nonexistent/known_hosts"
        let host = ManagedHost(name: "kvm", address: "kvm.example.com")
        #expect(try ssh.pinnedHostKeys(for: host).isEmpty)
        #expect(try ssh.forgetHostKey(for: host).isEmpty)
    }

    @Test func changedHostKeyErrorPointsAtTheButton() {
        let r = SSHRunner.Result(status: 255, stdout: "", stderr: "@ WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED! @")
        #expect(SSHRunner.hostKeyChanged(r))
        #expect(!SSHRunner.hostKeyChanged(SSHRunner.Result(status: 255, stdout: "", stderr: "Connection refused")))
    }
}
