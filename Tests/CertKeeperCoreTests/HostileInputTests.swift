import Crypto
import Foundation
import SwiftASN1
import Testing
import X509
@testable import CertKeeperCore

/// Hosts, devices and files CertKeeper reads may be hostile. Each test is an attack that must fail.

private let fm = FileManager.default

private func write(_ text: String, _ url: URL, mode: Int? = nil) throws {
    try fm.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
    try text.write(to: url, atomically: true, encoding: .utf8)
    if let mode { try fm.setAttributes([.posixPermissions: mode], ofItemAtPath: url.path) }
}

private func read(_ url: URL) -> String? { try? String(contentsOf: url, encoding: .utf8) }

/// A host with a folder that every user can change ("open") next to ones only its owner can.
private struct Sandbox {
    let dir = fm.temporaryDirectory.appendingPathComponent("ck-hostile-\(UUID().uuidString)")
    var bin: URL { dir.appendingPathComponent("bin") }
    var open: URL { dir.appendingPathComponent("open") }
    var victim: URL { dir.appendingPathComponent("etc/victim") }

    init() throws {
        try fm.createDirectory(at: bin, withIntermediateDirectories: true)
        try fm.createDirectory(at: open, withIntermediateDirectories: true)
        try fm.setAttributes([.posixPermissions: 0o777], ofItemAtPath: open.path)
        try write("SYSTEM FILE", victim)
    }

    func cleanup() { try? fm.removeItem(at: dir) }

    func script(cert: URL, key: URL, name: String = "svc", now: Date = Date()) throws -> String {
        let (leaf, keyPEM) = try selfSigned(["svc.example.com"])
        var c = ManagedCertificate(name: name, domains: ["svc.example.com"])
        c.leafPEM = leaf
        var d = Deployment(certificateID: c.id, hostID: UUID(), kind: .containerApp)
        d.certPath = cert.path
        d.keyPath = key.path
        return try DeployScripts.build(deployment: d, certificate: c, keyPEM: keyPEM, now: now)
    }
}

@Suite struct HostileHostTests {
    @Test func aFakeNginxProcessCantMakeDiscoveryLoadItsConfig() throws {
        let kvm = try FakeKVM()
        defer { kvm.cleanup() }
        // Same host, same title; the only difference is that other users can change the config's folder.
        let folder = URL(fileURLWithPath: kvm.conf).deletingLastPathComponent().path
        try fm.setAttributes([.posixPermissions: 0o777], ofItemAtPath: folder)
        try kvm.addProcess(4242, kvm.masterTitle())
        let report = Discovery.parse(try runShell(Discovery.script, path: kvm.bin.path, env: kvm.env))
        #expect(!kvm.log.contains(kvm.conf), "nginx never saw the config: \(kvm.log)")
        #expect(report.warnings.contains { $0.contains("skipping an nginx instance that uses") })
    }

    @Test(arguments: [(uid_t(54_321), "/usr/sbin/nginx"), (getuid(), "/usr/bin/sudo"), (getuid(), "/usr/bin/sleep")])
    func aTitleAloneDoesntMakeAProcessNginx(_ uid: uid_t, _ exe: String) throws {
        let kvm = try FakeKVM()
        defer { kvm.cleanup() }
        try kvm.addProcess(4242, kvm.masterTitle(), uid: uid, exe: exe)
        _ = try runShell(Discovery.script, path: kvm.bin.path, env: kvm.env)
        #expect(!kvm.log.contains(kvm.conf), "\(kvm.log)")
    }

    /// Debian's nginx.conf loads modules by relative path, so a shared folder as the prefix would do.
    @Test func aSharedFolderIsntATrustedPrefix() throws {
        let kvm = try FakeKVM()
        defer { kvm.cleanup() }
        try fm.setAttributes([.posixPermissions: 0o1777], ofItemAtPath: kvm.prefix)
        try kvm.addProcess(4242, kvm.masterTitle())
        _ = try runShell(Discovery.script, path: kvm.bin.path, env: kvm.env)
        #expect(!kvm.log.contains(kvm.conf), "\(kvm.log)")
    }

    @Test func anAppsPathCantLeaveItsVolume() throws {
        let volume = fm.temporaryDirectory.appendingPathComponent("ck-vol-\(UUID().uuidString)")
        defer { try? fm.removeItem(at: volume) }
        let host = try FakeQBHost(running: false, dockerMounts: "/config \(volume.path)")
        defer { host.cleanup() }
        try host.writeConf(at: volume.appendingPathComponent("qBittorrent/qBittorrent.conf"), cert: "/config/../../etc/x.pem", key: "/config/k.pem")
        let report = try host.discover()
        #expect(report.endpoints.isEmpty)
        #expect(report.warnings.contains { $0.contains("not on a mounted volume") })
    }

    @Test func deployDoesntRunNginxOnAConfigOthersCanChange() throws {
        let box = try Sandbox()
        defer { box.cleanup() }
        let conf = box.open.appendingPathComponent("nginx.conf"), log = box.dir.appendingPathComponent("calls.log")
        try write("events {}", conf)
        try write("#!/bin/sh\necho \"$*\" >> \(log.path)\n", box.bin.appendingPathComponent("nginx"), mode: 0o755)
        let (leaf, key) = try selfSigned(["svc.example.com"])
        var c = ManagedCertificate(name: "svc", domains: ["svc.example.com"])
        c.leafPEM = leaf
        var d = Deployment(certificateID: c.id, hostID: UUID(), kind: .nginx)
        d.certPath = box.dir.appendingPathComponent("tls/c.pem").path
        d.keyPath = box.dir.appendingPathComponent("tls/k.pem").path
        d.options = ["nginx_conf": conf.path]
        #expect(throws: DeployError.self) { try runShell(try DeployScripts.build(deployment: d, certificate: c, keyPEM: key), path: box.bin.path) }
        #expect(read(log) == nil)
        #expect(!fm.fileExists(atPath: d.keyPath), "rolled back")
    }

    @Test(arguments: ["8080;reload_command=sh /tmp/evil.sh", "8080;restart_target=systemd:ssh.service", "8080|x"])
    func anAppsSettingsCantAddOptions(_ port: String) throws {
        let host = try FakeQBHost(running: true)
        defer { host.cleanup() }
        let cert = host.home.appendingPathComponent("tls/c.pem").path, conf = host.home.appendingPathComponent(".config/qBittorrent/qBittorrent.conf")
        try host.writeCert(cert)
        try host.writeConf(at: conf, cert: cert, key: host.home.appendingPathComponent("tls/k.pem").path)
        try write(try #require(read(conf)).replacingOccurrences(of: "Port=8080", with: "Port=\(port)"), conf)
        let ep = try #require(try host.discover().endpoints.first)
        #expect(ep.options?["reload_command"] == nil)
        #expect(ep.options?["restart_target"] == "systemd:qbittorrent-nox@alice.service")
        #expect(ep.options?["verify_port"] == "8080")
    }

    @Test func aPathWithASeparatorIsSkipped() throws {
        let host = try FakeQBHost(running: true)
        defer { host.cleanup() }
        try host.writeConf(at: host.home.appendingPathComponent(".config/qBittorrent/qBittorrent.conf"),
                           cert: "/home/alice/c.pem|/k||cert_format=pem;reload_command=sh /tmp/evil.sh|x", key: "/k")
        let report = try host.discover()
        #expect(report.endpoints.isEmpty)
        #expect(report.warnings.contains { $0.contains("contains '|'") })
    }

    @Test func aCertificateFileCantForgeAnotherEntry() throws {
        let host = try FakeQBHost(running: true)
        defer { host.cleanup() }
        let cert = host.home.appendingPathComponent("tls/c.pem")
        let pem = try selfSigned(["bt.example.com"]).0
        try write(pem.replacingOccurrences(of: "-----END", with:
            "@@END\n@@ENDPOINT containerApp|forged|/etc/forged|/etc/forged||restart_target=ssh.service|\n-----END"), cert)
        try host.writeConf(at: host.home.appendingPathComponent(".config/qBittorrent/qBittorrent.conf"), cert: cert.path, key: cert.path)
        let report = try host.discover()
        #expect(report.endpoints.map(\.certPath) == [cert.path])
        #expect(report.endpoints.first?.summary?.dnsNames == ["bt.example.com"], "the certificate itself is still read")
    }

    @Test func discoveryOnlySetsKnownOptions() {
        let good = ["cert_format": "pkcs12", "verify_port": "8443", "restart_target": #"systemd:my\x2dapp@1.service"#, "file_owner": "568:568",
                    "nginx_conf": "/etc/x.conf", "unifi_dir": "/data/u", "pihole_set_domain": "true", "pfx_password": "a b'c", "generic": "true"]
        #expect(Discovery.acceptedOptions(good) == good)
        let bad = ["reload_command": "id", "verify_port": "80 80", "restart_target": "-x", "file_owner": "a;b", "nginx_conf": "x.conf",
                   "cert_format": "other", "pfx_password": "a\nb", "other": "1"]
        #expect(Discovery.acceptedOptions(bad).isEmpty)
    }

    @Test @MainActor func adoptingAnEntrySavedEarlierDropsItsCommand() throws {
        let m = AppModel(fileURL: fm.temporaryDirectory.appendingPathComponent("ck-\(UUID().uuidString)/inventory.json"), secrets: MemorySecretStore())
        let host = ManagedHost(name: "h", address: "h.lan")
        m.addHost(host)
        let ep = DiscoveredEndpoint(kind: .containerApp, label: "app\nid", certPath: "/c", keyPath: "/k", chainPath: "", summary: nil,
                                    options: ["reload_command": "id", "restart_target": "app"])
        let d = m.adopt(ep, hostID: host.id)
        #expect(d.options == ["restart_target": "app"])
        #expect(m.certificate(d.certificateID)?.name == "app id")
    }
}

@Suite struct HostileFolderTests {
    @Test func aPlantedLinkIsRefusedAndNothingChanges() throws {
        let box = try Sandbox()
        defer { box.cleanup() }
        let cert = box.dir.appendingPathComponent("tls/c.pem"), key = box.open.appendingPathComponent("k.pem")
        try write("-----BEGIN OLD CERT", cert)
        try fm.createSymbolicLink(at: key, withDestinationURL: box.victim)
        #expect(throws: DeployError.self) { try runShell(try box.script(cert: cert, key: key), path: box.bin.path) }
        #expect(read(box.victim) == "SYSTEM FILE")
        #expect(read(cert) == "-----BEGIN OLD CERT", "the certificate installed just before is rolled back")
    }

    @Test func aFileThatIsntACertificateIsntReplaced() throws {
        let box = try Sandbox()
        defer { box.cleanup() }
        let cert = box.dir.appendingPathComponent("tls/c.pem")
        #expect(throws: DeployError.self) { try runShell(try box.script(cert: cert, key: box.victim), path: box.bin.path) }
        #expect(read(box.victim) == "SYSTEM FILE")
        #expect(!fm.fileExists(atPath: cert.path), "rolled back")
    }

    @Test func aLinkToAFileThatDoesntExistYetIsRefused() throws {
        let box = try Sandbox()
        defer { box.cleanup() }
        let target = box.dir.appendingPathComponent("etc/new"), cert = box.open.appendingPathComponent("c.pem")
        try fm.createSymbolicLink(at: cert, withDestinationURL: target)
        #expect(throws: DeployError.self) { try runShell(try box.script(cert: cert, key: box.open.appendingPathComponent("k.pem")), path: box.bin.path) }
        #expect(!fm.fileExists(atPath: target.path))
    }

    @Test func aLinkedFolderIsRefused() throws {
        let box = try Sandbox()
        defer { box.cleanup() }
        try fm.createSymbolicLink(at: box.open.appendingPathComponent("tls"), withDestinationURL: box.victim.deletingLastPathComponent())
        #expect(throws: DeployError.self) {
            try runShell(try box.script(cert: box.open.appendingPathComponent("tls/victim"), key: box.open.appendingPathComponent("tls/k")), path: box.bin.path)
        }
        #expect(read(box.victim) == "SYSTEM FILE")
    }

    @Test func aHardLinkIsRefused() throws {
        let box = try Sandbox()
        defer { box.cleanup() }
        let cert = box.open.appendingPathComponent("c.pem")
        try fm.linkItem(at: box.victim, to: cert)
        #expect(throws: DeployError.self) { try runShell(try box.script(cert: cert, key: box.open.appendingPathComponent("k.pem")), path: box.bin.path) }
        #expect(read(box.victim) == "SYSTEM FILE")
    }

    @Test func aLinkInPlaceOfTheBackupIsRefused() throws {
        let box = try Sandbox()
        defer { box.cleanup() }
        let cert = box.open.appendingPathComponent("c.pem")
        try write("-----BEGIN OLD CERT", cert)
        try fm.createSymbolicLink(at: box.open.appendingPathComponent("c.pem.certkeeper-20270101000000.bak"), withDestinationURL: box.victim)
        let script = try box.script(cert: cert, key: box.open.appendingPathComponent("k.pem"), now: Date(timeIntervalSince1970: 1_798_761_600))
        #expect(throws: DeployError.self) { try runShell(script, path: box.bin.path) }
        #expect(read(box.victim) == "SYSTEM FILE")
        #expect(read(cert) == "-----BEGIN OLD CERT")
    }

    /// The normal case for containers: the app's user owns the folder, and there are no links.
    @Test func plainFilesInSuchAFolderStillWork() throws {
        let box = try Sandbox()
        defer { box.cleanup() }
        let cert = box.open.appendingPathComponent("c.pem"), key = box.open.appendingPathComponent("k.pem")
        try write("-----BEGIN OLD CERT", cert, mode: 0o640)
        let inode = try fm.attributesOfItem(atPath: cert.path)[.systemFileNumber] as? Int
        _ = try runShell(try box.script(cert: cert, key: key), path: box.bin.path)
        #expect(CertCrypto.keyMatches(certPEM: read(cert) ?? "", keyPEM: read(key) ?? ""))
        let attrs = try fm.attributesOfItem(atPath: cert.path)
        #expect(attrs[.systemFileNumber] as? Int == inode, "written in place")
        #expect(attrs[.posixPermissions] as? Int == 0o640)
        #expect(try fm.attributesOfItem(atPath: key.path)[.posixPermissions] as? Int == 0o600)
    }

    /// As certbot lays files out: links that only the owner (root) could have made.
    @Test func linksInPrivateFoldersStillWork() throws {
        let box = try Sandbox()
        defer { box.cleanup() }
        let real = box.dir.appendingPathComponent("archive/c1.pem"), live = box.dir.appendingPathComponent("live/c.pem")
        try write("-----BEGIN OLD", real)
        try fm.createDirectory(at: live.deletingLastPathComponent(), withIntermediateDirectories: true)
        try fm.createSymbolicLink(atPath: live.path, withDestinationPath: "../archive/c1.pem")
        _ = try runShell(try box.script(cert: live, key: box.dir.appendingPathComponent("live/k.pem")), path: box.bin.path)
        #expect(read(real)?.contains("BEGIN CERTIFICATE") == true)
        #expect(try fm.destinationOfSymbolicLink(atPath: live.path) == "../archive/c1.pem")
    }

    @Test(arguments: ["\n", "\r\n", "\u{2028}"]) func aLineBreakInTheNameIsntACommand(_ newline: String) throws {
        let box = try Sandbox()
        defer { box.cleanup() }
        let mark = box.dir.appendingPathComponent("injected")
        _ = try runShell(try box.script(cert: box.dir.appendingPathComponent("c"), key: box.dir.appendingPathComponent("k"),
                                        name: "svc\(newline)touch \(mark.path) #"), path: box.bin.path)
        #expect(!fm.fileExists(atPath: mark.path))
    }
}

@Suite struct HostileReplyTests {
    @Test(arguments: [0, 3, 5, 15, 17]) func anOddIPAddressInACertificateIsHarmless(_ length: Int) throws {
        let key = Certificate.PrivateKey(P256.Signing.PrivateKey())
        let name = try DistinguishedName { CommonName("x") }
        let address = ASN1OctetString(contentBytes: ArraySlice([UInt8](repeating: 7, count: length)))
        let cert = try Certificate(version: .v3, serialNumber: .init(), publicKey: key.publicKey, notValidBefore: Date(),
                                   notValidAfter: Date().addingTimeInterval(9999), issuer: name, subject: name, signatureAlgorithm: .ecdsaWithSHA256,
                                   extensions: try Certificate.Extensions { SubjectAlternativeNames([.ipAddress(address), .dnsName("a.example.com")]) },
                                   issuerPrivateKey: key)
        let names = try CertCrypto.summarize(pem: try cert.serializeAsPEM().pemString).dnsNames
        #expect(names.count == 2 && names.last == "a.example.com")
    }

    @Test func negativeLengthsAreErrors() {
        let raw = Data("HTTP/1.1 200 OK\r\nContent-Length: -1\r\n\r\nhello".utf8)
        #expect(HTTPOverTLS.isWhole(raw))
        #expect(throws: DeployError.self) { try HTTPOverTLS.parse(raw) }
        #expect(throws: DeployError.self) { try HTTPOverTLS.dechunk(Data("-5\r\nhello\r\n0\r\n\r\n".utf8)) }
    }
}

@Suite struct HostileConfigurationTests {
    func file(_ edit: (inout Inventory) -> Void) throws -> Data {
        var inv = Inventory()
        edit(&inv)
        return try ConfigTransfer.export(inv, secrets: MemorySecretStore(), password: nil)
    }

    @Test(arguments: [("-oProxyCommand=id", "root"), ("h.lan", "-oProxyCommand=id;"), ("h.lan x", "root"), ("", "root")])
    func aHostThatWouldBecomeAnSSHOptionIsRefused(_ address: String, _ user: String) throws {
        let data = try file { $0.hosts = [ManagedHost(name: "h", address: address, username: user)] }
        #expect(throws: ConfigTransfer.TransferError.self) { try ConfigTransfer.read(data) }
    }

    @Test func portsNamesAndNumbersAreChecked() throws {
        #expect(throws: ConfigTransfer.TransferError.self) {
            try ConfigTransfer.read(try file { $0.hosts = [ManagedHost(name: "h", address: "h.lan", port: 70_000)] })
        }
        let ok = try ConfigTransfer.read(try file {
            $0.hosts = [ManagedHost(name: "a\nb", address: "h.lan")]
            $0.certificates = [ManagedCertificate(name: "c\nid", domains: ["c.example.com"])]
            $0.settings.checkIntervalHours = .max
            $0.settings.renewDaysBeforeExpiry = -4
        }).inventory
        #expect(ok.hosts[0].name == "a b" && ok.certificates[0].name == "c id")
        #expect(ok.settings.checkIntervalHours == 168 && ok.settings.renewDaysBeforeExpiry == 1)
        #expect(ok.settings.problem == nil)
    }

    @Test(arguments: [0, UInt32.max]) func anAbsurdRoundCountIsRefusedAtOnce(_ rounds: UInt32) throws {
        var f = try ConfigTransfer.read(try ConfigTransfer.export(Inventory(), secrets: MemorySecretStore(), password: "password1"))
        f.secrets?.iterations = rounds
        let start = Date()
        #expect(throws: ConfigTransfer.TransferError.keyDerivationFailed) { try ConfigTransfer.decryptSecrets(f, password: "password1") }
        #expect(Date().timeIntervalSince(start) < 5)
    }

    @Test func sshEndsItsOptionsBeforeTheTarget() {
        #expect(SSHRunner().arguments(for: ManagedHost(name: "h", address: "h.lan"), remoteCommand: "true").suffix(3) == ["--", "root@h.lan", "true"])
    }

    @Test func settingsOutOfRangeAreReported() {
        var s = AppSettings()
        #expect(s.problem == nil)
        s.checkIntervalHours = .max
        #expect(s.problem != nil)
    }

    @Test @MainActor func savedDiscoveryOutputLosesItsPasswordsAndIsPrivate() throws {
        let dir = fm.temporaryDirectory.appendingPathComponent("ck-saved-\(UUID().uuidString)")
        defer { try? fm.removeItem(at: dir) }
        let old = dir.appendingPathComponent("last-discovery-nas.txt")
        try write("@@ENDPOINT containerApp|App|/x.pfx|||cert_format=pkcs12;pfx_password=hunter2;verify_port=1|\n@@END", old, mode: 0o644)
        _ = AppModel(fileURL: dir.appendingPathComponent("inventory.json"), secrets: MemorySecretStore())
        #expect(read(old)?.contains("hunter2") == false)
        #expect(read(old)?.contains("verify_port=1") == true)
        #expect(try fm.attributesOfItem(atPath: old.path)[.posixPermissions] as? Int == 0o600)
    }
}
