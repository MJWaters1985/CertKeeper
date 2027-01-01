import Foundation
import Testing
@testable import CertKeeperCore

@Suite @MainActor struct RotationSummaryTests {
    let model = AppModel(fileURL: FileManager.default.temporaryDirectory.appendingPathComponent("ck-\(UUID().uuidString).json"),
                         secrets: MemorySecretStore())
    let host = ManagedHost(name: "nas", address: "nas.lan")

    init() { model.addHost(host) }

    private func issued(_ name: String = "nas.example.com") throws -> ManagedCertificate {
        let (pem, _) = try selfSigned([name])
        var c = ManagedCertificate(name: name, domains: [name])
        c.leafPEM = pem
        c.current = try CertCrypto.summarize(pem: pem)
        return c
    }

    private func deploy(_ cert: ManagedCertificate, _ tweak: (inout Deployment) -> Void = { _ in }) {
        var d = Deployment(certificateID: cert.id, hostID: host.id, kind: .nginx)
        d.deployedSHA256 = cert.current?.sha256
        tweak(&d)
        model.addDeployment(d)
    }

    @Test func nothingToReport() throws {
        let cert = try issued()
        model.addCertificate(cert)
        deploy(cert)
        deploy(cert) { $0.enabled = false; $0.lastError = "old" }
        #expect(model.outstandingProblems() == [])
    }

    /// The terms aren't accepted here, so issuing fails without touching the network.
    @Test func aFailedIssuanceIsReported() async {
        model.addCertificate(ManagedCertificate(name: "new", domains: ["new.example.com"]))
        await model.runMaintenance()
        let last = model.inventory.log.first { $0.message == "Rotation pass finished" }
        #expect(last?.level == .warning)
        #expect(last?.detail == "1 certificate(s) couldn't be issued or renewed")
    }

    @Test func failedDeploymentsAreReportedOnce() throws {
        let cert = try issued()
        model.addCertificate(cert)
        deploy(cert) { $0.lastError = "Connection refused" }
        deploy(cert) { $0.lastError = "Connection refused"; $0.deployedSHA256 = nil }
        deploy(cert) { $0.deployedSHA256 = nil }
        #expect(model.outstandingProblems() == ["2 deployment(s) failed", "1 deployment(s) still out of date"])
    }

    @Test func manualCertificatesCountOnceInUse() {
        var cert = ManagedCertificate(name: "manual", domains: ["manual.example.com"])
        cert.autoRenew = false
        model.addCertificate(cert)
        #expect(model.outstandingProblems() == [])
        deploy(cert)
        #expect(model.outstandingProblems() == ["1 certificate(s) need issuing, with automatic renewal off"])
    }
}
