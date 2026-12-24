import Foundation
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif
import Testing
@testable import CertKeeperCore

/// Answers DNS-over-HTTPS lookups: `script` gets the resolver's host and how often it was asked before.
private actor FakeDNS {
    typealias Script = @Sendable (_ host: String, _ call: Int) throws -> [String]
    private var calls: [String: Int] = [:]
    private let script: Script
    init(_ script: @escaping Script) { self.script = script }

    func lookup(_ resolver: String) throws -> [String] {
        let host = URL(string: resolver)!.host!
        defer { calls[host, default: 0] += 1 }
        return try script(host, calls[host, default: 0])
    }
    func count(_ host: String) -> Int { calls[host, default: 0] }
}

/// Serves one canned DNS-over-HTTPS response per host.
private final class DoHStub: URLProtocol, @unchecked Sendable {
    static let routes: [String: (Int, String)] = [
        "found.test": (200, #"{"Status":0,"Answer":[{"type":5,"data":"alias."},{"type":16,"data":"\"abc\""}]}"#),
        "missing.test": (200, #"{"Status":3}"#),
        "refused.test": (403, #"{"Status":0}"#),
        "blockpage.test": (200, "<html>Blocked</html>"),
    ]
    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func startLoading() {
        let (status, body) = Self.routes[request.url!.host!]!
        client?.urlProtocol(self, didReceive: HTTPURLResponse(url: request.url!, statusCode: status, httpVersion: nil, headerFields: nil)!,
                            cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: Data(body.utf8))
        client?.urlProtocolDidFinishLoading(self)
    }
    override func stopLoading() {}
}

@Suite struct DNSPropagationTests {
    let cloudflare = "cloudflare-dns.com", google = "dns.google"
    let blocked = DNSPropagation.LookupError(message: "blocked")

    // The default timeout is far beyond any stall: on a small, busy machine a test can wait a minute for a thread.
    private func wait(_ dns: FakeDNS, timeout: Duration = .seconds(3600), blindWait: Duration = .milliseconds(50)) async throws -> DNSPropagation.Outcome {
        try await DNSPropagation.waitFor(
            name: "_acme-challenge.example.com", expected: ["a", "b"], timeout: timeout,
            timing: .init(poll: .milliseconds(5), attempts: 3, blindWait: blindWait)
        ) { try await dns.lookup($1) }
    }

    @Test func confirmedOnceEveryResolverShowsAllValues() async throws {
        let dns = FakeDNS { host, call in
            host == "dns.google" ? (call < 4 ? ["a"] : ["b", "a", "other"]) : ["a", "b"]
        }
        #expect(try await wait(dns) == .confirmed(unreachable: []))
        #expect(await dns.count(google) == 5)
    }

    @Test func bothBlockedFallsBackAfterTheFixedWait() async throws {
        let error = blocked
        let dns = FakeDNS { _, _ in throw error }
        let start = ContinuousClock.now
        #expect(try await wait(dns, blindWait: .milliseconds(300))
                == .unverified(unreachable: ["cloudflare-dns.com: blocked", "dns.google: blocked"]))
        #expect(ContinuousClock.now - start >= .milliseconds(300))
        #expect(await dns.count(cloudflare) == 3)
    }

    @Test func oneBlockedReliesOnTheOther() async throws {
        let error = blocked
        let dns = FakeDNS { host, _ in
            if host == "cloudflare-dns.com" { throw error }
            return ["a", "b"]
        }
        #expect(try await wait(dns) == .confirmed(unreachable: ["cloudflare-dns.com: blocked"]))
    }

    @Test func oneBlockedStillWaitsForTheRecordOnTheOther() async throws {
        let error = blocked
        let dns = FakeDNS { host, call in
            if host == "cloudflare-dns.com" { throw error }
            return call < 8 ? [] : ["a", "b"]
        }
        #expect(try await wait(dns) == .confirmed(unreachable: ["cloudflare-dns.com: blocked"]))
        #expect(await dns.count(google) == 9)
    }

    @Test func aBriefFailureIsRetried() async throws {
        let error = blocked
        let dns = FakeDNS { _, call in
            if call < 2 { throw error }
            return ["a", "b"]
        }
        #expect(try await wait(dns) == .confirmed(unreachable: []))
    }

    @Test func reachableResolversWithoutTheRecordTimeOut() async throws {
        let dns = FakeDNS { _, _ in ["a"] }
        let error = await #expect(throws: ACMEClient.ACMEError.self) { try await wait(dns, timeout: .milliseconds(60)) }
        #expect(error?.localizedDescription == "Timed out waiting for TXT record _acme-challenge.example.com to propagate")
    }

    @Test func aTimeoutNamesTheUnreachableResolver() async throws {
        let error = blocked
        let dns = FakeDNS { host, _ in
            if host == "cloudflare-dns.com" { throw error }
            return []
        }
        let thrown = await #expect(throws: ACMEClient.ACMEError.self) { try await wait(dns, timeout: .milliseconds(60)) }
        #expect(thrown?.localizedDescription.hasSuffix("to propagate (unreachable: cloudflare-dns.com: blocked)") == true)
    }

    @Test func aResolverThatAnsweredIsNotWrittenOff() async throws {
        let error = blocked
        let dns = FakeDNS { _, call in
            if call > 0 { throw error }
            return []
        }
        await #expect(throws: ACMEClient.ACMEError.self) { try await wait(dns, timeout: .milliseconds(100)) }
    }

    @Test func cancellationStopsTheWait() async throws {
        let error = blocked
        let dns = FakeDNS { _, _ in throw error }
        let task = Task { try await wait(dns, blindWait: .seconds(3600)) }
        try await Task.sleep(for: .milliseconds(100))
        task.cancel()
        await #expect(throws: CancellationError.self) { try await task.value }
    }

    @Test func onlyRealDNSAnswersCount() async throws {
        let config = URLSessionConfiguration.ephemeral
        config.protocolClasses = [DoHStub.self]
        let session = URLSession(configuration: config)
        func values(_ host: String) async throws -> [String] {
            try await DNSPropagation.txtValues(name: "example.com", resolver: "https://\(host)/q", session: session)
        }
        #expect(try await values("found.test") == ["abc"])
        #expect(try await values("missing.test") == [])
        await #expect(throws: DNSPropagation.LookupError.self) { try await values("refused.test") }
        await #expect(throws: DNSPropagation.LookupError.self) { try await values("blockpage.test") }
    }
}
