import Foundation
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif
import Testing
@testable import CertKeeperCore

/// An ACME server whose certificate and finalize URLs answer with `replies` in turn, repeating the last.
private final class ACMEStub: URLProtocol, @unchecked Sendable {
    nonisolated(unsafe) static var replies: [(Int, String)] = []
    nonisolated(unsafe) static var downloads = 0
    /// The order's status on each request, repeating the last.
    nonisolated(unsafe) static var orderStatuses: [String] = []
    nonisolated(unsafe) static var orderReads = 0

    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func startLoading() {
        var (status, body) = (200, "")
        switch request.url!.path {
        case "/directory":
            body = #"{"newNonce":"https://acme.test/nonce","newAccount":"https://acme.test/account","newOrder":"https://acme.test/order"}"#
        case "/order/1":
            let s = Self.orderStatuses[min(Self.orderReads, Self.orderStatuses.count - 1)]
            Self.orderReads += 1
            body = #"{"status":"\#(s)","authorizations":[],"finalize":"https://acme.test/finalize"}"#
        case "/cert", "/finalize":
            (status, body) = Self.replies[min(Self.downloads, Self.replies.count - 1)]
            Self.downloads += 1
        default: break
        }
        client?.urlProtocol(self, didReceive: HTTPURLResponse(url: request.url!, statusCode: status, httpVersion: nil, headerFields: ["Replay-Nonce": "n"])!,
                            cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: Data(body.utf8))
        client?.urlProtocolDidFinishLoading(self)
    }
    override func stopLoading() {}
}

@Suite(.serialized) struct IssuanceRetryTests {
    let notFound = (404, #"{"type":"urn:ietf:params:acme:error:malformed","detail":"Certificate not found","status":404}"#)

    private func client(_ replies: [(Int, String)]) throws -> ACMEClient {
        ACMEStub.replies = replies
        ACMEStub.downloads = 0
        ACMEStub.orderReads = 0
        let config = URLSessionConfiguration.ephemeral
        config.protocolClasses = [ACMEStub.self]
        return try ACMEClient(directoryURL: URL(string: "https://acme.test/directory")!, accountKeyPEM: ACMEClient.newAccountKeyPEM(),
                                  accountURL: URL(string: "https://acme.test/account/1")!, session: URLSession(configuration: config))
    }

    private func download(_ replies: [(Int, String)]) async throws -> String {
        try await client(replies).downloadCertificate(URL(string: "https://acme.test/cert")!, attempts: 4, retryDelay: .milliseconds(5))
    }

    @Test func retriesUntilTheCertificateIsAvailable() async throws {
        #expect(try await download([notFound, notFound, (200, "PEM")]) == "PEM")
        #expect(ACMEStub.downloads == 3)
    }

    @Test func givesUpWithTheServersError() async throws {
        let error = await #expect(throws: ACMEClient.Problem.self) { try await download([notFound]) }
        #expect(error?.localizedDescription == "ACME: Certificate not found")
        #expect(ACMEStub.downloads == 4)
    }

    @Test func otherErrorsAreNotRetried() async throws {
        let limited = (429, #"{"type":"urn:ietf:params:acme:error:rateLimited","detail":"Too many requests"}"#)
        await #expect(throws: ACMEClient.Problem.self) { try await download([limited]) }
        #expect(ACMEStub.downloads == 1)
    }

    // MARK: Finalizing

    let unknownAuthz = (403, #"{"type":"urn:ietf:params:acme:error:unauthorized","detail":"authorizations for these identifiers not found"}"#)

    private func finalize(_ replies: [(Int, String)], orderStatuses: [String]) async throws -> String {
        let acme = try client(replies)
        ACMEStub.orderStatuses = orderStatuses
        let url = URL(string: "https://acme.test/order/1")!
        let order = ACMEClient.Order(status: "ready", authorizations: [], finalize: URL(string: "https://acme.test/finalize")!)
        return try await acme.finalize(order: order, orderURL: url, csrDER: Data([1]), attempts: 4, retryDelay: .milliseconds(5)).status
    }

    @Test func finalizeIsRetriedWhileTheOrderIsReady() async throws {
        #expect(try await finalize([unknownAuthz, unknownAuthz, (200, "{}")], orderStatuses: ["ready", "ready", "valid"]) == "valid")
        #expect(ACMEStub.downloads == 3)
    }

    @Test func finalizeIsNotRepeatedOnceAccepted() async throws {
        #expect(try await finalize([unknownAuthz], orderStatuses: ["valid"]) == "valid")
        #expect(ACMEStub.downloads == 1)
    }

    @Test func finalizeStopsWhenTheOrderIsInvalidOrTheErrorPersists() async throws {
        await #expect(throws: ACMEClient.Problem.self) { try await finalize([unknownAuthz], orderStatuses: ["invalid"]) }
        #expect(ACMEStub.downloads == 1)
        await #expect(throws: ACMEClient.Problem.self) { try await finalize([unknownAuthz], orderStatuses: ["ready"]) }
        #expect(ACMEStub.downloads == 4)
    }

    @Test func aRejectedCSRIsNotRetried() async throws {
        let bad = (400, #"{"type":"urn:ietf:params:acme:error:badCSR","detail":"bad CSR"}"#)
        await #expect(throws: ACMEClient.Problem.self) { try await finalize([bad], orderStatuses: ["ready"]) }
        #expect(ACMEStub.downloads == 1)
    }
}
