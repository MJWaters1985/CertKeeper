import Foundation
import Testing
@testable import CertKeeperCore

/// An ACME server whose certificate and finalize URLs answer with `replies` in turn, repeating the last.
private enum ACMEStub {
    nonisolated(unsafe) static var replies: [(Int, String)] = []
    nonisolated(unsafe) static var downloads = 0
    /// The order's status on each request, repeating the last.
    nonisolated(unsafe) static var orderStatuses: [String] = []
    nonisolated(unsafe) static var orderReads = 0

    static let send: OutboundHTTP.Send = { request in
        var (status, body) = (200, "")
        switch request.url.path {
        case "/directory":
            body = #"{"newNonce":"https://acme.test/nonce","newAccount":"https://acme.test/account","newOrder":"https://acme.test/order"}"#
        case "/order/1":
            let s = orderStatuses[min(orderReads, orderStatuses.count - 1)]
            orderReads += 1
            body = #"{"status":"\#(s)","authorizations":[],"finalize":"https://acme.test/finalize"}"#
        case "/cert", "/finalize":
            (status, body) = replies[min(downloads, replies.count - 1)]
            downloads += 1
        default: break
        }
        return .init(status: status, headers: ["Replay-Nonce": "n"], body: Data(body.utf8))
    }
}

@Suite(.serialized) struct IssuanceRetryTests {
    let notFound = (404, #"{"type":"urn:ietf:params:acme:error:malformed","detail":"Certificate not found","status":404}"#)

    private func client(_ replies: [(Int, String)]) throws -> ACMEClient {
        ACMEStub.replies = replies
        ACMEStub.downloads = 0
        ACMEStub.orderReads = 0
        return try ACMEClient(directoryURL: URL(string: "https://acme.test/directory")!, accountKeyPEM: ACMEClient.newAccountKeyPEM(),
                                  accountURL: URL(string: "https://acme.test/account/1")!, send: ACMEStub.send)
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
