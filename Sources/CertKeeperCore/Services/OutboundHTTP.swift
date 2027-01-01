import AsyncHTTPClient
import Foundation
import NIOCore
import NIOPosix
import NIOSSL

/// HTTPS requests to public services: Cloudflare, the ACME server and the DNS-over-HTTPS resolvers.
///
/// They go over SwiftNIO and BoringSSL like the rest of CertKeeper's TLS, which offers the hybrid
/// post-quantum key exchange X25519MLKEM768 by default. URLSession's TLS on Linux doesn't.
public enum OutboundHTTP {
    public struct Request: Sendable {
        public var method: String
        public var url: URL
        public var headers: [String: String]
        public var body: Data?
        public var timeout: Duration

        public init(_ method: String, _ url: URL, headers: [String: String] = [:], body: Data? = nil, timeout: Duration = .seconds(60)) {
            self.method = method
            self.url = url
            self.headers = headers
            self.body = body
            self.timeout = timeout
        }
    }

    public struct Response: Sendable {
        public var status: Int
        /// Names in lower case.
        private let headers: [String: String]
        public var body: Data

        public init(status: Int, headers: [String: String] = [:], body: Data = Data()) {
            self.status = status
            self.headers = Dictionary(headers.map { ($0.key.lowercased(), $0.value) }, uniquingKeysWith: { first, _ in first })
            self.body = body
        }

        public func header(_ name: String) -> String? { headers[name.lowercased()] }
    }

    /// The request never got a response.
    public struct ConnectionError: LocalizedError {
        public let host: String
        public let reason: String
        public var errorDescription: String? { "Couldn't reach \(host): \(reason)" }
    }

    public typealias Send = @Sendable (Request) async throws -> Response

    /// Lives as long as the process, so it's never shut down.
    private static let client = HTTPClient(eventLoopGroup: MultiThreadedEventLoopGroup.singleton,
                                           configuration: configuration(environment: ProcessInfo.processInfo.environment))

    public static let send: Send = { try await send($0, with: client) }

    static func configuration(environment: [String: String]) -> HTTPClient.Configuration {
        var config = HTTPClient.Configuration(tlsConfiguration: .makeClientConfiguration())
        // These APIs don't redirect, and a redirect must never carry a token elsewhere.
        config.redirectConfiguration = .disallow
        config.timeout.connect = .seconds(10)
        // Shorter than servers keep idle connections, so a request rarely meets one that's closing.
        config.connectionPool.idleTimeout = .seconds(15)
        // Otherwise a refused connection is retried until the timeout and then reported as one.
        config.connectionPool.retryConnectionEstablishment = false
        config.httpVersion = .http1Only
        config.proxy = proxy(environment: environment)
        return config
    }

    /// The proxy named by HTTPS_PROXY or ALL_PROXY, as libcurl (behind URLSession) reads them.
    static func proxy(environment: [String: String]) -> HTTPClient.Configuration.Proxy? {
        guard var text = ["https_proxy", "HTTPS_PROXY", "all_proxy", "ALL_PROXY"].lazy
            .compactMap({ environment[$0]?.trimmingCharacters(in: .whitespaces) }).first(where: { !$0.isEmpty }) else { return nil }
        if !text.contains("://") { text = "http://" + text }
        guard let url = URLComponents(string: text), let host = url.host, !host.isEmpty else { return nil }
        if url.scheme?.lowercased().hasPrefix("socks") == true { return .socksServer(host: host, port: url.port ?? 1080) }
        let login = url.user.map { HTTPClient.Authorization.basic(username: $0, password: url.password ?? "") }
        return .server(host: host, port: url.port ?? 1080, authorization: login)
    }

    static func send(_ request: Request, with client: HTTPClient) async throws -> Response {
        var outgoing = HTTPClientRequest(url: request.url.absoluteString)
        outgoing.method = .init(rawValue: request.method)
        // RFC 8555 requires ACME clients to send a User-Agent.
        outgoing.headers.add(name: "User-Agent", value: "CertKeeper")
        for (name, value) in request.headers { outgoing.headers.add(name: name, value: value) }
        if let body = request.body { outgoing.body = .bytes(ByteBuffer(bytes: body)) }
        let host = request.url.host ?? request.url.absoluteString
        do {
            let response = try await client.execute(outgoing, timeout: .nanoseconds(Int64(request.timeout / .nanoseconds(1))))
            let body = try await response.body.collect(upTo: 8 << 20)
            return Response(status: Int(response.status.code),
                            headers: Dictionary(response.headers.map { ($0.name.lowercased(), $0.value) }, uniquingKeysWith: { first, _ in first }),
                            body: Data(body.readableBytesView))
        } catch {
            try Task.checkCancellation()
            throw ConnectionError(host: host, reason: describe(error))
        }
    }

    /// Plain words for the usual failures; these types' own `localizedDescription` says nothing on Linux.
    static func describe(_ error: Error) -> String {
        switch error {
        case let e as HTTPClientError where e == .connectTimeout: return "the connection timed out"
        case let e as HTTPClientError where e == .deadlineExceeded || e == .readTimeout: return "no answer in time"
        case let e as HTTPClientError where e == .remoteConnectionClosed: return "the server closed the connection"
        case let e as NIOConnectionError:
            return e.connectionErrors.first.map { describe($0.error) } ?? "the name doesn't resolve"
        case let e as IOError where e.errnoCode == ECONNREFUSED: return "connection refused"
        case let e as ChannelError:
            if case .connectTimeout = e { return "the connection timed out" }
            return "\(e)"
        case let e as NIOSSLError: return "TLS failed (\(e))"
        default: return "\(error)"
        }
    }
}
