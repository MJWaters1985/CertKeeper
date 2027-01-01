import AsyncHTTPClient
import Foundation
import NIOCore
import NIOPosix
import Testing
@testable import CertKeeperCore

@Suite struct OutboundHTTPTests {
    /// Keeps the TLS ClientHello of an HTTP client, then hangs up. The Discover tests run elsewhere in this
    /// suite probe every listening port with `openssl s_client`, which doesn't announce HTTP (ALPN).
    private final class HelloCatcher: ChannelInboundHandler, @unchecked Sendable {
        typealias InboundIn = ByteBuffer
        let hello: NIOTransport.Completion
        private var bytes = Data()
        init(_ hello: NIOTransport.Completion) { self.hello = hello }

        func channelRead(context: ChannelHandlerContext, data: NIOAny) {
            bytes.append(contentsOf: unwrapInboundIn(data).readableBytesView)
            guard bytes.count >= 5, bytes.count >= 5 + Int(bytes[3]) << 8 + Int(bytes[4]) else { return }
            if bytes.range(of: Data("http/1.1".utf8)) != nil { hello.succeed(bytes) }
            context.close(promise: nil)
        }
    }

    /// The key exchange groups a ClientHello record sends key shares for.
    private func keyShares(_ record: Data) throws -> [Int] {
        let b = [UInt8](record)
        func u16(_ i: Int) -> Int { Int(b[i]) << 8 | Int(b[i + 1]) }
        var p = 5 + 4 + 2 + 32          // record and handshake headers, version, random
        p += 1 + Int(b[p])              // session ID
        p += 2 + u16(p)                 // cipher suites
        p += 1 + Int(b[p])              // compression
        let end = p + 2 + u16(p)
        p += 2
        while p < end {
            let (type, length) = (u16(p), u16(p + 2))
            if type == 51 {
                var groups: [Int] = [], q = p + 6
                while q < p + 4 + length { groups.append(u16(q)); q += 4 + u16(q + 2) }
                return groups
            }
            p += 4 + length
        }
        return []
    }

    @Test func offersPostQuantumKeyExchange() async throws {
        let hello = NIOTransport.Completion(MultiThreadedEventLoopGroup.singleton.next().makePromise(of: Data.self))
        let server = try await ServerBootstrap(group: MultiThreadedEventLoopGroup.singleton)
            .childChannelInitializer { channel in
                channel.eventLoop.makeCompletedFuture { try channel.pipeline.syncOperations.addHandler(HelloCatcher(hello)) }
            }
            .bind(host: "127.0.0.1", port: 0).get()
        let url = URL(string: "https://localhost:\(server.localAddress!.port!)/")!
        await #expect(throws: OutboundHTTP.ConnectionError.self) {
            try await OutboundHTTP.send(.init("GET", url))
        }
        hello.fail(DeployError("No ClientHello arrived"))
        #expect(try keyShares(try await hello.future.get()).contains(0x11EC), "X25519MLKEM768")
        try await server.close()
    }

    @Test func connectionErrorsNameTheHostAndReason() async throws {
        // A port that was just free: nothing listens there.
        let server = try await ServerBootstrap(group: MultiThreadedEventLoopGroup.singleton).bind(host: "127.0.0.1", port: 0).get()
        let port = server.localAddress!.port!
        try await server.close()
        let error = await #expect(throws: OutboundHTTP.ConnectionError.self) {
            try await OutboundHTTP.send(.init("GET", URL(string: "https://127.0.0.1:\(port)/")!))
        }
        #expect(error?.localizedDescription == "Couldn't reach 127.0.0.1: connection refused")
    }

    @Test func anUnknownNameIsReported() async throws {
        let error = await #expect(throws: OutboundHTTP.ConnectionError.self) {
            try await OutboundHTTP.send(.init("GET", URL(string: "https://nothing.invalid/")!))
        }
        #expect(error?.localizedDescription == "Couldn't reach nothing.invalid: the name doesn't resolve")
    }

    @Test func headersIgnoreCase() {
        let response = OutboundHTTP.Response(status: 200, headers: ["Replay-Nonce": "n"])
        #expect(response.header("replay-nonce") == "n")
        #expect(response.header("REPLAY-NONCE") == "n")
        #expect(response.header("Location") == nil)
    }

    @Test func proxyComesFromTheEnvironment() {
        func proxy(_ env: [String: String]) -> HTTPClient.Configuration.Proxy? { OutboundHTTP.proxy(environment: env) }
        #expect(proxy([:]) == nil)
        #expect(proxy(["HTTPS_PROXY": " "]) == nil)
        #expect(proxy(["HTTPS_PROXY": "http://proxy.lan:3128"]) == .server(host: "proxy.lan", port: 3128))
        #expect(proxy(["https_proxy": "proxy.lan:3128", "ALL_PROXY": "http://other:1"]) == .server(host: "proxy.lan", port: 3128))
        #expect(proxy(["ALL_PROXY": "socks5h://proxy.lan"]) == .socksServer(host: "proxy.lan", port: 1080))
        #expect(proxy(["HTTPS_PROXY": "http://u:p@proxy.lan:3128"])
                == .server(host: "proxy.lan", port: 3128, authorization: .basic(username: "u", password: "p")))
    }
}
