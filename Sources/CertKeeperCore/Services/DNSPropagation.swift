import Foundation
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif

/// Checks public DNS (via DNS-over-HTTPS) for a TXT value.
///
/// Plain DNS isn't an alternative: networks that block DNS-over-HTTPS often redirect port 53 as well, to a
/// resolver with a local view of the zone that never shows the public record.
public enum DNSPropagation {
    struct DoHResponse: Decodable {
        struct Answer: Decodable { let type: Int; let data: String }
        let Status: Int
        let Answer: [Answer]?
    }

    struct LookupError: LocalizedError {
        let message: String
        var errorDescription: String? { message }
    }

    public enum Outcome: Equatable, Sendable {
        /// Every resolver that can be reached shows the record. `unreachable` describes the others.
        case confirmed(unreachable: [String])
        /// No resolver could be reached, so only the fixed wait has passed.
        case unverified(unreachable: [String])
    }

    struct Timing: Sendable {
        var poll: Duration = .seconds(5)
        /// Failed lookups in a row before a resolver that has never answered counts as unreachable.
        var attempts = 3
        /// How long the record gets to appear when no resolver can confirm it.
        var blindWait: Duration = .seconds(60)
    }

    typealias Lookup = @Sendable (_ name: String, _ resolver: String) async throws -> [String]

    static let resolvers = [
        "https://cloudflare-dns.com/dns-query",
        "https://dns.google/resolve",
    ]

    /// The TXT values a resolver returns (none if the record doesn't exist).
    /// Throws when the resolver can't be reached or something else answers in its place.
    static func txtValues(name: String, resolver: String, session: URLSession = .shared) async throws -> [String] {
        var comps = URLComponents(string: resolver)!
        comps.queryItems = [.init(name: "name", value: name), .init(name: "type", value: "TXT")]
        var req = URLRequest(url: comps.url!)
        req.setValue("application/dns-json", forHTTPHeaderField: "Accept")
        req.cachePolicy = .reloadIgnoringLocalCacheData
        req.timeoutInterval = 10
        let (data, response) = try await session.data(for: req)
        if let http = response as? HTTPURLResponse, http.statusCode != 200 {
            throw LookupError(message: "HTTP \(http.statusCode)")
        }
        guard let resp = try? JSONDecoder().decode(DoHResponse.self, from: data) else {
            throw LookupError(message: "the reply isn't a DNS answer")
        }
        return (resp.Answer ?? []).filter { $0.type == 16 }.map {
            $0.data.replacingOccurrences(of: "\"", with: "")
        }
    }

    /// Waits until every reachable resolver returns all `expected` values for `name`.
    ///
    /// Throws if a resolver answers but doesn't show the values within `timeout`. If no resolver ever
    /// answers, returns `.unverified` once `blindWait` has passed: the CA does the check that counts.
    public static func waitFor(name: String, expected: Set<String>, timeout: TimeInterval) async throws -> Outcome {
        try await waitFor(name: name, expected: expected, timeout: .seconds(timeout), timing: Timing()) {
            try await txtValues(name: $0, resolver: $1)
        }
    }

    static func waitFor(name: String, expected: Set<String>, timeout: Duration, timing: Timing,
                        lookup: @escaping Lookup) async throws -> Outcome {
        struct State { var answered = false; var failures = 0; var error = ""; var shows = false }
        let clock = ContinuousClock()
        let start = clock.now
        var states = [State](repeating: State(), count: resolvers.count)

        func describe(_ i: Int) -> String {
            "\(URL(string: resolvers[i])?.host ?? resolvers[i]): \(states[i].error)"
        }

        while true {
            let results = await withTaskGroup(of: (Int, Result<[String], Error>).self) { group in
                for (i, resolver) in resolvers.enumerated() {
                    group.addTask {
                        do { return (i, .success(try await lookup(name, resolver))) }
                        catch { return (i, .failure(error)) }
                    }
                }
                return await group.reduce(into: []) { $0.append($1) }
            }
            try Task.checkCancellation()

            for (i, result) in results {
                switch result {
                case .success(let values):
                    states[i] = State(answered: true, shows: expected.isSubset(of: values))
                case .failure(let error):
                    states[i].failures += 1
                    states[i].error = error.localizedDescription
                    states[i].shows = false
                }
            }

            let expired = clock.now - start >= timeout
            let unreachable = states.indices.filter {
                !states[$0].answered && (expired || states[$0].failures >= timing.attempts)
            }
            if unreachable.count == states.count {
                let remaining = timing.blindWait - (clock.now - start)
                if remaining > .zero { try await Task.sleep(for: remaining) }
                return .unverified(unreachable: unreachable.map(describe))
            }
            if states.indices.allSatisfy({ states[$0].shows || unreachable.contains($0) }) {
                return .confirmed(unreachable: unreachable.map(describe))
            }
            if expired {
                let failing = states.indices.filter { !states[$0].error.isEmpty }.map(describe)
                throw ACMEClient.ACMEError.timeout("TXT record \(name) to propagate"
                    + (failing.isEmpty ? "" : " (unreachable: \(failing.joined(separator: "; ")))"))
            }
            try await Task.sleep(for: timing.poll)
        }
    }
}
