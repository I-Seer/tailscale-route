import Foundation
import Testing
@testable import TailscaleRouteCore

private final class BatchDig: CommandRunning, @unchecked Sendable {
    private let lock = NSLock()
    private var active = 0
    private var peak = 0
    private var queries: [[String]] = []
    private let reply: @Sendable (String, String, String) -> (Int32, String)

    init(_ reply: @escaping @Sendable (String, String, String) -> (Int32, String)) { self.reply = reply }

    var stats: (peak: Int, queries: [[String]]) { lock.withLock { (peak, queries) } }

    func run(_ executable: String, arguments: [String]) -> CommandResult {
        let parts = Array(arguments.suffix(3))
        lock.withLock {
            queries.append(parts)
            active += 1
            peak = max(peak, active)
        }
        defer { lock.withLock { active -= 1 } }
        let (code, text) = reply(parts[0], parts[1], parts[2])
        return CommandResult(executable: executable, arguments: arguments, stdout: text, stderr: "", exitCode: code)
    }
}

private func digFixture(_ body: String = "", code: String = "NOERROR") -> String {
    ";; ->>HEADER<<- opcode: QUERY, status: \(code), id: 42\n;; ANSWER SECTION:\n" + body
}

private func batchPaths() -> TailscaleRoutePaths {
    TailscaleRoutePaths(root: FileManager.default.temporaryDirectory.appendingPathComponent("dns-batch-\(UUID())"))
}

@Test func directDNSBatchBoundsWorkersAndTriesEveryUpstreamAfterTimeouts() {
    let paths = batchPaths()
    defer { try? FileManager.default.removeItem(at: paths.root) }
    let roots = (1...5).map { "site\($0).example" }
    let runner = BatchDig { server, name, type in
        Thread.sleep(forTimeInterval: 0.025)
        guard server != "@192.0.2.1", name == "www.site5.example" else { return (9, "") }
        let ip = type == "A" ? "203.0.113.7" : "2001:db8::7"
        return (0, digFixture("\(name). 60 IN \(type) \(ip)\n"))
    }
    let resolver = DirectDNSDomainResolver(runner: runner, servers: ["192.0.2.1", "192.0.2.2"])
    let response = TargetListBuilder(paths: paths, resolver: resolver).resolveConfiguredDomains(roots + ["*.site1.example"])
    let stats = runner.stats
    #expect(stats.peak > 1 && stats.peak <= DirectDNSDomainResolver.maximumConcurrentQueries)
    #expect(stats.queries.count == 40 && Set(stats.queries).count == 40)
    #expect(response.entries.count == 10)
    #expect(response.hosts.map(\.domain) == ["www.site5.example"])
    #expect(response.ipv4 == ["203.0.113.7"] && response.ipv6 == ["2001:db8::7"])
}

@Test func directDNSBatchJoinsOnlyRelatedRecordsAndKeepsLastGoodOnResolverErrors() {
    let paths = batchPaths()
    defer { try? FileManager.default.removeItem(at: paths.root) }
    func resolve(_ runner: BatchDig) -> DomainResolutionResult {
        let resolver = DirectDNSDomainResolver(runner: runner, servers: ["192.0.2.1", "192.0.2.2"])
        return TargetListBuilder(paths: paths, resolver: resolver).resolveConfiguredDomains(["*.site.example"])
    }
    let first = resolve(BatchDig { server, name, type in
        let suffix = server == "@192.0.2.1" ? "1" : "2"
        let ip = type == "A" ? "203.0.113.\(suffix)" : "2001:db8::\(suffix)"
        return (0, digFixture("""
            \(name). 60 IN CNAME edge.example.
            edge.example. 60 IN \(type) \(ip)
            unrelated.example. 60 IN A 203.0.113.88
            """))
    })
    #expect(first.ipv4 == ["203.0.113.1", "203.0.113.2"])
    #expect(first.ipv6 == ["2001:db8::1", "2001:db8::2"])
    #expect(first.configuredDomains == ["site.example", "www.site.example"])
    let failed = resolve(BatchDig { server, _, type in
        if type == "AAAA" { return (0, digFixture()) }
        return (0, digFixture(code: server == "@192.0.2.1" ? "REFUSED" : "SERVFAIL"))
    })
    #expect(failed.entries.allSatisfy { $0.ipv4Status == .lastKnownGood && $0.ipv6Status == .confirmedEmpty })
    #expect(failed.ipv4 == first.ipv4 && failed.ipv6.isEmpty)
    let deleted = resolve(BatchDig { _, _, _ in (0, digFixture(code: "NXDOMAIN")) })
    #expect(deleted.entries.allSatisfy { $0.ipv4Status == .confirmedEmpty && $0.ipv6Status == .confirmedEmpty })
}

@Test func directDNSCancellationPreservesPriorCacheAndDesiredFiles() throws {
    let paths = batchPaths()
    defer { try? FileManager.default.removeItem(at: paths.root) }
    let config = TailscaleRouteConfiguration(domainNames: (0..<16).map { "site\($0).example" })
    let first = BatchDig { _, name, type in
        (0, digFixture(type == "A" ? "\(name). 60 IN A 203.0.113.1\n" : ""))
    }
    _ = try TargetListBuilder(paths: paths, resolver: DirectDNSDomainResolver(runner: first)).build(configuration: config)
    let files = [paths.domainAnswers, paths.desiredCIDRs, paths.desiredMetadata]
    let original = try files.map { try Data(contentsOf: $0) }
    let stopped = BatchDig { _, _, _ in (125, "") }
    let builder = TargetListBuilder(paths: paths, resolver: DirectDNSDomainResolver(runner: stopped))
    #expect(throws: CancellationError.self) { try builder.build(configuration: config) }
    #expect(stopped.stats.queries.count <= DirectDNSDomainResolver.maximumConcurrentQueries)
    let afterwards = try files.map { try Data(contentsOf: $0) }
    #expect(afterwards == original)
}
