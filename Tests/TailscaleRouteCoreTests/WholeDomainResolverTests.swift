import Foundation
import Testing
@testable import TailscaleRouteCore

private func resolverTestDirectory() -> URL {
    FileManager.default.temporaryDirectory
        .appendingPathComponent("tailscale-route-resolver-\(UUID().uuidString)", isDirectory: true)
}

private final class RecordingDomainResolver: DomainResolving, @unchecked Sendable {
    private let lock = NSLock()
    private var queried: [String] = []

    var domains: [String] {
        lock.lock(); defer { lock.unlock() }
        return queried.sorted()
    }

    func resolveIPv4(_ domain: String) -> [String]? {
        lock.lock(); queried.append(domain); lock.unlock()
        return ["203.0.113.10"]
    }

    func resolveIPv6(_ domain: String) -> [String]? { [] }
}

@Test
func wholeDomainRuleParsesWildcardEntries() {
    #expect(WholeDomainRule.isWildcard("*.site.example"))
    #expect(WholeDomainRule.isWildcard(" *.Site.Example. "))
    #expect(!WholeDomainRule.isWildcard("site.example"))
    #expect(WholeDomainRule.rootDomain(of: "*.site.example") == "site.example")
    #expect(WholeDomainRule.rootDomain(of: "*.www.site.example") == "site.example")
    #expect(WholeDomainRule.rootDomain(of: "WWW.site.example.") == "site.example")
    #expect(WholeDomainRule.wildcardRoots(in: [
        "*.site.example", "example.cn", "*.SITE.example", "*.tailscale.com", "*.alpha.example"
    ]) == ["alpha.example", "site.example"])
}

@Test
func wildcardEntryStillResolvesRootAndWWW() {
    let root = resolverTestDirectory()
    defer { try? FileManager.default.removeItem(at: root) }
    let resolver = RecordingDomainResolver()
    let builder = TargetListBuilder(paths: TailscaleRoutePaths(root: root), resolver: resolver)

    let result = builder.resolveConfiguredDomains(["*.site.example"])

    #expect(Set(resolver.domains) == ["site.example", "www.site.example"])
    #expect(Set(result.hosts.map(\.domain)) == ["site.example", "www.site.example"])
}

@Test
func wholeDomainResolverWritesUpdatesAndRemovesOnlyMarkedFiles() throws {
    let directory = resolverTestDirectory()
    defer { try? FileManager.default.removeItem(at: directory) }
    try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
    let userFile = directory.appendingPathComponent("corp.example")
    try "nameserver 10.0.0.53\n".write(to: userFile, atomically: true, encoding: .utf8)

    let first = WholeDomainResolverManager.apply(
        domains: ["site.example", "corp.example"],
        servers: ["114.114.114.114", "223.6.6.6"],
        directory: directory.path
    )
    #expect(first.activeDomains == ["site.example"])
    #expect(first.warnings.count == 1)
    #expect(first.warnings.first?.contains("不是本 App 创建的") == true)
    let written = try String(contentsOf: directory.appendingPathComponent("site.example"), encoding: .utf8)
    #expect(written == """
    \(WholeDomainResolverManager.marker)
    nameserver 114.114.114.114
    nameserver 223.6.6.6

    """)
    #expect(try String(contentsOf: userFile, encoding: .utf8) == "nameserver 10.0.0.53\n")

    // Server change rewrites the marked file.
    _ = WholeDomainResolverManager.apply(
        domains: ["site.example"],
        servers: ["223.5.5.5"],
        directory: directory.path
    )
    #expect(try String(contentsOf: directory.appendingPathComponent("site.example"), encoding: .utf8)
        == WholeDomainResolverManager.fileContents(servers: ["223.5.5.5"]))

    // Removing the entry deletes our file but never the user's.
    let cleared = WholeDomainResolverManager.apply(domains: [], servers: [], directory: directory.path)
    #expect(cleared.warnings.isEmpty)
    #expect(!FileManager.default.fileExists(atPath: directory.appendingPathComponent("site.example").path))
    #expect(FileManager.default.fileExists(atPath: userFile.path))
}

@Test
func wholeDomainResolverRejectsUnsafeNames() throws {
    let directory = resolverTestDirectory()
    defer { try? FileManager.default.removeItem(at: directory) }

    let result = WholeDomainResolverManager.apply(
        domains: ["../hosts", "ok.cn"],
        servers: ["114.114.114.114"],
        directory: directory.path
    )
    #expect(result.activeDomains == ["ok.cn"])
    #expect(!FileManager.default.fileExists(atPath: directory.deletingLastPathComponent().appendingPathComponent("hosts").path))
}

private struct FakeDigRunner: CommandRunning {
    /// Query name → `dig +short` stdout; nil entries fail like a timeout.
    let answers: [String: String]
    let reachable: Bool

    func run(_ executable: String, arguments: [String]) -> CommandResult {
        let name = arguments.count >= 2 ? arguments[arguments.count - 2] : ""
        guard reachable else {
            return CommandResult(executable: executable, arguments: arguments, stdout: "", stderr: "timed out", exitCode: 9)
        }
        return CommandResult(executable: executable, arguments: arguments, stdout: answers[name] ?? "", stderr: "", exitCode: 0)
    }
}

@Test
func cnameZoneHelpersParseChainsAndZones() {
    let output = """
    fund.site.example.cdn.edge-b.example.
    node.sched.edge-c.example.
    203.0.113.70
    """
    #expect(CNAMEZoneDiscoverer.cnameTargets(in: output) == [
        "fund.site.example.cdn.edge-b.example", "node.sched.edge-c.example"
    ])
    #expect(CNAMEZoneDiscoverer.registrableZone(of: "quote.site.example.eo.edge-a.example") == "edge-a.example")
    #expect(CNAMEZoneDiscoverer.registrableZone(of: "a.b.example.com.cn") == "example.com.cn")
    #expect(CNAMEZoneDiscoverer.registrableZone(of: "com.cn") == nil)
    #expect(CNAMEZoneDiscoverer.registrableZone(of: "0.0.0.1") == nil)
    #expect(!CNAMEZoneDiscoverer.shouldFollow("site.example", root: "site.example"))
    #expect(!CNAMEZoneDiscoverer.shouldFollow("ts.net", root: "site.example"))
    #expect(CNAMEZoneDiscoverer.shouldFollow("edge-a.example", root: "site.example"))
}

@Test
func cnameZoneDiscovererCollectsTargetZonesAcrossProbes() {
    let runner = FakeDigRunner(answers: [
        "site.example": "198.51.100.42\n",
        "quote.site.example": "quote.site.example.eo.edge-a.example.\n203.0.113.71\n",
        "fund.site.example": "fund.site.example.cdn.edge-b.example.\nnode.sched.edge-c.example.\n203.0.113.70\n",
        "push2.site.example": "push2ipv6.edge-d.example.\n203.0.113.72\n",
        "www.site.example": "www.site.example.internal.site.example.\n1.2.3.4\n"
    ], reachable: true)

    let result = CNAMEZoneDiscoverer(runner: runner, servers: ["114.114.114.114"]).discover(roots: ["site.example"])

    #expect(result == ["site.example": ["edge-a.example", "edge-b.example", "edge-c.example", "edge-d.example"]])
}

@Test
func cnameZoneDiscovererOmitsUnreachableRoots() {
    let runner = FakeDigRunner(answers: [:], reachable: false)
    let result = CNAMEZoneDiscoverer(runner: runner, servers: ["114.114.114.114"]).discover(roots: ["site.example"])
    #expect(result.isEmpty)
}
