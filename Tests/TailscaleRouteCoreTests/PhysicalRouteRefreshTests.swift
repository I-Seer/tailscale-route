import Foundation
import Testing
@testable import TailscaleRouteCore

private let dhcpGateway = "192.168.1.1"

private func sourceFingerprint(_ address: String? = "192.168.1.20", gateway: String? = dhcpGateway,
                               interface: String? = "en0", tunnel: String? = "utun2",
                               node: String? = "node", endpoint: String? = "203.0.113.11") -> NetworkFingerprint {
    NetworkFingerprint(gateway: gateway, physicalIPv4: address, physicalInterface: interface,
                       tailscaleInterface: tunnel, defaultRouteSignature: tunnel,
                       tailscaleExitNode: node, tailscaleExitNodeEndpoint: endpoint)
}

private func hostSpec(_ last: Int, interface: String = "en0") -> RouteSpec {
    RouteSpec(cidr: "203.0.113.\(last)/32", gateway: dhcpGateway, interfaceName: interface)
}

private func tableEntry(_ spec: RouteSpec, flags: String = "UGHS") -> RouteEntry {
    RouteEntry(destination: spec.cidr, gateway: spec.gateway, flags: flags, interfaceName: spec.interfaceName, rawLine: "")
}

private struct LocalRelayRunner: CommandRunning {
    let backend: InMemoryRouteBackend
    func run(_ executable: String, arguments: [String]) -> CommandResult {
        guard executable == "/sbin/route" else {
            return CommandResult(executable: executable, arguments: arguments, stdout: "", stderr: "offline", exitCode: 127)
        }
        if arguments.count == 3, arguments[1] == "get" {
            let entry = backend.currentRoutes().first { $0.destination == arguments[2] + "/32" }
            return CommandResult(executable: executable, arguments: arguments,
                                 stdout: "interface: \(entry?.interfaceName ?? "utun2")\n", stderr: "", exitCode: 0)
        }
        if arguments.count == 5, arguments[1] == "add", arguments[2] == "-host" {
            return backend.add(RouteSpec(cidr: arguments[3] + "/32", gateway: arguments[4], interfaceName: "en0"))
        }
        return CommandResult(executable: executable, arguments: arguments, stdout: "", stderr: "unexpected", exitCode: 1)
    }
}

private struct DHCPFixture {
    let root = FileManager.default.temporaryDirectory.appendingPathComponent("route-dhcp-\(UUID())")
    let backend: InMemoryRouteBackend
    let relay: ResolvedDomainRouteManager
    let previous = sourceFingerprint()
    let current = sourceFingerprint("192.168.1.77")

    init(routes: [RouteEntry], relayIPs: [String] = [], admission: GuardRouteAdmission? = nil) throws {
        let base = RouteEntry(destination: "default", gateway: dhcpGateway, flags: "UGScIg", interfaceName: "en0", rawLine: "")
        backend = InMemoryRouteBackend(routes: [base] + routes)
        let ledger = root.appendingPathComponent("relay.json")
        let now = Date(timeIntervalSince1970: 1_800_000_000)
        let entries = relayIPs.map {
            ResolvedRouteRecord(address: $0, gateway: dhcpGateway, interfaceName: "en0",
                                domain: "asset.example.test", firstSeen: now.addingTimeInterval(-100),
                                lastSeen: now.addingTimeInterval(-60))
        }
        try AtomicStore(paths: TailscaleRoutePaths(root: root)).write(entries, to: ledger)
        relay = ResolvedDomainRouteManager(runner: LocalRelayRunner(backend: backend), ledgerURL: ledger,
                                           admission: admission, now: { now })
        _ = relay.reconcile(zones: ["example.test"])
    }

    func remove() { try? FileManager.default.removeItem(at: root) }
    func refresh(_ state: PersistedRouteState) throws -> Int {
        try PhysicalRouteRefresh.prepare(previous: previous, current: current, state: state,
                                         backend: backend, resolvedRoutes: relay)
    }
}

@Test
func sourceRefreshRequiresConfirmedAddressChangeOnSamePhysicalPath() {
    let previous = sourceFingerprint()
    #expect(PhysicalRouteRefresh.required(previous: previous, current: sourceFingerprint("192.168.1.77")))
    #expect(!PhysicalRouteRefresh.required(previous: nil, current: previous))
    for current in [previous, sourceFingerprint(nil), sourceFingerprint("0.0.0.0"), sourceFingerprint("bad"),
                    sourceFingerprint("192.168.1.77", gateway: "192.168.1.254"),
                    sourceFingerprint("192.168.1.77", interface: "en7"),
                    sourceFingerprint(tunnel: nil, node: nil, endpoint: nil),
                    sourceFingerprint(tunnel: "utun7", node: "other", endpoint: "198.51.100.8")] {
        #expect(!PhysicalRouteRefresh.required(previous: previous, current: current))
    }
}

@Test
func sourceRefreshCleansOnlyOwnedStaticRoutesAndRestoresAuthorizedRelayWithoutRenewingIt() throws {
    let manual = hostSpec(11), domain = hostSpec(12), dns = hostSpec(13), relay = hostSpec(14)
    let legacy = hostSpec(15), external = hostSpec(16), foreign = hostSpec(17, interface: "en7")
    let clone = hostSpec(18), unowned = hostSpec(19)
    let fixture = try DHCPFixture(routes: [manual, domain, dns, relay, legacy, external, foreign, unowned].map { tableEntry($0) }
        + [tableEntry(clone, flags: "UGHWI")], relayIPs: ["203.0.113.14"])
    defer { fixture.remove() }
    let prior = fixture.relay.ownedRecords
    let state = PersistedRouteState(lifecycle: .enabled, managedRoutes: [manual, domain, hostSpec(17), clone],
                                    managedDomainIPv4Routes: [.init(domain: "static.example.test", route: domain)],
                                    managedExitNodeEndpointRoutes: [legacy], managedDNSServerRoutes: [dns],
                                    managedExternalGatewayRoutes: [external])
    #expect(try fixture.refresh(state) == 4)
    #expect(fixture.relay.ownedRecords == prior)
    let live = fixture.backend.currentRoutes()
    for kept in [relay, legacy, external, foreign, clone, unowned] {
        #expect(live.contains { $0.destination == kept.cidr && $0.interfaceName == kept.interfaceName })
    }
    #expect(live.contains { $0.destination == "default" })
    for removed in [manual, domain, dns] {
        #expect(!live.contains { $0.destination == removed.cidr })
        #expect(fixture.backend.add(removed).succeeded)
    }
    // The next run sees a committed source, so even a different node cannot trigger a deletion.
    #expect(try PhysicalRouteRefresh.prepare(previous: fixture.current,
        current: sourceFingerprint("192.168.1.77", node: "changed", endpoint: nil), state: state,
        backend: fixture.backend, resolvedRoutes: fixture.relay) == 0)
}

@Test
func sourceRefreshNeverDeletesAnAmbiguousScopedOrUnconfirmedEntry() throws {
    let one = hostSpec(11), two = hostSpec(12)
    let fixture = try DHCPFixture(routes: [tableEntry(one), tableEntry(two),
                                           tableEntry(hostSpec(12, interface: "en7"), flags: "UGHSI")],
                                 relayIPs: ["203.0.113.12"])
    defer { fixture.remove() }
    let initial = fixture.backend.currentRoutes()
    let state = PersistedRouteState(managedRoutes: [one])
    #expect(throws: PhysicalRouteRefresh.Failure.self) { try fixture.refresh(state) }
    #expect(fixture.backend.currentRoutes() == initial)
    #expect(fixture.relay.ownedRecords.count == 1)
    fixture.backend.routeTableReadFailureReason = "unreadable"
    #expect(throws: PhysicalRouteRefresh.Failure.self) { try fixture.refresh(state) }
    #expect(fixture.backend.currentRoutes() == initial)
    #expect(fixture.relay.ownedRecords.count == 1)
}

@Test
func sourceRefreshRetainsFailedDeletionAndRechecksRelayPermission() throws {
    let host = hostSpec(11)
    let admission = GuardRouteAdmission { _, _ in throw NetworkPolicyAuthority.Denial.notVerified }
    let fixture = try DHCPFixture(routes: [tableEntry(host)], relayIPs: ["203.0.113.11"], admission: admission)
    defer { fixture.remove() }
    fixture.backend.failOnRemoveTarget = host.cidr
    #expect(throws: PhysicalRouteRefresh.Failure.self) { try fixture.refresh(PersistedRouteState()) }
    #expect(fixture.relay.ownedRecords.count == 1)
    fixture.backend.failOnRemoveTarget = nil
    #expect(try fixture.refresh(PersistedRouteState()) == 1)
    #expect(fixture.relay.ownedRecords.isEmpty)
    #expect(!fixture.backend.currentRoutes().contains { $0.destination == host.cidr })
}
