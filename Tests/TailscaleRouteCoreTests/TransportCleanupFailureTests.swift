import Foundation
import Testing
@testable import TailscaleRouteCore

/// Synthetic CLI responses and an in-memory routing table. The selected exit
/// and a listed website deliberately share the same address.
private final class TransportInspectionRunner: CommandRunning, @unchecked Sendable {
    enum Link { case connected, missingGateway, unreadableTable }
    let link: Link
    private let lock = NSLock()
    private var queries = 0
    var queryCount: Int { lock.withLock { queries } }
    init(_ link: Link) { self.link = link }

    func run(_ executable: String, arguments: [String]) -> CommandResult {
        func reply(_ output: String, code: Int32 = 0) -> CommandResult {
            CommandResult(executable: executable, arguments: arguments, stdout: output,
                          stderr: code == 0 ? "" : "fixture", exitCode: code)
        }
        switch executable {
        case "/sbin/route" where arguments.contains("get"):
            return reply("destination: default\ngateway: 192.0.2.1\ninterface: utun4\nflags: <UP,GATEWAY>\n")
        case "/usr/sbin/networksetup" where arguments.contains("-listallhardwareports"):
            return reply("Hardware Port: Wi-Fi\nDevice: en0\n")
        case "/usr/sbin/networksetup" where arguments.contains("-getinfo"):
            return reply(link == .missingGateway ? "Router: none\n" : "Router: 192.168.1.1\n")
        case "/sbin/ifconfig":
            return reply("en0: flags=8863<UP,BROADCAST,RUNNING>\nstatus: active\n")
        case "/usr/sbin/netstat":
            if link == .unreadableTable { return reply("", code: 1) }
            return reply("Destination Gateway Flags Netif\ndefault link#7 UGScg utun4\n")
        case "/usr/bin/env", "/usr/bin/su":
            if arguments.joined(separator: " ").contains("status") {
                return reply("""
                {"BackendState":"Running","Self":{"TailscaleIPs":["100.64.0.10"]},
                 "ExitNodeStatus":{"ID":"A","Online":true},
                 "Peer":{"A":{"ID":"A","HostName":"exit","CurAddr":"203.0.113.42:41641"}}}
                """)
            }
            return reply(#"{"ExitNodeAllowLANAccess":true,"RouteAll":true}"#)
        case "/usr/bin/dig":
            lock.withLock { queries += 1 }
            return reply(arguments.last == "A" ? "203.0.113.42\n" : "")
        default:
            return reply("", code: 127)
        }
    }
}

private struct TransportCleanupFixture {
    let paths = TailscaleRoutePaths(root: FileManager.default.temporaryDirectory
        .appendingPathComponent("offline-transport-\(UUID())", isDirectory: true))
    var store: AtomicStore { AtomicStore(paths: paths) }
    let conflict = RouteSpec(cidr: "203.0.113.42/32", gateway: "192.168.1.1", interfaceName: "en0")
    let runner: TransportInspectionRunner
    let backend: InMemoryRouteBackend
    let service: HelperService

    init(_ link: TransportInspectionRunner.Link) throws {
        runner = TransportInspectionRunner(link)
        backend = InMemoryRouteBackend(routes: [
            RouteEntry(destination: "0.0.0.0/0", gateway: "-", flags: "UGSc", interfaceName: "utun4", rawLine: ""),
            RouteEntry(destination: conflict.cidr, gateway: conflict.gateway, flags: "UGHS", interfaceName: "en0", rawLine: "")
        ])
        let store = AtomicStore(paths: paths)
        let hosts = paths.root.appendingPathComponent("hosts")
        try store.writeText("127.0.0.1 localhost\n", to: hosts)
        try store.saveConfiguration(TailscaleRouteConfiguration(domainNames: ["example.test"], enabled: true))
        try store.saveState(PersistedRouteState(lifecycle: .enabled, appliedRouteCount: 1, managedRoutes: [conflict],
            managedDomainIPv4Routes: [.init(domain: "example.test", route: conflict)], externalAdoptionEnabled: false))
        service = HelperService(paths: paths, runner: runner, routeBackend: backend, hostsPath: hosts.path)
    }

    func remove() { try? FileManager.default.removeItem(at: paths.root) }
}

@Test func refreshingAnApprovedDomainNeverDeletesItsRouteBecauseItSharesTheExitIP() throws {
    let fixture = try TransportCleanupFixture(.connected)
    defer { fixture.remove() }
    fixture.backend.failOnRemoveTarget = fixture.conflict.cidr
    let reply = fixture.service.handle(HelperRequest(action: .domainRefresh))
    #expect(reply.success, "\(reply.message)")
    #expect(fixture.runner.queryCount > 0)
    #expect(fixture.backend.currentRoutes().contains { $0.destination == fixture.conflict.cidr })
    #expect(fixture.store.loadState().managedRoutes.contains(fixture.conflict))
    #expect(fixture.store.loadState().managedDomainIPv4Routes.contains { $0.route == fixture.conflict })
}

@Test func invalidNetworkInspectionSkipsDNSAndPreservesPriorOwnership() throws {
    for state in [TransportInspectionRunner.Link.missingGateway, .unreadableTable] {
        let fixture = try TransportCleanupFixture(state)
        defer { fixture.remove() }
        let response = fixture.service.handle(HelperRequest(action: .domainRefresh))
        #expect(!response.success)
        #expect(response.layeredStatus?.domainResolution == .notEvaluated)
        #expect(response.domainIPv4Count == nil && response.domainIPv6Count == nil)
        #expect(fixture.runner.queryCount == 0)
        #expect(!FileManager.default.fileExists(atPath: fixture.paths.domainAnswers.path))
        #expect(fixture.store.loadState().managedRoutes == [fixture.conflict])
        #expect(fixture.backend.currentRoutes().contains { $0.destination == fixture.conflict.cidr })
    }
}
