import Foundation
import Testing
@testable import TailscaleRouteCore

/// In-process acceptance test. Only the injected runner sees CLI and PF
/// requests. No helper process, launchd, native monitor or socket is started.
/// Timings describe the service's scheduling and file work, not kernel PF.
private final class OfflineQuitRunner: CommandRunning, @unchecked Sendable {
    let cliEntered = DispatchSemaphore(value: 0)
    let resumeCLI = DispatchSemaphore(value: 0)
    let routes: InMemoryRouteBackend
    private let lock = NSLock()
    private var cliCalls = 0
    private var pfCalls: [[String]] = []
    private let blockFirstCLI: Bool
    var cliCount: Int { lock.withLock { cliCalls } }
    var releases: [[String]] { lock.withLock { pfCalls } }

    init(routes: InMemoryRouteBackend, blocked: Bool) {
        self.routes = routes
        blockFirstCLI = blocked
    }

    func run(_ executable: String, arguments: [String]) -> CommandResult {
        func result(_ text: String = "", _ code: Int32 = 0) -> CommandResult {
            CommandResult(executable: executable, arguments: arguments, stdout: text,
                          stderr: code == 0 ? "" : "offline", exitCode: code)
        }
        switch executable {
        case "/sbin/pfctl":
            lock.withLock { pfCalls.append(arguments) }
            return result()
        case "/usr/sbin/netstat":
            let rows = routes.currentRoutes().map { "\($0.destination) \($0.gateway) \($0.flags) \($0.interfaceName)" }
            return result("Destination Gateway Flags Netif\n" + rows.joined(separator: "\n") + "\n")
        case "/usr/bin/env", "/usr/bin/su":
            let first = lock.withLock { cliCalls += 1; return cliCalls == 1 }
            if first && blockFirstCLI {
                cliEntered.signal()
                // Deadlock fuse only. The test explicitly opens the gate.
                #expect(resumeCLI.wait(timeout: .now() + 30) == .success)
            }
            return result("", 1)
        default:
            return result("", 127)
        }
    }
}

private final class QuitObservations: @unchecked Sendable {
    let acknowledged = DispatchSemaphore(value: 0)
    private let lock = NSLock()
    private var releases: [UInt64] = []
    private var completions: [(UInt64, Int)] = []
    var releaseTimes: [UInt64] { lock.withLock { releases } }
    var results: [(UInt64, Int)] { lock.withLock { completions } }

    func recordRelease() {
        lock.withLock { releases.append(DispatchTime.now().uptimeNanoseconds) }
        acknowledged.signal()
    }
    func recordCompletion(_ response: HelperResponse) {
        lock.withLock {
            completions.append((DispatchTime.now().uptimeNanoseconds, response.operation?.removedCount ?? -1))
        }
    }
}

private struct QuitTiming {
    let release: Double
    let cleanup: Double
    let total: Double
}

private func measureQuit(blocked: Bool) throws -> QuitTiming {
    let root = FileManager.default.temporaryDirectory.appendingPathComponent("offline-quit-\(UUID())")
    defer { try? FileManager.default.removeItem(at: root) }
    let paths = TailscaleRoutePaths(root: root)
    let store = AtomicStore(paths: paths)
    let owned = (1...22).map { RouteSpec(cidr: "203.0.113.\($0)/32", gateway: "192.0.2.1", interfaceName: "en0") }
    let base = RouteEntry(destination: "default", gateway: "link#7", flags: "UGScg", interfaceName: "utun4", rawLine: "")
    let routes = InMemoryRouteBackend(routes: [base] + owned.map {
        RouteEntry(destination: $0.cidr, gateway: $0.gateway, flags: "UGHS", interfaceName: $0.interfaceName, rawLine: "")
    })
    let runner = OfflineQuitRunner(routes: routes, blocked: blocked)
    try store.saveConfiguration(TailscaleRouteConfiguration(enabled: true))
    try store.saveState(PersistedRouteState(lifecycle: .enabled, appliedRouteCount: owned.count,
                                            managedRoutes: owned, externalAdoptionEnabled: false))
    let hosts = root.appendingPathComponent("hosts")
    try store.writeText("127.0.0.1 localhost\n", to: hosts)
    // Exercise the compatibility receipt path to observe the mock flush and
    // token release, without ever constructing the system PF backend.
    try store.writeText(#"{"enabled":true}"#, to: root.appendingPathComponent("kill-switch.json"))
    try store.writeText(#"{"blocking":true,"pfToken":"17"}"#, to: root.appendingPathComponent("kill-switch-runtime.json"))
    let service = HelperService(paths: paths, runner: runner, routeBackend: routes, hostsPath: hosts.path,
                                resolverDirectory: root.appendingPathComponent("resolver").path)
    try #require(service.killSwitch.guardDesired())
    try #require(service.killSwitch.status().lockRequested == true)

    let workers = DispatchGroup()
    defer {
        runner.resumeCLI.signal()
        #expect(workers.wait(timeout: .now() + 15) == .success)
    }
    if blocked {
        DispatchQueue.global().async(group: workers) {
            let update = service.handle(HelperRequest(action: .reapply))
            #expect(!update.success)
            #expect(update.message.contains("停止请求"))
        }
        try #require(runner.cliEntered.wait(timeout: .now() + 10) == .success)
    }
    let observations = QuitObservations()
    let start = DispatchTime.now().uptimeNanoseconds
    let requests = blocked ? 2 : 1
    for _ in 0..<requests {
        DispatchQueue.global().async(group: workers) {
            let response = service.handle(HelperRequest(action: .shutdown, shutdownIntent: .userMenu)) { step in
                if step.message.contains("保护已解除") { observations.recordRelease() }
            }
            observations.recordCompletion(response)
            #expect(response.success, "\(response.message)")
        }
    }
    for _ in 0..<requests {
        try #require(observations.acknowledged.wait(timeout: .now() + 10) == .success)
    }
    #expect(!service.killSwitch.guardDesired())
    #expect(service.killSwitch.status().lockRequested == false)
    if blocked {
        // Hold the simulated CLI open an additional 100 ms after both
        // acknowledgements. Correctness depends on ordering, not speed.
        Thread.sleep(forTimeInterval: 0.1)
        #expect(observations.results.isEmpty)
        #expect(routes.currentRoutes().count == owned.count + 1)
    }
    let resume = blocked ? DispatchTime.now().uptimeNanoseconds : start
    runner.resumeCLI.signal()
    try #require(workers.wait(timeout: .now() + 15) == .success)
    let results = observations.results
    #expect(results.map(\.1).sorted() == (blocked ? [0, owned.count] : [owned.count]))
    #expect(runner.releases == [["-a", KillSwitchRules.anchor, "-F", "rules"], ["-X", "17"]])
    #expect(runner.cliCount == (blocked ? 1 : 0))
    #expect(routes.currentRoutes() == [base])
    #expect(store.loadState().lifecycle == .paused)
    #expect(!store.loadConfiguration().enabled)
    let released = try #require(observations.releaseTimes.min())
    let end = try #require(results.map(\.0).max())
    if blocked { #expect(released < resume && resume <= end) }
    return QuitTiming(release: Double(released - start) / 1e6,
                      cleanup: Double(end - resume) / 1e6,
                      total: Double(end - start) / 1e6)
}

@Test
func offlineExplicitQuitLatencyAndDuplicateRequests() throws {
    for blocked in [false, true] {
        let samples = try (0..<5).map { _ in try measureQuit(blocked: blocked) }
        func report(_ key: KeyPath<QuitTiming, Double>) -> String {
            let times = samples.map { $0[keyPath: key] }.sorted()
            return String(format: "%.2f/%.2f", times[2], times[4])
        }
        let scenario = blocked ? "阻塞 CLI，连续两次请求，确认后再阻塞 100 ms" : "空闲，单次请求"
        let after = blocked ? "，放行 CLI 后清理 \(report(\.cleanup))" : ""
        print("[退出离线计时] \(scenario)，22 条路由，5 轮中位/最大值（ms），首次解除保护 \(report(\.release))\(after)，全部完成 \(report(\.total))")
    }
}
