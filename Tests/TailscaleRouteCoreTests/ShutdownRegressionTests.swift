import Foundation
import Testing
@testable import TailscaleRouteCore

/// No network, shell commands or system files. The mock deliberately has
/// no working Tailscale CLI, even if one is installed on the test machine.
private final class ShutdownRunner: CommandRunning, @unchecked Sendable {
    private let lock = NSLock()
    private var invoked: [String] = []
    var commands: [String] { lock.withLock { invoked } }

    func run(_ executable: String, arguments: [String]) -> CommandResult {
        lock.withLock { invoked.append(executable) }
        let ok = executable == "/usr/sbin/netstat"
        return CommandResult(executable: executable, arguments: arguments,
                             stdout: ok ? "Destination Gateway Flags Netif\ndefault link#7 UGScg utun4\n" : "",
                             stderr: ok ? "" : "offline", exitCode: ok ? 0 : 127)
    }
}

private struct ShutdownFixture {
    let paths = TailscaleRoutePaths(root: FileManager.default.temporaryDirectory
        .appendingPathComponent("route-test-\(UUID().uuidString)", isDirectory: true))
    let runner = ShutdownRunner()
    var store: AtomicStore { AtomicStore(paths: paths) }
    var hosts: URL { paths.root.appendingPathComponent("hosts") }
    var resolver: URL { paths.root.appendingPathComponent("resolver") }
    let configuration = TailscaleRouteConfiguration(manualIPs: ["203.0.113.1"],
                                                   domainNames: ["*.owned.example"], enabled: true)
    init() throws {
        try store.prepareDirectories()
        try store.saveConfiguration(configuration)
        try store.saveState(PersistedRouteState(lifecycle: .enabled))
        try store.writeText("127.0.0.1 localhost\n", to: hosts)
    }

    func helper() -> HelperService {
        HelperService(paths: paths, runner: runner, routeBackend: InMemoryRouteBackend(),
                      hostsPath: hosts.path, resolverDirectory: resolver.path)
    }

    func remove() { try? FileManager.default.removeItem(at: paths.root) }
}

@Test
func emergencyShutdownPausesWithoutCLIOrAppConfigurationAndRejectsLateRefresh() throws {
    let fixture = try ShutdownFixture()
    defer { fixture.remove() }
    let helper = fixture.helper()
    let resolver = fixture.resolver.appendingPathComponent("owned.example")
    try FileManager.default.createDirectory(at: fixture.resolver, withIntermediateDirectories: true)
    try fixture.store.writeText(WholeDomainResolverManager.fileContents(servers: [], relayPort: 53535), to: resolver)
    let reply = helper.handle(HelperRequest(action: .shutdown, shutdownIntent: .emergencyRecovery))
    #expect(reply.success, "\(reply.message)")
    #expect(reply.layeredStatus?.route == .ok)
    #expect(!FileManager.default.fileExists(atPath: resolver.path))
    #expect(!fixture.runner.commands.contains("/usr/bin/env"))
    #expect(!fixture.runner.commands.contains("/usr/bin/su"))
    var paused = fixture.configuration
    paused.enabled = false
    #expect(fixture.store.loadConfiguration() == paused)
    #expect(fixture.store.loadState().lifecycle == .paused)
    #expect(!helper.handle(HelperRequest(action: .reconcileExternalProtection)).success)
    let restarted = fixture.helper()
    #expect(restarted.policyAuthority.snapshot().configuration == paused)
    for action in [HelperAction.domainRefresh, .reapply] {
        let late = restarted.handle(HelperRequest(action: action, configuration: fixture.configuration))
        #expect(!late.success)
        #expect(late.state?.lifecycle == .paused)
    }
    #expect(!fixture.runner.commands.contains("/usr/bin/dig"))
    #expect(fixture.store.loadConfiguration() == paused)
    // New explicit enable is allowed to reach network validation even
    // though this mock will ultimately report the missing gateway.
    _ = restarted.handle(HelperRequest(action: .enable, configuration: fixture.configuration))
    #expect(fixture.store.loadConfiguration() == fixture.configuration)
}

@Test
func helperRestartHonorsOlderPausedLedgerEvenIfConfigurationWasEnabled() throws {
    let fixture = try ShutdownFixture()
    defer { fixture.remove() }
    try fixture.store.saveState(PersistedRouteState(lifecycle: .paused))
    let helper = fixture.helper()
    #expect(!helper.policyAuthority.snapshot().configuration.enabled)
    #expect(!helper.handle(HelperRequest(action: .domainRefresh)).success)
    #expect(fixture.runner.commands.isEmpty)
}

@Test
func shutdownKeepsUnreadableOwnershipLedgerForRecovery() throws {
    let fixture = try ShutdownFixture()
    defer { fixture.remove() }
    let damaged = "{\"schemaVersion\":8,"
    try fixture.store.writeText(damaged, to: fixture.paths.lastSuccess)
    let response = fixture.helper().handle(HelperRequest(action: .shutdown, shutdownIntent: .emergencyRecovery))
    #expect(!response.success)
    #expect(response.layeredStatus?.route == .failed)
    #expect(try fixture.store.readText(from: fixture.paths.lastSuccess) == damaged)
    #expect(!fixture.runner.commands.contains("/sbin/route"))
}

@Test
func shutdownRequiresSuccessfulManagedHostsAndResolverCleanup() throws {
    let fixture = try ShutdownFixture()
    defer { fixture.remove() }
    let helper = fixture.helper()
    let quit = HelperRequest(action: .shutdown, shutdownIntent: .userMenu)
    try fixture.store.writeText(HostsPinManager.beginMarker + "\n", to: fixture.hosts)
    let badHosts = helper.handle(quit)
    #expect(!badHosts.success)
    #expect(badHosts.layeredStatus?.route == .failed)
    #expect(badHosts.message.contains("/etc/hosts"))
    try fixture.store.writeText("127.0.0.1 localhost\n", to: fixture.hosts)
    try fixture.store.writeText("not a directory", to: fixture.resolver)
    let badResolver = helper.handle(quit)
    #expect(!badResolver.success)
    #expect(badResolver.layeredStatus?.route == .failed)
    #expect(badResolver.message.contains("整域解析目录"))
    try fixture.store.remove(fixture.resolver)
    #expect(helper.handle(quit).success)
}

@Test
func sessionTerminationPreservesGuardUntilExplicitQuitAndNewLaunchCanResume() throws {
    let fixture = try ShutdownFixture()
    defer { fixture.remove() }
    let helper = fixture.helper()
    _ = helper.handle(HelperRequest(action: .enableKillSwitch))
    for intent: HelperShutdownIntent? in [nil, .sessionEnded] {
        #expect(helper.handle(HelperRequest(action: .shutdown, shutdownIntent: intent)).success)
        #expect(helper.killSwitch.guardDesired())
    }
    #expect(helper.handle(HelperRequest(action: .shutdown, shutdownIntent: .userMenu)).success)
    #expect(!helper.killSwitch.guardDesired())
    let restarted = fixture.helper()
    #expect(!restarted.killSwitch.guardDesired())
    _ = restarted.handle(HelperRequest(action: .beginGuardSession))
    #expect(restarted.killSwitch.guardDesired())
}

@Test
func explicitQuitReleasesGuardBeforeSlowRouteTransactionFinishes() throws {
    let fixture = try ShutdownFixture()
    defer { fixture.remove() }
    let helper = fixture.helper()
    _ = helper.handle(HelperRequest(action: .enableKillSwitch))
    let entered = DispatchSemaphore(value: 0)
    let resume = DispatchSemaphore(value: 0)
    let released = DispatchSemaphore(value: 0)
    let workers = DispatchGroup()
    DispatchQueue.global().async(group: workers) {
        let response = helper.handle(HelperRequest(action: .reapply)) { step in
            guard step.completed == 0 else { return }
            entered.signal()
            _ = resume.wait(timeout: .now() + 8)
        }
        #expect(!response.success)
        #expect(response.message.contains("停止请求"))
    }
    #expect(entered.wait(timeout: .now() + 3) == .success)
    DispatchQueue.global().async(group: workers) {
        let response = helper.handle(HelperRequest(action: .shutdown, shutdownIntent: .userMenu)) { step in
            if step.message.contains("保护已解除") { released.signal() }
        }
        #expect(response.success, "\(response.message)")
    }
    let early = released.wait(timeout: .now() + 3) == .success
    #expect(early)
    if early {
        #expect(!helper.killSwitch.guardDesired())
        #expect(!helper.handle(HelperRequest(action: .beginGuardSession)).success)
        #expect(!helper.handle(HelperRequest(action: .domainRefresh)).success)
        #expect(!helper.killSwitch.guardDesired())
    }
    resume.signal()
    #expect(workers.wait(timeout: .now() + 8) == .success)
    #expect(!fixture.store.loadConfiguration().enabled)
    #expect(fixture.store.loadState().lifecycle == .paused)
}
