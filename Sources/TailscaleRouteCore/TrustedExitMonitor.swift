import Darwin
import Foundation

/// Runs one local command with a hard time limit. Output goes to private files, so a
/// descendant holding a pipe open cannot keep the caller blocked.
struct TrustedExitDeadlineRunner: CommandRunning, Sendable {
    let seconds: TimeInterval
    func run(_ executable: String, arguments: [String]) -> CommandResult {
        func failure(_ text: String, _ code: Int32) -> CommandResult {
            CommandResult(executable: executable, arguments: arguments, stdout: "", stderr: text, exitCode: code)
        }
        let p = Process()
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("ts-guard-" + UUID().uuidString)
        do { try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700]) }
        catch { return failure(error.localizedDescription, 1) }
        defer { try? FileManager.default.removeItem(at: dir) }
        let out = dir.appendingPathComponent("stdout"), err = dir.appendingPathComponent("stderr")
        guard FileManager.default.createFile(atPath: out.path, contents: nil, attributes: [.posixPermissions: 0o600]),
              FileManager.default.createFile(atPath: err.path, contents: nil, attributes: [.posixPermissions: 0o600]),
              let o = try? FileHandle(forWritingTo: out), let e = try? FileHandle(forWritingTo: err) else {
            return failure("创建私有命令输出失败", 1)
        }
        defer { try? o.close(); try? e.close() }
        p.executableURL = URL(fileURLWithPath: executable); p.arguments = arguments
        p.standardOutput = o; p.standardError = e
        // Signalled on exit: no polling delay, which matters when locking.
        let exited = DispatchSemaphore(value: 0)
        p.terminationHandler = { _ in exited.signal() }
        do { try p.run() } catch { return failure(error.localizedDescription, 127) }
        if exited.wait(timeout: .now() + seconds) == .timedOut {
            p.terminate()
            if exited.wait(timeout: .now() + 0.1) == .timedOut { _ = kill(p.processIdentifier, SIGKILL) }
            return failure("命令超时（有界）", 124)
        }
        return CommandResult(executable: executable, arguments: arguments,
            stdout: (try? String(contentsOf: out, encoding: .utf8)) ?? "",
            stderr: (try? String(contentsOf: err, encoding: .utf8)) ?? "", exitCode: p.terminationStatus)
    }
}

/// Fixed policy maintenance. Observe only the local interface bindings and
/// the addresses needed by Tailscale itself. No node health, reachability,
/// latency, login state or probe result chooses a firewall mode.
final class TrustedExitMonitor: @unchecked Sendable {
    private let authority: NetworkPolicyAuthority
    private let driver: TrustedExitCommitDriver
    private let audit: @Sendable (Bool) throws -> Int
    private let inputsChanged: @Sendable (KillSwitchTailscaleStatus?) -> Bool
    private let refreshEndpoints: @Sendable () -> Bool?
    private let warning: @Sendable () -> String?
    private let logger: TailscaleRouteLogger
    private var desired: @Sendable () -> Bool = { false }
    private let inspector = NetworkInspector(runner: TrustedExitDeadlineRunner(seconds: 3))
    private let control = DispatchQueue(label: "tailscale-route.guard.control", qos: .userInitiated)
    private let refreshQueue = DispatchQueue(label: "tailscale-route.guard.endpoints", qos: .utility)
    private let topologyWatcher = GuardTopologyWatcher()
    private let eventLock = NSLock()
    private var dirty = false
    private var timer: DispatchSourceTimer?
    private var refreshID: UUID?
    private var nextBootstrap: TimeInterval = 0
    private var bootstrapDelay: TimeInterval = 2
    private var nextRetry: TimeInterval = 0
    private var nextInspection: TimeInterval = 0
    private var nextEndpointAttempt: TimeInterval = 0
    private var lastInspection: TimeInterval = -100
    private var lastAudit: TimeInterval = 0
    private var lastFullAudit: TimeInterval = 0
    private var auditFailures = 0
    private var lastFailureLogged: String?
    private static func uptime() -> TimeInterval { ProcessInfo.processInfo.systemUptime }

    init(authority: NetworkPolicyAuthority, driver: TrustedExitCommitDriver,
         audit: @escaping @Sendable (Bool) throws -> Int,
         inputsChanged: @escaping @Sendable (KillSwitchTailscaleStatus?) -> Bool,
         refreshEndpoints: @escaping @Sendable () -> Bool?,
         warning: @escaping @Sendable () -> String?,
         logger: TailscaleRouteLogger) {
        self.authority = authority
        self.driver = driver
        self.audit = audit
        self.inputsChanged = inputsChanged
        self.refreshEndpoints = refreshEndpoints
        self.warning = warning
        self.logger = logger
    }

    func configure(desired: @escaping @Sendable () -> Bool) { self.desired = desired }

    func start() {
        control.async { [weak self] in
            guard let self, self.timer == nil, self.desired() else { return }
            self.nextBootstrap = 0
            self.bootstrapDelay = 2
            self.lastFailureLogged = nil
            let timer = DispatchSource.makeTimerSource(queue: self.control)
            timer.schedule(deadline: .now(), repeating: .seconds(1), leeway: .milliseconds(100))
            timer.setEventHandler { [weak self] in self?.tick() }
            self.timer = timer
            timer.resume()
            try? self.topologyWatcher.start(verifiedDaemonPID: nil) { [weak self] in
                self?.markDirty()
            }
        }
    }

    func stop() {
        control.sync {
            refreshID = nil
            timer?.cancel()
            timer = nil
            topologyWatcher.stop()
            eventLock.withLock { dirty = false }
        }
    }

    private func markDirty() {
        let first = eventLock.withLock { let first = !dirty; dirty = true; return first }
        if first { control.asyncAfter(deadline: .now() + 0.2) { [weak self] in self?.tick() } }
    }

    private func readStatus() -> KillSwitchTailscaleStatus? {
        inspector.runTailscaleCommand(["status", "--json"]).flatMap { result in
            result.succeeded ? KillSwitchTailscaleStatus.parse(Data(result.stdout.utf8)) : nil
        }
    }

    private func tick() {
        guard timer != nil, desired() else { return }
        let now = Self.uptime()
        guard authority.hasConstraintDriver() else { bootstrap(now); return }
        logFailureChange()
        if authority.needsRetry(), now >= nextRetry {
            nextRetry = now + 3
            authority.reloadInputs()
        }
        checkRules(now)
        let event = now - lastInspection >= 0.75 && eventLock.withLock {
            let result = dirty
            dirty = false
            return result
        }
        if event || now >= nextInspection {
            let status = readStatus()
            let inspected = inspector.inspect()
            lastInspection = Self.uptime()
            nextInspection = lastInspection + 3
            if inspected.errors.isEmpty, inspected.snapshot.physicalInterface != nil,
               inspected.snapshot.gateway != nil {
                authority.observeNetwork(inspected.snapshot, nodeID: status?.selectedNodeID)
                if !authority.needsRetry(), inputsChanged(status) { authority.reloadInputs() }
            }
        }
        // Refresh infrastructure independently of node health. A failed
        // lookup leaves the previously verified control and relay list intact.
        guard refreshID == nil, now >= nextEndpointAttempt else { return }
        let id = UUID()
        refreshID = id
        refreshQueue.async { [weak self] in
            guard let self else { return }
            let changed = self.refreshEndpoints()
            self.control.async {
                guard self.timer != nil, self.refreshID == id else { return }
                self.refreshID = nil
                self.nextEndpointAttempt = Self.uptime() + (changed == nil ? 60 : 3600)
                if changed == true { self.authority.reloadInputs() }
            }
        }
    }

    private func checkRules(_ now: TimeInterval) {
        guard now - lastAudit >= 5, !authority.needsRetry() else { return }
        lastAudit = now
        let full = now - lastFullAudit >= 60
        do {
            authority.observeOutstandingStates(try audit(full))
            if full { lastFullAudit = now; authority.setAdvisory(warning()) }
            auditFailures = 0
        } catch {
            // Another tool may be reloading PF at this moment; look twice before acting.
            auditFailures += 1
            guard auditFailures >= 2 else { lastAudit = now - 4; return }
            auditFailures = 0
            logger.warning("防直连保护规则异常，重新加载：\(error.localizedDescription)")
            authority.repair()
        }
    }

    private func bootstrap(_ now: TimeInterval) {
        guard now >= nextBootstrap else { return }
        let status = readStatus()
        let inspected = inspector.inspect()
        authority.observeNetwork(inspected.snapshot, nodeID: status?.selectedNodeID)
        do {
            try authority.activate(mode: .nativePermissions, verifiedDriver: driver)
            let done = Self.uptime()
            lastInspection = done
            lastAudit = done
            lastFullAudit = done
            nextEndpointAttempt = done + 2
            nextInspection = done + 1
            auditFailures = 0
            nextRetry = 0
            bootstrapDelay = 2
            logger.info(String(format: "防直连规则已核实，加载耗时 %.2f 秒", done - now))
            authority.setAdvisory(warning())
        } catch {
            nextBootstrap = Self.uptime() + bootstrapDelay
            bootstrapDelay = min(60, bootstrapDelay * 2)
            logFailureChange()
        }
    }
    private func logFailureChange() {
        let failure = authority.constraintStatus().2
        guard failure != lastFailureLogged else { return }
        lastFailureLogged = failure
        if let failure { logger.warning("防直连保护：\(failure)") }
    }
}
