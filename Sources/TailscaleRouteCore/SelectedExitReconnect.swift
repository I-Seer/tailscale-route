import Darwin
import Foundation

/// The exit node may have no CurAddr until the first direct UDP exchange.
/// A Tailscale netmap candidate is sufficient for that exchange only.
struct SelectedExitReconnect {
    typealias Endpoint = GuardPFPreview.Endpoint

    struct Grants: Equatable {
        var reconnect: [Endpoint] = []
    }

    struct Recent: Codable {
        let nodeID: String
        let observedAt: Date
        let endpoints: [String]
        var lastDirect: String?
        var directAt: Date?
    }

    private(set) var recent: Recent?
    private var lastLookup: (nodeID: String, starting: Bool, time: TimeInterval)?

    init(recent: Recent? = nil) { self.recent = recent }

    static func publicEndpoint(_ ip: String) -> Bool {
        guard !ip.utf8.contains(0), KillSwitchRules.isAddressLiteral(ip) else { return false }
        if !ip.contains(":") { return WholeDomainDNSRelay.routableAnswerAddresses([ip]) == [ip] }
        guard let a = LANAddress(ip), let g = LANAddress("2000::") else { return false }
        return a.belongs(to: g, prefix: 3)
    }

    private static func string(_ e: Endpoint) -> String {
        e.ip.contains(":") ? "[\(e.ip)]:\(e.port)" : "\(e.ip):\(e.port)"
    }

    private static func validated(_ strings: [String]) -> [Endpoint] {
        var seen = Set<String>()
        var result: [Endpoint] = []
        for raw in strings {
            guard raw.utf8.count <= 64, !raw.utf8.contains(0),
                  let ip = KillSwitchRules.address(fromEndpoint: raw), publicEndpoint(ip),
                  let colon = raw.lastIndex(of: ":"), let port = UInt16(raw[raw.index(after: colon)...]),
                  ![0, 53, 853].contains(port),
                  string(.init(ip, port, .udp)) == raw,
                  let canonical = DenyOnlyPF.canonical(ip) else { continue }
            let e = Endpoint(canonical, port, .udp)
            if seen.insert(string(e)).inserted { result.append(e) }
            if result.count == 32 { break }
        }
        return result.sorted { ($0.ip, $0.port) < ($1.ip, $1.port) }
    }

    static func candidates(in data: Data, nodeID: String) -> [Endpoint] {
        guard !nodeID.isEmpty,
              let map = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any],
              let peers = map["Peers"] as? [[String: Any]] else { return [] }
        let selected = peers.filter { $0["StableID"] as? String == nodeID }
        guard selected.count == 1, let raw = selected[0]["Endpoints"] as? [String] else { return [] }
        return validated(raw)
    }

    static func readNetmap(nodeID: String) -> [Endpoint] {
        guard !nodeID.isEmpty else { return [] }
        let inspector = NetworkInspector(runner: InMemoryNetmapRunner())
        guard let reply = inspector.runTailscaleCommand(["debug", "netmap"]), reply.succeeded else { return [] }
        return candidates(in: Data(reply.stdout.utf8), nodeID: nodeID)
    }

    func cached(for nodeID: String?, now: Date = Date()) -> [Endpoint] {
        guard let nodeID, !nodeID.isEmpty, let recent, recent.nodeID == nodeID,
              (0..<600).contains(now.timeIntervalSince(recent.observedAt)) else { return [] }
        if let direct = recent.lastDirect, let seen = recent.directAt,
           (0..<600).contains(now.timeIntervalSince(seen)) {
            return Self.validated([direct] + recent.endpoints)
        }
        return Self.validated(recent.endpoints)
    }

    private mutating func remember(_ endpoints: [Endpoint], node: String, now: Date, current: String?) {
        var next = Recent(nodeID: node, observedAt: now, endpoints: endpoints.map(Self.string))
        if let current, let active = Self.validated([current]).first, endpoints.contains(active) {
            next.lastDirect = Self.string(active)
            next.directAt = now
        } else if let old = recent, old.nodeID == node,
                  let seen = old.directAt, (0..<600).contains(now.timeIntervalSince(seen)),
                  Set(next.endpoints).isSubset(of: Set(old.endpoints)) {
            // CurAddr may vanish while Addrs still contains other candidates.
            // An unchanged subset cannot extend the missing tuple's lifetime.
            next.lastDirect = old.lastDirect
            next.directAt = seen
        }
        recent = next
    }

    /// Called under the backend lock both while checking inputs and when preparing
    /// a commit. Neither the lookup timestamp nor the cache age is a PF rule input.
    mutating func resolve(status: KillSwitchTailscaleStatus?, expectedNode: String?,
                          now: Date = Date(), uptime: TimeInterval = ProcessInfo.processInfo.systemUptime,
                          lookup: (String) -> [Endpoint] = SelectedExitReconnect.readNetmap(nodeID:)) -> Grants {
        // Discard the old node's evidence even if the new peer has no
        // usable addresses yet or if this read raced a node switch.
        if let selected = status?.selectedNodeID, !selected.isEmpty {
            if recent?.nodeID != selected { recent = nil }
            if lastLookup?.nodeID != selected { lastLookup = nil }
        }
        if status?.backendState == "NeedsLogin" || status?.backendState == "NeedsMachineAuth" {
            recent = nil
            lastLookup = nil
            return Grants()
        }
        guard let node = expectedNode, (1...128).contains(node.utf8.count), !node.utf8.contains(0) else {
            return Grants()
        }
        // Temporary CLI loss and Stopped do not revoke a known endpoint.
        // Never extend its lifetime from a cache hit or a stopped client.
        if let selected = status?.selectedNodeID, !selected.isEmpty, selected != node { return Grants() }
        guard let status, status.exitNodeSelected, status.selectedNodeID == node,
              status.backendState == "Starting" || status.backendState == "Running" else {
            if status?.backendState == "Stopped" { lastLookup = nil }
            return Grants(reconnect: cached(for: node, now: now))
        }
        let starting = status.backendState == "Starting"
        let advertised = Self.validated(status.selectedEndpointStrings)
        if !advertised.isEmpty {
            remember(advertised, node: node, now: now, current: status.selectedCurrentEndpoint)
            // CurAddr, advertisements, netmap and cache all have exactly
            // the same authority: a public UDP endpoint and nothing more.
            return Grants(reconnect: cached(for: node, now: now))
        }
        // The monitor may check twice in a single tick and much more often
        // during a route change. A new node gets its first lookup immediately.
        // A netmap may first become readable on Starting -> Running.
        if lastLookup?.nodeID != node || (lastLookup?.starting == true && !starting)
            || uptime - (lastLookup?.time ?? 0) >= 10 {
            lastLookup = (node, starting, uptime)
            let candidates = Self.validated(lookup(node).filter { $0.proto == .udp }.map(Self.string))
            if !candidates.isEmpty {
                remember(candidates, node: node, now: now, current: nil)
            }
        }
        return Grants(reconnect: cached(for: node, now: now))
    }
}

/// A netmap can contain private keys and unrelated peers. Keep stdout off disk,
/// discard stderr, and use one deadline for all CLI attempts, including su.
private struct InMemoryNetmapRunner: CommandRunning {
    private let deadline = DispatchTime.now() + .milliseconds(1500)

    func run(_ executable: String, arguments: [String]) -> CommandResult {
        func result(_ code: Int32, _ output: String = "") -> CommandResult {
            CommandResult(executable: executable, arguments: arguments, stdout: output, stderr: "", exitCode: code)
        }
        // A privileged helper must read the console user's map, never a
        // different account's via NetworkInspector's direct CLI fallback.
        if geteuid() == 0 && executable == "/usr/bin/env" { return result(127) }
        guard DispatchTime.now() < deadline else { return result(124) }
        let task = Process()
        let pipe = Pipe()
        let exit = DispatchSemaphore(value: 0)
        task.executableURL = URL(fileURLWithPath: executable)
        task.arguments = arguments
        task.standardOutput = pipe
        task.standardError = FileHandle.nullDevice
        task.standardInput = FileHandle.nullDevice
        task.terminationHandler = { _ in exit.signal() }
        let fd = pipe.fileHandleForReading.fileDescriptor
        defer { try? pipe.fileHandleForReading.close() }
        guard fcntl(fd, F_SETFL, O_NONBLOCK) == 0 else { return result(1) }
        do { try task.run() } catch { return result(127) }
        try? pipe.fileHandleForWriting.close()
        defer { if task.isRunning { _ = kill(task.processIdentifier, SIGKILL) } }
        var data = Data()
        var buffer = [UInt8](repeating: 0, count: 16384)
        var event = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
        while true {
            let now = DispatchTime.now()
            guard now < deadline else { return result(124) }
            let ms = Int32((deadline.uptimeNanoseconds - now.uptimeNanoseconds) / 1_000_000)
            let ready = poll(&event, 1, max(1, ms))
            if ready < 0 && errno == EINTR { continue }
            guard ready > 0 else { return result(124) }
            let n = buffer.withUnsafeMutableBytes { Darwin.read(fd, $0.baseAddress, $0.count) }
            if n == 0 { break }
            if n < 0 && (errno == EINTR || errno == EAGAIN) { continue }
            guard n > 0, data.count + n <= 8 * 1024 * 1024 else { return result(1) }
            data.append(contentsOf: buffer.prefix(n))
        }
        guard exit.wait(timeout: deadline) == .success else { return result(124) }
        guard task.terminationStatus == 0 else { return result(task.terminationStatus) }
        guard let output = String(data: data, encoding: .utf8) else { return result(1) }
        return result(0, output)
    }
}
