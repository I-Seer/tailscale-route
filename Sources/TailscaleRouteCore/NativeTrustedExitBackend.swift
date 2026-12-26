import Darwin
import Foundation

/// The real macOS packet boundary for 防直连保护. Constructing it performs no PF, DNS or
/// network operation. It owns exactly one anchor; every rule in it can only deny.
///
/// Layout: the owned anchor holds one pointer rule (`anchor "g75_<id>" all`). Each
/// ruleset is loaded into a fresh, unreferenced child first, read back, and becomes
/// effective by replacing that single pointer. The rules do not depend on whether the
/// exit node answers: anything not approved is always kept off the physical network.
final class NativeTrustedExitBackend: @unchecked Sendable {
    struct Refusal: LocalizedError { let reason: String; var errorDescription: String? { reason } }
    struct Receipt: Codable {
        var blocking: Bool
        var pfToken: String?
        var acquisitionUncertain: Bool?
        var generation: UUID?
        var digest: String?
        var anchorName: String?
    }
    private struct Staged {
        let slot: PFSlotCleanup
        var name: String { slot.candidate }
        var program: DenyOnlyPFProgram
        let expected: [String: [String]]
        let digest: String
    }
    private struct ReconnectCache: Codable {
        struct Entry: Codable { let ip: String; let port: UInt16; let tcp: Bool }
        var stable: [Entry]
        // Older files may include unbound or whole-server grants.
        // The decoder ignores those fields. Never write them back.
        var recent: SelectedExitReconnect.Recent?
    }

    private let runner: any CommandRunning
    private let inspector: NetworkInspector
    private let paths: TailscaleRoutePaths
    private let anchor = PFCoexistenceEvidence.own
    private let journalURL: URL
    private let cacheURL: URL
    private let runtimeURL = URL(fileURLWithPath: "/var/run/tailscale-route-trusted-pf.json")
    private let recoveryDirectory: URL?
    private let verifiedDNSUID: @Sendable () -> uid_t?
    private let lock = NSRecursiveLock()

    private var prepared: TrustedExitBoundaryEvidence?
    // Local identity, not exit-node liveness, establishes the tunnel exemption.
    private var tunnelIdentity = LocalTunnelIdentity()
    private var active: Staged?
    private var token: String?
    private var started = false
    /// Existing connections still have to be cleared after rules were narrowed.
    private var flushPending = false
    private var stableReconnect: [GuardPFPreview.Endpoint] = []
    private var exitReconnect = SelectedExitReconnect()
    private var savedObservation: Date?
    private var selectedGrants = SelectedExitReconnect.Grants()
    private var coexistenceWarning: String?
    private var rejectionRecorder: RejectedConnectionRecorder?
    private var rejectionRuleLogging = false
    private var rejectionFailure: String?

    init(paths: TailscaleRoutePaths, runner: any CommandRunning, recoveryDirectory: URL?,
         verifiedDNSUID: @escaping @Sendable () -> uid_t? = { SplitDNSIdentity.verifiedUID() }) {
        self.paths = paths; self.runner = runner; inspector = NetworkInspector(runner: runner)
        self.verifiedDNSUID = verifiedDNSUID
        journalURL = paths.root.appendingPathComponent("trusted-exit-intent.json")
        cacheURL = paths.root.appendingPathComponent("trusted-exit-reconnect.json")
        self.recoveryDirectory = recoveryDirectory
    }

    /// Observation-only copy of the already obtained candidate evidence; never
    /// runs PF, DNS, or Tailscale commands just to feed the independent observer.
    func packetObservationEvidence(generation: UUID) -> TrustedExitBoundaryEvidence? {
        lock.lock(); defer { lock.unlock() }
        guard prepared?.generation == generation else { return nil }
        return prepared
    }

    var driver: TrustedExitCommitDriver {
        TrustedExitCommitDriver(evidence: { [weak self] snapshot, mode in
            guard let self else { throw Refusal(reason: "可信出口控制器不可用") }
            return try self.prepare(snapshot, mode)
        }, replaceAndReadBack: { [weak self] program, generation, flush in
            guard let self else { throw Refusal(reason: "可信出口控制器不可用") }
            return try self.replace(program, generation: generation, flush: flush)
        }, addDirect: { [weak self] addresses in
            guard let self else { throw Refusal(reason: "可信出口控制器不可用") }
            try self.addDirect(addresses)
        }, emergencyRelease: { [weak self] in
            guard let self else { throw Refusal(reason: "可信出口控制器不可用") }
            try self.release()
        }, rejectionLogUnit: { [weak self] in
            guard let self else { return nil }
            self.lock.lock(); defer { self.lock.unlock() }
            return self.rejectionRuleLogging ? self.rejectionRecorder?.unit : nil
        })
    }

    // MARK: - Optional logging, independent of the protection policy

    func rejectionLoggingStatus() -> RejectedConnectionLogStatus {
        lock.lock(); defer { lock.unlock() }
        if let recorder=rejectionRecorder { return recorder.status(rulesLogging:rejectionRuleLogging) }
        return .init(active:false,rulesLogging:rejectionRuleLogging,written:0,kernelDropped:nil,
            message:rejectionFailure ?? "未开启（仅当前 Helper 会话；不会自动恢复采集）",
            path:paths.root.appendingPathComponent("rejected-connections/rejected.jsonl").path)
    }

    /// Privacy-off never waits for a healthy policy; stop capture first, then
    /// remove the observation attribute when the current generation is verified.
    func stopRejectionCapture() {
        lock.lock(); defer { lock.unlock() }
        rejectionRecorder?.stop(); rejectionRecorder=nil
        if rejectionRuleLogging { rejectionFailure="采集已停止；等待稳定策略后清除日志标记" }
    }

    /// Under the policy authority lock, and only on an already-verified active
    /// generation. Reuse the existing transaction, including every current
    /// live address table. No policy re-derivation, route update or state flush.
    func setRejectionLogging(_ enabled: Bool, generation: UUID) throws -> TrustedExitReceipt {
        lock.lock(); defer { lock.unlock() }
        try rootStorageReady()
        guard let current=active, started, !flushPending, try pfIsEnabled(),
              let token, try tokenIsReferenced(token),
              Self.pointerName(try rules(ofTopAnchor: anchor)) == current.name else {
            throw Refusal(reason:"当前保护尚未稳定确认，保持原策略，未变更日志")
        }
        try validateKernel(current)
        if enabled == rejectionRuleLogging {
            if enabled && rejectionRecorder?.status(rulesLogging:true).active != true {
                throw Refusal(reason:"采集器异常；请先关闭日志，再重新开启")
            }
            return receipt(current,generation)
        }
        var newRecorder: RejectedConnectionRecorder?
        if enabled { newRecorder=try RejectedConnectionRecorder(paths:paths,runner:runner) }
        let unit = enabled ? newRecorder?.unit : nil
        let nextProgram=current.program.withRejectedLogging(unit:unit)
        // The only permitted textual difference after removing log attributes
        // is none, including all domain addresses added in place.
        guard current.program.withRejectedLogging(unit:nil).text == nextProgram.withRejectedLogging(unit:nil).text else {
            newRecorder?.stop(); throw Refusal(reason:"候选包含非日志变化，已拒绝")
        }
        let staged: Staged
        do { staged=try stage(nextProgram) }
        catch { newRecorder?.stop(); throw error }
        do {
            guard staged.slot.previous == current.name else {
                throw Refusal(reason:"日志切换前的保护规则已变化，保留现状")
            }
            try publish(staged)
        } catch {
            // Never clear a possibly-active generation or attempt a state flush.
            if let pointer=try? Self.pointerName(rules(ofTopAnchor:anchor)), pointer == current.name {
                clearSlot(staged.name, whileParentIs: staged.slot.previous)
                newRecorder?.stop()
            } else {
                // Both candidates deny exactly the same packets, but the
                // current pointer could not be confirmed. Do not collect on
                // ambiguous activation and do not clear either ruleset.
                newRecorder?.stop()
                rejectionFailure="日志切换不能确认；原拒绝语义不变，请本机核对"
            }
            throw error
        }
        // Publication and verification succeeded. Commit logging state only now.
        active=staged
        if enabled {
            rejectionRecorder=newRecorder; rejectionRuleLogging=true
            newRecorder?.start()
        } else {
            rejectionRuleLogging=false; rejectionRecorder?.stop(); rejectionRecorder=nil
        }
        rejectionFailure=nil
        clearSlot(staged.slot.previous, whileParentIs: staged.name)
        try saveReceipt(generation:generation,digest:staged.digest)
        return receipt(staged,generation)
    }

    // MARK: - pfctl helpers

    private func pf(_ args: [String]) throws -> String {
        let r = runner.run("/sbin/pfctl", arguments: args)
        guard r.succeeded else { throw Refusal(reason: "PF 操作失败 [\(args.prefix(6).joined(separator: " "))]：\(r.failureReason)") }
        return r.stdout
    }
    private func lines(_ text: String) -> [String] { PFCoexistenceEvidence.lines(text) }
    private func children(_ scope: String) throws -> [String] {
        try PFCoexistenceEvidence.children(scope, read: { try self.pf($0) })
    }
    /// Rules of an anchor that may not exist yet. A failed read of an anchor that is
    /// listed by its parent is an error; of an absent anchor it means "no rules".
    private func rules(ofTopAnchor name: String) throws -> [String] {
        let r = runner.run("/sbin/pfctl", arguments: ["-a", name, "-sr"])
        if r.succeeded { return lines(r.stdout) }
        guard try !children("com.apple").contains(name) else {
            throw Refusal(reason: "无法读取 PF 锚点 \(name)：\(r.failureReason)")
        }
        return []
    }
    private static func pointerName(_ rules: [String]) -> String? {
        PFSlotCleanup.pointerName(rules)
    }
    private func fullScope(_ name: String, _ scope: String) -> String {
        anchor + "/" + name + (scope.isEmpty ? "" : "/" + scope)
    }
    private static func accountName(_ uid: uid_t) -> String? {
        var account = passwd()
        var found: UnsafeMutablePointer<passwd>?
        var bytes = [CChar](repeating: 0, count: 16_384)
        return bytes.withUnsafeMutableBufferPointer { buffer in
            guard getpwuid_r(uid, &account, buffer.baseAddress, buffer.count, &found) == 0,
                  found != nil, account.pw_uid == uid, let name = account.pw_name else { return nil }
            return String(cString: name)
        }
    }

    /// pfctl may print a UID as a local account name. Only normalize the
    /// name for this exact verified UID, preserving every other token.
    static func normalizedDNSOwner(_ rule: String, uid: uid_t?, account: String?) throws -> String {
        guard let marker = rule.range(of: " user != ") else {
            return rule.replacingOccurrences(of: " user = unknown", with: " user unknown")
        }
        let value = rule[marker.upperBound...].prefix { !$0.isWhitespace }
        guard let uid = DenyOnlyPF.allowedDNSUID(uid), !value.isEmpty,
              value != "root", value != "unknown",
              value == String(uid) || (uid_t(value) == nil && String(value) == account) else {
            throw Refusal(reason: "DNS 服务身份与防火墙规则不符")
        }
        return rule.replacingCharacters(in: value.startIndex..<value.endIndex, with: String(uid))
    }

    private func canonicalRules(_ output: String, dryRun: Bool = false, dnsUID: uid_t?) throws -> [String] {
        var statements: [String] = []
        let name = output.contains(" user != ") ? dnsUID.flatMap(Self.accountName) : nil
        for line in lines(output) {
            let s = line.replacingOccurrences(of: #"^@[0-9]+\s+"#, with: "", options: .regularExpression)
            // Parse output for one exact scope, never a flattened recursive dump.
            if dryRun && (s.hasPrefix("table <") || s.hasPrefix("Loading anchor ")) { continue }
            guard s.hasPrefix("anchor ") || (s.hasPrefix("block ") && s.split(separator: " ").contains("quick")),
                  !s.contains("{"), !s.contains("}") else {
                throw Refusal(reason: "规则读回含未知语句或非否决动作")
            }
            statements.append(try Self.normalizedDNSOwner(s, uid: dnsUID, account: name))
        }
        return statements
    }
    private func tokenIsReferenced(_ token: String) throws -> Bool {
        try pf(["-s", "References"]).split(whereSeparator: { !$0.isNumber }).contains(Substring(token))
    }
    private func pfIsEnabled() throws -> Bool { try pf(["-s", "info"]).contains("Status: Enabled") }

    /// `-E` is reference counted: it enables PF when needed and never disturbs others.
    private func ensurePFReference() throws {
        if let token, try tokenIsReferenced(token), try pfIsEnabled() { return }
        let r = runner.run("/sbin/pfctl", arguments: ["-E"])
        guard r.succeeded, let own = KillSwitchController.parseToken(r.stdout + "\n" + r.stderr) else {
            throw Refusal(reason: "未能启用 PF：\(r.failureReason)")
        }
        token = own
        guard try pfIsEnabled() else { throw Refusal(reason: "PF 未处于启用状态") }
    }

    /// Clears PF's table of existing connections, so each one is evaluated again by the
    /// rules now in force. Connections that are still permitted continue.
    private func flushStates() {
        let r = runner.run("/sbin/pfctl", arguments: ["-F", "states"])
        flushPending = !r.succeeded
    }

    // MARK: - Records

    private func rootStorageReady() throws {
        guard geteuid() == 0, paths.root.standardizedFileURL == TailscaleRoutePaths.system.root.standardizedFileURL,
              let attrs = try? FileManager.default.attributesOfItem(atPath: paths.root.path),
              attrs[.type] as? FileAttributeType == .typeDirectory,
              (attrs[.ownerAccountID] as? NSNumber)?.uint32Value == 0,
              let perms = (attrs[.posixPermissions] as? NSNumber)?.uint16Value, perms & 0o022 == 0
        else { throw Refusal(reason: "策略目录不安全或不可用，拒绝加载 PF 规则") }
        guard !FileManager.default.fileExists(atPath: paths.root.appendingPathComponent("kill-switch-emergency-hold").path)
        else { throw Refusal(reason: "仍处于本机应急暂停") }
    }
    /// Without the bundled recovery script a failed App could not be recovered locally.
    var policyGroup: String? {
        guard let contents = recoveryDirectory?.deletingLastPathComponent().deletingLastPathComponent(),
              let bundle = Bundle(url: contents.deletingLastPathComponent()),
              bundle.bundleIdentifier == "com.tailscale-route.app",
              let group = bundle.object(forInfoDictionaryKey: "LANPolicyGroup") as? String,
              group.range(of: #"^[A-Z0-9]{10}\.com\.tailscale-route\.lan-policy$"#, options: .regularExpression) != nil
        else { return nil }
        return group
    }
    private func recoveryReady() throws {
        guard let recoveryDirectory else { throw Refusal(reason: "缺少随包的本机恢复组件") }
        for file in ["recover-network.sh", "recover-owned-pf.sh", "resume-after-recovery.sh"] {
            guard FileManager.default.isExecutableFile(atPath: recoveryDirectory.appendingPathComponent(file).path)
            else { throw Refusal(reason: "本机恢复组件不完整：\(file)") }
        }
    }
    /// Written before anything is loaded, so the recovery script always knows the anchor.
    private func saveReceipt(generation: UUID?, digest: String?) throws {
        let receipt = Receipt(blocking: true, pfToken: token, acquisitionUncertain: false,
                              generation: generation, digest: digest, anchorName: anchor)
        try JSONEncoder().encode(receipt).write(to: runtimeURL, options: .atomic)
        let boot = runner.run("/usr/sbin/sysctl", arguments: ["-n", "kern.boottime"])
        let bootText = boot.stdout.trimmingCharacters(in: .whitespacesAndNewlines)
        guard boot.succeeded, !bootText.isEmpty else { throw Refusal(reason: "未能确认本次系统启动时间") }
        try JSONEncoder().encode(["state": "pending-or-active", "anchor": anchor, "boot": bootText])
            .write(to: journalURL, options: .atomic)
    }

    /// Activation must never clear a live older policy just to make room
    /// for its successor. Explicit release is a separate operation.
    static func handleLegacyAnchor(explicitRelease: Bool, read: () throws -> [String],
                                   clear: () throws -> Void) throws {
        guard try !read().isEmpty else { return }
        guard explicitRelease else {
            throw Refusal(reason: "旧版保护规则仍在运行。请先用旧版主动退出或明确执行应急清理，再启用新保护")
        }
        try clear()
        guard try read().isEmpty else { throw Refusal(reason: "旧版保护规则仍未清除") }
    }

    private func handleLegacyAnchor(explicitRelease: Bool) throws {
        try Self.handleLegacyAnchor(explicitRelease: explicitRelease,
            read: { try rules(ofTopAnchor: KillSwitchRules.anchor) },
            clear: { _ = try pf(["-a", KillSwitchRules.anchor, "-F", "rules"]) })
    }

    private func adoptReference() {
        if let data = try? Data(contentsOf: runtimeURL),
           let receipt = try? JSONDecoder().decode(Receipt.self, from: data),
           receipt.anchorName == anchor, let old = receipt.pfToken, (try? tokenIsReferenced(old)) == true {
            token = old
        }
    }

    /// Continue after a Helper restart (rules still loaded) or a reboot (rules gone).
    /// Rules already in the kernel stay effective until the first new pointer replaces them.
    private func adoptExisting() throws {
        try handleLegacyAnchor(explicitRelease: false)
        adoptReference()
        // A Helper that crashed while logging leaves its pseudo-interface behind.
        RejectedLogInterface.system.removeLeftover(runner: runner)
        loadReconnectCache()
    }

    // MARK: - Tailscale reconnect endpoints

    private static func publicEndpoint(_ ip: String) -> Bool {
        SelectedExitReconnect.publicEndpoint(ip)
    }
    private static func unique(_ endpoints: [GuardPFPreview.Endpoint]) -> [GuardPFPreview.Endpoint] {
        var seen = Set<String>()
        return endpoints.filter { seen.insert($0.ip + "|" + String($0.port) + "|" + $0.proto.rawValue).inserted }
    }

    /// A successful empty AAAA (or A) answer is fine. An actual query
    /// failure must not replace an already usable cache with a partial set.
    static func bootstrapEndpoints(relays: [GuardPFPreview.Endpoint], controlHosts: Set<String>,
                                   retainingCache: Bool,
                                   resolve: (String, String) -> [String]?) -> [GuardPFPreview.Endpoint]? {
        let verified = relays.filter { publicEndpoint($0.ip) && ![0, 53, 853].contains($0.port) }
        guard verified.contains(where: { $0.proto == .tcp }), !controlHosts.isEmpty else { return nil }
        var control: [GuardPFPreview.Endpoint] = []
        for host in controlHosts.sorted() {
            let before = control.count
            for type in ["A", "AAAA"] {
                guard let ips = resolve(host, type) else {
                    if retainingCache { return nil }
                    continue
                }
                control += ips.filter { publicEndpoint($0) && $0.contains(":") == (type == "AAAA") }
                    .map { .init($0, 443, .tcp) }
            }
            guard control.count > before else { return nil }
        }
        let endpoints = unique(verified + control)
        guard endpoints.count <= 4096 - 32 else { return nil }
        return endpoints.sorted { ($0.ip, $0.port, $0.proto.rawValue) < ($1.ip, $1.port, $1.proto.rawValue) }
    }

    /// DERP relays plus control/login servers. Nil when either part is unavailable.
    private func readStableEndpoints(retainingCache: Bool = false) -> [GuardPFPreview.Endpoint]? {
        var relays: [GuardPFPreview.Endpoint] = []
        if let map = inspector.runTailscaleCommand(["debug", "derp-map"]), map.succeeded,
           let root = (try? JSONSerialization.jsonObject(with: Data(map.stdout.utf8))) as? [String: Any],
           let regions = root["Regions"] as? [String: Any] {
            for region in regions.values {
                guard let region = region as? [String: Any], let nodes = region["Nodes"] as? [[String: Any]] else { continue }
                for node in nodes {
                    // Zero means "default port" in Tailscale's DERP map.
                    let derp = (node["DERPPort"] as? Int).flatMap { $0 == 0 ? nil : $0 } ?? 443
                    let stun = (node["STUNPort"] as? Int).flatMap { $0 == 0 ? nil : $0 } ?? 3478
                    for key in ["IPv4", "IPv6"] {
                        guard let ip = node[key] as? String, Self.publicEndpoint(ip) else { continue }
                        if node["STUNOnly"] as? Bool != true, let port = UInt16(exactly: derp), port != 53, port != 853 {
                            relays.append(.init(ip, port, .tcp))
                        }
                        if let port = UInt16(exactly: stun), port != 53, port != 853 {
                            relays.append(.init(ip, port, .udp))
                        }
                    }
                }
            }
        }
        guard !relays.isEmpty else { return nil }
        let preferences = inspector.readTailscalePreferences().preferences
        guard preferences != nil || !retainingCache else { return nil }
        let controlHost = preferences?.controlURL.flatMap { URL(string: $0)?.host } ?? "controlplane.tailscale.com"
        return Self.bootstrapEndpoints(relays: relays, controlHosts: [controlHost, "login.tailscale.com"],
                                       retainingCache: retainingCache) { host, type in
            let reply = runner.run("/usr/bin/dig", arguments: ["+time=1", "+tries=1", "+short", "-q", host, "-t", type])
            return reply.succeeded ? lines(reply.stdout) : nil
        }
    }
    private func loadReconnectCache() {
        guard let data = try? Data(contentsOf: cacheURL),
              let cache = try? JSONDecoder().decode(ReconnectCache.self, from: data) else { return }
        func decode(_ entries: [ReconnectCache.Entry]) -> [GuardPFPreview.Endpoint] {
            entries.prefix(4096).filter { Self.publicEndpoint($0.ip) && KillSwitchRules.isAddressLiteral($0.ip) && ![0, 53, 853].contains($0.port) }
                .map { .init($0.ip, $0.port, $0.tcp ? .tcp : .udp) }
        }
        let stable = decode(cache.stable)
        if stableReconnect.isEmpty, stable.count == cache.stable.count, stable.count <= 4096 - 32,
           stable.contains(where: { $0.proto == .tcp && $0.port == 443 }) {
            stableReconnect = stable
        }
        if exitReconnect.recent == nil { exitReconnect = SelectedExitReconnect(recent: cache.recent) }
    }
    private func saveReconnectCache() {
        func encode(_ endpoints: [GuardPFPreview.Endpoint]) -> [ReconnectCache.Entry] {
            endpoints.map { .init(ip: $0.ip, port: $0.port, tcp: $0.proto == .tcp) }
        }
        let cache = ReconnectCache(stable: encode(stableReconnect), recent: exitReconnect.recent)
        if let data = try? JSONEncoder().encode(cache), (try? data.write(to: cacheURL, options: .atomic)) != nil {
            savedObservation = cache.recent?.observedAt
        }
    }
    /// A failed read never replaces the usable cache or starts a 6-hour wait.
    func refreshStableEndpoints() -> Bool? {
        guard let epoch = lock.withLock({ started ? prepared?.generation : nil }),
              let fresh = readStableEndpoints(retainingCache: true) else { return nil }
        lock.lock(); defer { lock.unlock() }
        guard started, epoch == prepared?.generation else { return nil }
        guard fresh != stableReconnect else { return false }
        stableReconnect = fresh
        saveReconnectCache()
        return started
    }
    /// True when the exit node's endpoints or this Mac's own prefixes differ from the
    /// ones in the loaded rules.
    func inputsChanged(_ status: KillSwitchTailscaleStatus?) -> Bool {
        lock.lock(); defer { lock.unlock() }
        guard started, let prepared, let physical = prepared.physical.first else { return false }
        if !prepared.helperDNS.isEmpty, DenyOnlyPF.allowedDNSUID(verifiedDNSUID()) != prepared.dnsUID {
            return true
        }
        if let prefixes = try? DenyOnlyPF.physicalPrefixes(interface: physical), prefixes != prepared.physicalPrefixes[physical] {
            return true
        }
        let binding = tunnelIdentity.resolve(reported: status?.selfAddresses ?? [],
            hint: nil, preferred: nil, interfaces: KillSwitchController.tunnelInterfaces(selfAddresses:))
        if let binding, binding != prepared.tunnel { return true }
        if let old = prepared.tunnel, binding == nil, if_nametoindex(old) != 0 {
            // A different virtual adapter may reuse a previous interface name.
            // Do not keep an exemption for an interface that has lost our IP.
            return true
        }
        let next = exitReconnect.resolve(status: status, expectedNode: prepared.nodeID)
        guard next == selectedGrants else { return true }
        // Keep a long-running, unchanged peer's disk cache useful on restart.
        // Only a new observation can advance the timestamp, never a cache hit.
        if let previous = savedObservation, let fresh = exitReconnect.recent?.observedAt,
           fresh.timeIntervalSince(previous) >= 300 { saveReconnectCache() }
        return false
    }

    // MARK: - Commit

    private func prepare(_ s: NetworkPolicyAuthority.Snapshot, _ mode: NetworkPolicyAuthority.LANMode) throws -> TrustedExitBoundaryEvidence {
        lock.lock(); defer { lock.unlock() }
        try rootStorageReady()
        guard mode == .nativePermissions else { throw Refusal(reason: "严格应用签名过滤尚未独立验收") }
        if !started { try recoveryReady(); try adoptExisting() }
        guard let topology = s.topology, let physical = topology.physicalInterface, if_nametoindex(physical) != 0 else {
            throw Refusal(reason: "当前没有可用的物理网络")
        }
        // The rules only take effect when the main ruleset evaluates com.apple/*.
        let main = lines(try pf(["-sr"]))
        guard main.contains(#"anchor "com.apple/*" all"#) || main.contains(#"anchor "com.apple/*""#) else {
            throw Refusal(reason: "系统 PF 主规则没有引用 com.apple/*，规则不会生效；不改写系统主规则")
        }
        let status = inspector.runTailscaleCommand(["status", "--json"]).flatMap { result in
            result.succeeded ? KillSwitchTailscaleStatus.parse(Data(result.stdout.utf8)) : nil
        }
        let tunnel = tunnelIdentity.resolve(reported: status?.selfAddresses ?? [],
            hint: topology.tailscaleAddress, preferred: topology.tailscaleInterface,
            interfaces: KillSwitchController.tunnelInterfaces(selfAddresses:))
        selectedGrants = exitReconnect.resolve(status: status, expectedNode: s.selectedNodeID)
        if stableReconnect.isEmpty {
            guard let fresh = readStableEndpoints() else {
                throw Refusal(reason: "还没有 Tailscale 登录服务器和中继的地址；请先连接一次 Tailscale")
            }
            stableReconnect = fresh
        }
        saveReconnectCache()
        do {
            try PFCoexistenceEvidence.verify(read: { try self.pf($0) })
            coexistenceWarning = nil
        } catch { coexistenceWarning = error.localizedDescription }
        let prefixes = try DenyOnlyPF.physicalPrefixes(interface: physical)
        let dhcpResult = runner.run("/usr/sbin/ipconfig", arguments: ["getoption", physical, "server_identifier"])
        let dhcp = dhcpResult.stdout.trimmingCharacters(in: .whitespacesAndNewlines)
        let dns = s.configuration.enabled && !s.configuration.domainNames.isEmpty ? s.configuration.effectiveDNSServers : []
        guard dns.allSatisfy(KillSwitchRules.isAddressLiteral) else { throw Refusal(reason: "临时域名的 DNS 服务器不是有效地址") }
        let evidence = TrustedExitBoundaryEvidence(generation: s.generation, fingerprint: topology.fingerprint,
            nodeID: s.selectedNodeID, physical: [physical], physicalPrefixes: [physical: prefixes],
            dhcpServers: dhcpResult.succeeded && KillSwitchRules.isAddressLiteral(dhcp) ? [physical: dhcp] : [:],
            unprovedStateCount: 0, tunnel: tunnel, reconnect: Self.unique(stableReconnect + selectedGrants.reconnect),
            helperDNS: dns, nativeLANCeilingVerified: true, recoveryVerified: true,
            parentOrderAndStateVerified: true, helperDNSAndReconnectScoped: true, signedIdentityVerified: false,
            verifiedLocalAddresses: tunnelIdentity.addresses,
            dnsUID: dns.isEmpty ? nil : DenyOnlyPF.allowedDNSUID(verifiedDNSUID()))
        prepared = evidence
        return evidence
    }

    /// Load a ruleset into a child that nothing references, and read it back.
    private func stage(_ program: DenyOnlyPFProgram) throws -> Staged {
        let slot = try PFSlotCleanup(parentRules: rules(ofTopAnchor: anchor), active: active?.name)
        let name = slot.candidate
        let directory = paths.root.appendingPathComponent("deny-candidate-" + UUID().uuidString, isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        defer { try? FileManager.default.removeItem(at: directory) }
        let files = try program.writeFiles(in: directory)
        // Canonicalize every scope separately: cannot infer ownership from flattened output.
        var expected: [String: [String]] = [:]
        for (scope, file) in files {
            let output = try pf(["-n", "-v", "-o", "none", "-a", fullScope(name, scope), "-f", file.path])
            let rules = try canonicalRules(output, dryRun: true, dnsUID: program.dnsUID)
            let denials = (program.scopeRules[scope] ?? []).filter { $0.hasPrefix("block ") }.count
            let logCount = (program.scopeRules[scope] ?? []).filter { $0.contains(" log (user, to pflog") }.count
            let readbackLogCount = rules.filter { $0.hasPrefix("block ") && $0.contains(" log ") && $0.contains("user") && $0.contains("pflog") }.count
            guard readbackLogCount >= logCount,
                  rules.filter({ $0.hasPrefix("block ") }).count >= denials,
                  rules.filter({ $0.hasPrefix("anchor ") }).count == program.childNames[scope]?.count ?? 0 else {
                throw Refusal(reason: "PF 规范化输出缺少规则")
            }
            expected[scope] = rules
        }
        guard PFSlotCleanup.matches(try rules(ofTopAnchor: anchor), expected: slot.previous) else {
            throw Refusal(reason: "暂存前的保护规则已变化，未写入候选")
        }
        do {
            // One load per level: macOS pfctl accepts "load anchor" lines below -a but loads
            // nothing into the children, without reporting an error.
            for scope in files.keys.sorted() {
                guard let file = files[scope] else { continue }
                _ = try pf(["-o", "none", "-a", fullScope(name, scope), "-f", file.path])
            }
            let staged = Staged(slot: slot, program: program, expected: expected, digest: TrustedExitReceipt.digest(program.text))
            try validateKernel(staged)
            return staged
        } catch {
            clearSlot(name, whileParentIs: slot.previous)
            throw error
        }
    }

    /// The only step that changes which ruleset is in force.
    private func publish(_ staged: Staged) throws {
        let file = paths.root.appendingPathComponent("deny-pointer-" + UUID().uuidString + ".pf")
        defer { try? FileManager.default.removeItem(at: file) }
        try Data("anchor \"\(staged.name)\" all\n".utf8).write(to: file, options: .withoutOverwriting)
        try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: file.path)
        guard PFSlotCleanup.matches(try rules(ofTopAnchor: anchor), expected: staged.slot.previous) else {
            throw Refusal(reason: "切换前的保护规则已变化，未替换当前规则")
        }
        if let uid = staged.program.dnsUID, DenyOnlyPF.allowedDNSUID(verifiedDNSUID()) != uid {
            throw Refusal(reason: "切换前 DNS 服务身份已变化，等待重新核对")
        }
        _ = try pf(["-o", "none", "-a", anchor, "-f", file.path])
        guard Self.pointerName(try rules(ofTopAnchor: anchor)) == staged.name else {
            throw Refusal(reason: "切换后的规则读回不一致")
        }
    }

    private func replace(_ program: DenyOnlyPFProgram, generation: UUID, flush: Bool) throws -> TrustedExitReceipt {
        lock.lock(); defer { lock.unlock() }
        guard let issued = prepared, issued.generation == generation else { throw Refusal(reason: "预检结果已过期") }
        try rootStorageReady()
        try saveReceipt(generation: generation, digest: nil)
        let first = !started
        let oldDNSUID = active?.program.dnsUID
        let revokedDNS = oldDNSUID != nil && oldDNSUID != program.dnsUID
        started = true
        try ensurePFReference()
        try saveReceipt(generation: generation, digest: nil)
        let next = try stage(program)
        do { try publish(next) } catch {
            // Remove the candidate only when it is certainly not the one in force.
            clearSlot(next.name, whileParentIs: next.slot.previous)
            throw error
        }
        active = next
        // A normal verified policy replacement can finish removing a stale
        // logging-only flag after the recorder was explicitly stopped.
        if rejectionRecorder == nil { rejectionRuleLogging=false; rejectionFailure=nil }
        if flush || first || flushPending || revokedDNS { flushStates() }
        clearSlot(next.slot.previous, whileParentIs: next.name)
        try saveReceipt(generation: generation, digest: next.digest)
        return receipt(next, generation)
    }

    private func receipt(_ staged: Staged, _ generation: UUID) -> TrustedExitReceipt {
        TrustedExitReceipt(generation: generation, digest: staged.digest, effectiveBoundaryVerified: true,
                           onlyNewFlows: flushPending, unprovedStateCount: flushPending ? 1 : 0)
    }

    private func addDirect(_ addresses: [String]) throws {
        lock.lock(); defer { lock.unlock() }
        guard started, var current = active else { throw Refusal(reason: "防直连保护规则尚未加载") }
        let values = current.program.directIPv4Updates(addresses)
        guard !values.isEmpty else { return }
        // Recorded per table, so the readback check stays exact even if one add fails.
        defer { active = current }
        for index in current.program.tables.indices where current.program.tables[index].followsDirectIPv4 {
            let table = current.program.tables[index]
            let missing = values.subtracting(table.members)
            guard !missing.isEmpty else { continue }
            guard table.members.count + missing.count <= 16_384 else { throw Refusal(reason: "直连地址数量异常") }
            _ = try pf(["-a", fullScope(current.name, table.scope), "-t", table.name, "-T", "add"] + missing.sorted())
            current.program.tables[index].members.formUnion(missing)
        }
    }

    // MARK: - Verification

    private func validateKernel(_ staged: Staged) throws {
        let program = staged.program
        guard Set(staged.expected.keys) == program.anchors.union([""]) else { throw Refusal(reason: "候选规则域不完整") }
        for scope in staged.expected.keys.sorted() {
            let full = fullScope(staged.name, scope)
            let actual = try canonicalRules(pf(["-a", full, "-sr"]), dnsUID: program.dnsUID)
            let wanted = staged.expected[scope] ?? []
            guard actual == wanted else {
                let index = zip(actual, wanted).enumerated().first { $0.element.0 != $0.element.1 }?.offset ?? min(actual.count, wanted.count)
                func line(_ rules: [String]) -> String { index < rules.count ? String(rules[index].prefix(120)) : "无" }
                throw Refusal(reason: "实际规则与预期不一致（\(scope.isEmpty ? "根" : scope) 第 \(index + 1) 条，共 \(actual.count)/\(wanted.count)）：实际 \(line(actual))；预期 \(line(wanted))")
            }
            // A reused slot may list an emptied child more. It is unreachable: the rules
            // compared above are the only references.
            guard try Set((program.childNames[scope] ?? []).map({ full + "/" + $0 })).isSubset(of: children(full)) else {
                throw Refusal(reason: "实际规则层级与预期不一致")
            }
            for table in program.tables where table.scope == scope {
                let rows = lines(try pf(["-a", full, "-t", table.name, "-T", "show"]))
                let canonical = rows.compactMap(DenyOnlyPF.canonical)
                guard canonical.count == rows.count, Set(canonical) == table.members else {
                    throw Refusal(reason: "实际地址表与预期不一致")
                }
            }
        }
    }

    /// Light check: PF on, our reference held, pointer unchanged. Full adds every rule
    /// and table. Returns how many confirmations are still outstanding.
    func audit(full: Bool) throws -> Int {
        lock.lock(); defer { lock.unlock() }
        guard started, let active else { throw Refusal(reason: "规则尚未加载") }
        guard try pfIsEnabled(), let token, try tokenIsReferenced(token) else { throw Refusal(reason: "PF 已被停用") }
        guard Self.pointerName(try rules(ofTopAnchor: anchor)) == active.name else { throw Refusal(reason: "防直连保护规则被改动") }
        if flushPending { flushStates() }
        if full {
            try validateKernel(active)
            do { try PFCoexistenceEvidence.verify(read: { try self.pf($0) }); coexistenceWarning = nil }
            catch { coexistenceWarning = error.localizedDescription }
        }
        return flushPending ? 1 : 0
    }
    /// Another firewall's rule that could be evaluated before ours, if any.
    func warning() -> String? { lock.lock(); defer { lock.unlock() }; return coexistenceWarning }

    // MARK: - Cleanup and release

    private func clearSlot(_ name: String?, whileParentIs pointer: String?) {
        PFSlotCleanup.clear(name, whileParentIs: pointer,
                            readParent: { try self.rules(ofTopAnchor: self.anchor) },
                            run: { try self.pf($0) })
    }

    /// Only for an explicit user exit or recovery. Works after a Helper restart as well.
    private func release() throws {
        lock.lock(); defer { lock.unlock() }
        let files = FileManager.default
        guard geteuid() == 0 else { return }
        try handleLegacyAnchor(explicitRelease: true)
        if !started {
            let recorded = files.fileExists(atPath: journalURL.path) || files.fileExists(atPath: runtimeURL.path)
            let loaded = try !rules(ofTopAnchor: anchor).isEmpty
            guard recorded || loaded else { return }
            adoptReference()
            RejectedLogInterface.system.removeLeftover(runner: runner)
        }
        // Release our parent even when its old pointer cannot be identified.
        // In that case do not guess which generation to garbage-collect.
        let previous = (try? rules(ofTopAnchor: anchor)).flatMap(Self.pointerName)
        _ = try pf(["-a", anchor, "-F", "rules"])
        guard try rules(ofTopAnchor: anchor).isEmpty else { throw Refusal(reason: "防直连保护规则仍未清除") }
        clearSlot(previous, whileParentIs: nil)
        if let own = token, try tokenIsReferenced(own) { _ = try pf(["-X", own]) }
        for url in [runtimeURL, journalURL] where files.fileExists(atPath: url.path) { try files.removeItem(at: url) }
        rejectionRecorder?.stop(); rejectionRecorder=nil; rejectionRuleLogging=false; rejectionFailure=nil
        token = nil; started = false; prepared = nil; tunnelIdentity = LocalTunnelIdentity(); active = nil
        flushPending = false; coexistenceWarning = nil
    }
}

/// During a temporary CLI failure, previously reported local addresses can
/// be reused only after a new interface lookup. Never trust a bare utun name.
struct LocalTunnelIdentity {
    private(set) var addresses: [String] = []

    mutating func resolve(reported: [String], hint: String?, preferred: String?,
                          interfaces: ([String]) -> [String]) -> String? {
        let usable = reported.filter {
            KillSwitchRules.isAddressLiteral($0) && KillSwitchController.isTailscaleAddress($0)
        }
        if !usable.isEmpty { addresses = usable }
        else if addresses.isEmpty, let hint, KillSwitchRules.isAddressLiteral(hint),
                KillSwitchController.isTailscaleAddress(hint) { addresses = [hint] }
        guard !addresses.isEmpty else { return nil }
        let matches = Set(interfaces(addresses).filter {
            $0.hasPrefix("utun") && $0.count > 4 && $0.dropFirst(4).allSatisfy { $0.isASCII && $0.isNumber }
        })
        if let preferred, matches.contains(preferred) { return preferred }
        return matches.count == 1 ? matches.first : nil
    }
}
