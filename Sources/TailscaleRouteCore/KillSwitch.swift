import Darwin
import Foundation

/// Kill-switch status reported to the App.
public struct KillSwitchStatus: Codable, Equatable, Sendable {
    /// Turned on by the user; persisted across Helper restarts and reboots.
    public let enabled: Bool
    /// The active fixed policy has a verified receipt.
    public let armed: Bool
    /// Historical lock bit. Ordinary fixed-policy filtering is reported by armed.
    public let blocking: Bool
    public var lockRequested: Bool? = nil
    public var defaultExitAssurance: NetworkPolicyAuthority.Assurance? = nil
    public var defaultExitPhase: GuardPolicy.Phase? = nil
    public var lanMode: NetworkPolicyAuthority.LANMode? = nil
    public var policyFailure: String? = nil
    public var rejectedConnectionLog: RejectedConnectionLogStatus? = nil
    public let message: String
    public let lastCheckedAt: Date?

    public init(enabled: Bool, armed: Bool, blocking: Bool, message: String, lastCheckedAt: Date?) {
        self.enabled = enabled
        self.armed = armed
        self.blocking = blocking
        self.message = message
        self.lastCheckedAt = lastCheckedAt
    }
}

/// The legacy anchor name remains solely for explicit recovery of old installations.
public enum KillSwitchRules {
    public static let anchor = "com.apple/250.TailscaleRouteKillSwitch"

    static func isSafeInterfaceName(_ name: String) -> Bool {
        !name.isEmpty && name.count <= 15 && name.allSatisfy { $0.isASCII && ($0.isLetter || $0.isNumber) }
    }

    static func isAddressLiteral(_ value: String) -> Bool {
        var v4 = in_addr()
        var v6 = in6_addr()
        let isIPv4 = value.withCString { inet_pton(AF_INET, $0, &v4) } == 1
        if isIPv4 { return true }
        let isIPv6 = value.withCString { inet_pton(AF_INET6, $0, &v6) } == 1
        return isIPv6
    }

    /// Parses "1.2.3.4:41641" / "[2001:db8::1]:41641" into the bare address.
    public static func address(fromEndpoint endpoint: String) -> String? {
        var host = endpoint.trimmingCharacters(in: .whitespaces)
        if host.hasPrefix("["), let close = host.firstIndex(of: "]") {
            host = String(host[host.index(after: host.startIndex)..<close])
        } else if host.filter({ $0 == ":" }).count == 1, let colon = host.lastIndex(of: ":") {
            host = String(host[..<colon])
        }
        if let zone = host.firstIndex(of: "%") { host = String(host[..<zone]) }
        return isAddressLiteral(host) ? host : nil
    }
}

/// Parsed fields of `tailscale status --json` needed by the kill switch.
public struct KillSwitchTailscaleStatus: Equatable, Sendable {
    public let backendState: String?
    public let exitNodeSelected: Bool
    public let exitNodeOnline: Bool?
    public let selfAddresses: [String]
    public let peerEndpoints: [String]
    public var selectedNodeID: String? = nil
    public var selectedEndpointStrings: [String] = []
    public var selectedTailnetAddress: String? = nil
    public var selectedCurrentEndpoint: String? = nil

    public static func parse(_ data: Data) -> KillSwitchTailscaleStatus? {
        guard let root = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] else { return nil }
        let selfObject = root["Self"] as? [String: Any]
        let selfAddresses = (selfObject?["TailscaleIPs"] as? [Any])?.compactMap { $0 as? String } ?? []
        let exitStatus = root["ExitNodeStatus"] as? [String: Any]
        var exitOnline = exitStatus?["Online"] as? Bool
        var exitSelected = exitStatus != nil
        var selectedID = (exitStatus?["ID"] as? String).flatMap { $0.isEmpty ? nil : $0 }
        var endpoints: [String] = []
        var endpointStrings: [String] = []
        var currentEndpoint: String?
        var selectedAddress = (exitStatus?["TailscaleIPs"] as? [String])?.first
        if let peers = root["Peer"] as? [String: Any] {
            let rows = peers.values.compactMap { $0 as? [String: Any] }
            let flagged = rows.filter { $0["ExitNode"] as? Bool == true }
            exitSelected = exitSelected || !flagged.isEmpty
            if selectedID == nil, flagged.count == 1, let id = flagged[0]["ID"] as? String, !id.isEmpty {
                selectedID = id
            }
            // During a switch a stale ExitNode flag can coexist with the new ID.
            // Only a unique ID match may supply the native guard's endpoints.
            let matches = rows.filter { selectedID != nil && $0["ID"] as? String == selectedID }
            let verified = matches.count == 1
            let legacy = flagged.count == 1 && flagged[0]["ID"] == nil ? flagged.first : nil
            if let peer = verified ? matches.first : legacy {
                if exitOnline == nil { exitOnline = peer["Online"] as? Bool }
                selectedAddress = selectedAddress ?? (peer["TailscaleIPs"] as? [String])?.first
                for item in (peer["Addrs"] as? [Any]) ?? [] {
                    if let text = item as? String, let address = KillSwitchRules.address(fromEndpoint: text) {
                        endpoints.append(address)
                        if verified { endpointStrings.append(text) }
                    }
                }
                if let current = peer["CurAddr"] as? String, let address = KillSwitchRules.address(fromEndpoint: current) {
                    endpoints.append(address)
                    if verified {
                        currentEndpoint = current
                        endpointStrings.insert(current, at: 0)
                    }
                }
            }
        }
        return KillSwitchTailscaleStatus(
            backendState: root["BackendState"] as? String,
            exitNodeSelected: exitSelected,
            exitNodeOnline: exitOnline,
            selfAddresses: selfAddresses,
            peerEndpoints: endpoints,
            selectedNodeID: selectedID, selectedEndpointStrings: endpointStrings,
            selectedTailnetAddress: selectedAddress, selectedCurrentEndpoint: currentEndpoint
        )
    }
}

/// Persists user intent and reports the active deny-only policy. This class
/// never starts a network monitor or builds, reloads or switches PF policies.
/// Its only PF writes are explicit recovery of the pre-native owned anchor.
public final class KillSwitchController: @unchecked Sendable {
    private struct Settings: Codable {
        var enabled: Bool
        var suspendedAfterUserQuit: Bool?
    }
    private struct Runtime: Codable {
        var blocking: Bool
        var pfToken: String?
        var acquisitionUncertain: Bool?
    }

    private let runner: any CommandRunning
    private let policyAuthority: NetworkPolicyAuthority?
    private let nativeGuard: Bool
    private let logger: TailscaleRouteLogger
    private let settingsURL: URL
    private let runtimeURL: URL
    private let emergencyHoldURL: URL
    private let journal: GuardLockJournal
    private let queue = DispatchQueue(label: "com.tailscale-route.kill-switch")
    private var enabled: Bool
    private var suspendedAfterUserQuit: Bool
    private var legacyPending = false
    private var tokenAcquisitionUncertain = false
    private var pfToken: String?
    private var saveQuitFailed = false
    private var failure: String?
    private var quitMessage = "已主动退出，防直连保护已停止"

    public init(
        paths: TailscaleRoutePaths,
        runner: any CommandRunning,
        inspector _: NetworkInspector,
        policyAuthority: NetworkPolicyAuthority? = nil,
        nativeGuard: Bool = false,
        logger: TailscaleRouteLogger,
        runtimeURL: URL = URL(fileURLWithPath: "/var/run/tailscale-route-killswitch.json")
    ) {
        self.runner = runner
        self.policyAuthority = policyAuthority
        self.nativeGuard = nativeGuard
        self.logger = logger
        self.runtimeURL = runtimeURL
        self.emergencyHoldURL = paths.root.appendingPathComponent("kill-switch-emergency-hold")
        self.journal = GuardLockJournal(root: paths.root)
        let file = paths.root.appendingPathComponent("kill-switch.json")
        self.settingsURL = file
        let settings = (try? Data(contentsOf: file)).flatMap { try? JSONDecoder().decode(Settings.self, from: $0) }
        self.enabled = settings?.enabled ?? false
        self.suspendedAfterUserQuit = settings?.suspendedAfterUserQuit == true

        // Legacy receipts are evidence of possible remaining rules, never
        // instructions to reproduce an old lock or to release one on startup.
        do { legacyPending = try journal.read() != nil }
        catch { legacyPending = true }
        do {
            let receipt = try JSONDecoder().decode(Runtime.self, from: Data(contentsOf: runtimeURL))
            if receipt.blocking || receipt.pfToken != nil || receipt.acquisitionUncertain == true {
                legacyPending = true
                if let token = receipt.pfToken, Self.validToken(token) { pfToken = token }
                else { tokenAcquisitionUncertain = receipt.pfToken != nil || receipt.acquisitionUncertain == true }
            }
        } catch let error as CocoaError where error.code == .fileReadNoSuchFile {
            // No runtime receipt. A separate journal can still require cleanup.
        } catch {
            legacyPending = true
            tokenAcquisitionUncertain = true
        }
    }

    /// Compatibility entry point. Only the native fixed policy owns enforcement.
    public func start() {}

    public func status() -> KillSwitchStatus { queue.sync { statusLocked() } }

    func guardDesired() -> Bool {
        queue.sync { enabled && !suspendedAfterUserQuit && !emergencyHoldPresent() }
    }

    private func emergencyHoldPresent() -> Bool {
        FileManager.default.fileExists(atPath: emergencyHoldURL.path)
    }

    public func setEnabled(_ value: Bool) -> KillSwitchStatus {
        queue.sync {
            guard !value || !emergencyHoldPresent() else { return statusLocked() }
            // The service must release its active native driver first. A legacy
            // receipt is cleared only by explicit quit/recovery, never by a poll.
            guard value || (!legacyPending && policyAuthority?.hasConstraintDriver() != true) else {
                failure = "保护尚未解除。请使用「退出并恢复网络」清理本程序的规则。"
                return statusLocked()
            }
            guard enabled != value || (value && suspendedAfterUserQuit) else { return statusLocked() }
            let previous = (enabled, suspendedAfterUserQuit)
            enabled = value
            if value { suspendedAfterUserQuit = false }
            if saveSettingsLocked() {
                failure = nil
                saveQuitFailed = false
                logger.info(value ? "防直连保护已启用" : "防直连保护已关闭")
            } else {
                (enabled, suspendedAfterUserQuit) = previous
                failure = "无法保存防直连保护开关，已保留原设置。"
            }
            return statusLocked()
        }
    }

    /// Called only by the authorized exit path, never by a node or route event.
    public func explicitQuit(reason: String) -> KillSwitchStatus {
        queue.sync {
            guard policyAuthority?.hasConstraintDriver() != true else {
                failure = "防直连规则仍在使用。请重试退出。"
                saveQuitFailed = true
                return statusLocked()
            }
            let previous = suspendedAfterUserQuit
            suspendedAfterUserQuit = true
            guard saveSettingsLocked() else {
                suspendedAfterUserQuit = previous
                failure = "未能保存退出状态，请重试。"
                saveQuitFailed = true
                return statusLocked()
            }
            saveQuitFailed = false
            if releaseLegacyLocked() {
                failure = nil
                quitMessage = reason
            } else {
                suspendedAfterUserQuit = previous
                _ = saveSettingsLocked()
            }
            return statusLocked()
        }
    }

    /// A new user launch resumes the saved switch. A daemon restart alone
    /// cannot undo the user's previous explicit exit.
    public func beginAppSession() -> KillSwitchStatus {
        queue.sync {
            guard suspendedAfterUserQuit, !emergencyHoldPresent(), !legacyPending else { return statusLocked() }
            suspendedAfterUserQuit = false
            if saveSettingsLocked() { failure = nil; saveQuitFailed = false }
            else {
                suspendedAfterUserQuit = true
                failure = "未能保存新会话，防直连保护仍处于暂停状态。"
            }
            return statusLocked()
        }
    }

    private func statusLocked() -> KillSwitchStatus {
        let phase = policyAuthority?.snapshot().phase
        let policy = policyAuthority?.constraintStatus()
        let effective = policyAuthority?.hasConstraintDriver() == true && phase == .protecting
            && (policy?.0 == .constraintsVerified || policy?.0 == .newFlowsOnly)
        let text: String
        if let failure { text = failure }
        else if legacyPending { text = "存在旧版保护记录。请使用「退出并恢复网络」核实清理结果。" }
        else if emergencyHoldPresent() { text = "本机处于应急暂停，未启动新的保护规则。" }
        else if effective { text = "防直连保护已生效。仅限制物理网络上的名单外直连。" }
        else if !enabled { text = "防直连保护未启用" }
        else if suspendedAfterUserQuit { text = quitMessage }
        else if !nativeGuard { text = "已保存保护设置，尚未连接防火墙服务。" }
        else if policy?.0 == .convergenceFailed { text = "防直连规则尚未核实，正在重试。" }
        else { text = "正在加载防直连规则" }

        var result = KillSwitchStatus(enabled: enabled, armed: effective && !legacyPending,
                                      blocking: false, message: text, lastCheckedAt: nil)
        result.defaultExitPhase = phase
        result.defaultExitAssurance = policy?.0
        result.lanMode = policy?.1
        result.lockRequested = legacyPending || saveQuitFailed
        result.policyFailure = failure ?? (legacyPending ? text : policy?.2)
        return result
    }

    /// No anchor loaded by this version is touched here. No global PF state
    /// flush, disable or enumeration of other programs' references is needed.
    private func releaseLegacyLocked() -> Bool {
        guard legacyPending else { return true }
        let flush = runner.run("/sbin/pfctl", arguments: ["-a", KillSwitchRules.anchor, "-F", "rules"])
        guard flush.succeeded else {
            failure = "旧版防直连规则清理失败，已保留恢复记录。\(flush.failureReason)"
            return false
        }
        if let token = pfToken {
            let release = runner.run("/sbin/pfctl", arguments: ["-X", token])
            guard release.succeeded else {
                failure = "旧版规则已清除，PF 引用尚未释放。请重试恢复。"
                return false
            }
            pfToken = nil
            do {
                let cleared = Runtime(blocking: false, pfToken: nil, acquisitionUncertain: false)
                try JSONEncoder().encode(cleared).write(to: runtimeURL, options: .atomic)
            } catch {
                failure = "旧版 PF 引用已释放，更新记录失败。请重试恢复。"
                return false
            }
        } else if tokenAcquisitionUncertain {
            failure = "旧版规则已清除，PF 引用记录无法核实。已保留记录。"
            return false
        }
        do {
            try journal.clearAfterAuthorizedRelease()
            if FileManager.default.fileExists(atPath: runtimeURL.path) {
                try FileManager.default.removeItem(at: runtimeURL)
            }
        } catch {
            failure = "旧版恢复记录清理失败。\(error.localizedDescription)"
            return false
        }
        legacyPending = false
        return true
    }

    private func saveSettingsLocked() -> Bool {
        do {
            try FileManager.default.createDirectory(at: settingsURL.deletingLastPathComponent(), withIntermediateDirectories: true)
            let settings = Settings(enabled: enabled, suspendedAfterUserQuit: suspendedAfterUserQuit)
            try JSONEncoder().encode(settings).write(to: settingsURL, options: .atomic)
            return true
        } catch {
            logger.error("保存防直连保护设置失败：\(error.localizedDescription)")
            return false
        }
    }

    private static func validToken(_ token: String) -> Bool {
        (1...20).contains(token.utf8.count) && token.utf8.allSatisfy { (48...57).contains($0) } && UInt64(token) != nil
    }

    // MARK: - Passive parsers retained for callers of earlier releases

    public static func tailscaleProcessRunning(psOutput: String) -> Bool {
        // The GUI App may live in /Applications or ~/Applications. It runs
        // without arguments (or with a legacy -psn_ argument); our own CLI
        // calls run the same executable with subcommand arguments.
        let appSuffix = "/Tailscale.app/Contents/MacOS/Tailscale"
        for raw in psOutput.split(whereSeparator: \.isNewline) {
            let line = raw.trimmingCharacters(in: .whitespaces)
            if line.hasSuffix(appSuffix) { return true }
            if let range = line.range(of: appSuffix + " -psn") , !line[..<range.lowerBound].contains(" ") { return true }
            let executable = line.split(separator: " ", maxSplits: 1).first.map(String.init) ?? line
            if executable == "tailscaled" || executable.hasSuffix("/tailscaled") { return true }
        }
        return false
    }

    /// utun interfaces carrying a Tailscale address (100.64.0.0/10 or
    /// fd7a:115c:a1e0::/48); the one holding this node's own IPv4 first.
    static func tunnelInterfaces(selfAddresses: [String]) -> [String] {
        var preferred: [String] = []

        var list: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&list) == 0, let first = list else { return [] }
        defer { freeifaddrs(list) }
        var cursor: UnsafeMutablePointer<ifaddrs>? = first
        while let entry = cursor {
            defer { cursor = entry.pointee.ifa_next }
            let name = String(cString: entry.pointee.ifa_name)
            guard name.hasPrefix("utun"), let address = entry.pointee.ifa_addr else { continue }
            var host = [CChar](repeating: 0, count: Int(NI_MAXHOST))
            let length = socklen_t(address.pointee.sa_len)
            guard getnameinfo(address, length, &host, socklen_t(host.count), nil, 0, NI_NUMERICHOST) == 0 else { continue }
            var text = String(cString: host)
            if let zone = text.firstIndex(of: "%") { text = String(text[..<zone]) }
            if selfAddresses.contains(text) {
                if !preferred.contains(name) { preferred.append(name) }
            }
        }
        return preferred
    }

    static func isTailscaleAddress(_ text: String) -> Bool {
        if text.lowercased().hasPrefix("fd7a:115c:a1e0:") { return true }
        let parts = text.split(separator: ".").compactMap { Int($0) }
        return parts.count == 4 && parts[0] == 100 && (64...127).contains(parts[1])
    }

    /// IPv4/IPv6 of every DERP node in `tailscale debug derp-map`.
    public static func derpAddresses(_ data: Data) -> [String] {
        guard let root = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any],
              let regions = root["Regions"] as? [String: Any]
        else { return [] }
        var addresses: [String] = []
        for value in regions.values {
            guard let region = value as? [String: Any], let nodes = region["Nodes"] as? [Any] else { continue }
            for item in nodes {
                guard let node = item as? [String: Any] else { continue }
                for key in ["IPv4", "IPv6"] {
                    if let address = node[key] as? String, KillSwitchRules.isAddressLiteral(address) {
                        addresses.append(address)
                    }
                }
            }
        }
        return addresses
    }

    /// `pfctl -E` prints "Token : 1234567890".
    static func parseToken(_ output: String) -> String? {
        for line in output.split(whereSeparator: \.isNewline) {
            let parts = line.split(separator: ":", maxSplits: 1).map { $0.trimmingCharacters(in: .whitespaces) }
            if parts.count == 2, parts[0].lowercased() == "token", validToken(parts[1]) {
                return parts[1]
            }
        }
        return nil
    }
}
