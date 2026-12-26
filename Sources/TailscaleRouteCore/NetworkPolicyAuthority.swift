import Foundation

/// One Helper-owned authority. Rules are value snapshots; write consumers receive a generation,
/// and the authority rejects responses or additions from superseded policy/topology.
public final class NetworkPolicyAuthority: @unchecked Sendable {
    public enum LANMode: String, Sendable, Codable { case nativePermissions, signedIdentity }
    public enum Assurance: String, Sendable, Codable { case unverifiedLegacy, awaitingEvidence, newFlowsOnly, constraintsVerified, convergenceFailed }
    public struct Snapshot: Sendable {
        public let generation: UUID
        public let configuration: TailscaleRouteConfiguration
        public let topology: NetworkSnapshot?
        public let selectedNodeID: String?
        public let lanMode: LANMode
        public let assurance: Assurance
        public let phase: GuardPolicy.Phase
        public let authorizedIPv4: [IPv4CIDR]
        public let authorizedIPv6: Set<LANAddressKey>
        public let authorizedIPv6Strings: Set<String>
        public let wildcardRoots: Set<String>
        public let dynamicAnswers: [String: Set<String>]
        public let identityGrants: [LANPolicy.Permit]

        public func decideLAN(_ flow: LANPolicy.Flow, physicalSubnets: [LANPolicy.Prefix]) -> LANPolicy.Verdict {
            // Native mode leaves physical app permission decisions to macOS, not PF port numbers.
            guard lanMode == .signedIdentity else { return .deferToExistingPolicy }
            return LANPolicy.decide(flow, phase: phase, physicalSubnets: physicalSubnets, grants: identityGrants)
        }
        public func permitsDNS(_ name: String) -> Bool {
            let name = name.lowercased().trimmingCharacters(in: CharacterSet(charactersIn: "."))
            return configuration.enabled &&
                wildcardRoots.contains { name == $0 || name.hasSuffix("." + $0) }
        }
    }
    /// Address key uses parsed bytes, not textual IPv6 spelling.
    public struct LANAddressKey: Hashable, Sendable {
        let bytes: [UInt8]
        init?(_ value: String) { guard let parsed = LANAddress(value) else { return nil }; bytes = parsed.bytes }
    }
    public enum Denial: LocalizedError {
        case stale, unapproved(String), notVerified, unavailable
        public var errorDescription: String? {
            switch self {
            case .stale: return "策略世代已变化，丢弃旧结果"
            case .unapproved(let value): return "目的地不属于当前授权策略：\(value)"
            case .notVerified: return "当前出口约束未获可验证生效证据"
            case .unavailable: return "权威策略或当前网络未就绪"
            }
        }
    }

    private let lock = NSRecursiveLock()
    private var generation = UUID()
    private var config = TailscaleRouteConfiguration()
    private var topology: NetworkSnapshot?
    private var selectedNodeID: String?
    private var boundTunnel: String?
    private var boundTunnelAddress: String?
    private var domainIPv4: [IPv4CIDR] = []
    private var domainIPv6: Set<LANAddressKey> = []
    private var domainIPv6Strings: Set<String> = []
    private var dynamic: [String: Set<String>] = [:]
    private var phase: GuardPolicy.Phase = .inactive
    private var lanMode: LANMode = .nativePermissions
    private var assurance: Assurance = .unverifiedLegacy
    private var identityGrants: [LANPolicy.Permit] = []
    private var driver: TrustedExitCommitDriver?
    private var receipt: TrustedExitReceipt?
    private var lastFailure: String?
    private var advisory: String?
    /// Clearing old connections was requested but the load it belonged to failed.
    private var flushOwed = false

    public init() {}

    /// Old results and receipts no longer apply. Resolved addresses stay: they belong
    /// to the configured domains, not to one network.
    private func newGeneration() {
        generation = UUID(); receipt = nil
        if assurance == .constraintsVerified || assurance == .newFlowsOnly { assurance = .awaitingEvidence }
    }
    public func replaceConfiguration(_ next: TailscaleRouteConfiguration) {
        lock.lock(); defer { lock.unlock() }
        guard next != config else { return }
        config = next
        newGeneration()
        // Removed entries must close at once; explicit domains are resolved again by the
        // caller, relay answers are kept only while their domain is still listed.
        domainIPv4 = []; domainIPv6 = []; domainIPv6Strings = []
        let roots = next.enabled ? WholeDomainRule.wildcardRoots(in: next.domainNames) : []
        dynamic = dynamic.filter { entry in
            let name = entry.key.lowercased()
            return roots.contains { name == $0 || name.hasSuffix("." + $0) }
        }
        let exclusions = next.excludeCIDRs.compactMap { IPv4CIDR.parse($0) }
        if !exclusions.isEmpty {
            dynamic = dynamic.mapValues { addresses in
                addresses.filter { address in
                    guard let host = IPv4CIDR.parse(address + "/32") else { return false }
                    return !exclusions.contains { $0.overlaps(host) }
                }
            }.filter { !$0.value.isEmpty }
        }
        reconcile(flush: true)
    }
    /// The physical network owns the route generation. A node, relay or
    /// handshake change cannot revoke DNS, flush states or change filtering.
    public func observeNetwork(_ next: NetworkSnapshot, nodeID: String?) {
        lock.lock(); defer { lock.unlock() }
        guard next.physicalInterface != nil || driver == nil else { return }
        let old = topology
        let moved = old.map { NetworkReconciliationPolicy.requiresRebuild(
            previous: $0.fingerprint, current: next.fingerprint) } ?? true
        let node = nodeID ?? selectedNodeID
        let changedIdentity = node != selectedNodeID
        let newTunnel = next.tailscaleInterface != nil &&
            (boundTunnel != next.tailscaleInterface ||
             (next.tailscaleAddress != nil && boundTunnelAddress != next.tailscaleAddress))
        topology = next
        selectedNodeID = node
        if moved {
            newGeneration()
            reconcile(flush: true)
        } else if changedIdentity || newTunnel {
            // A different actual tunnel needs an interface binding. Losing
            // a node alone never switches to a second policy.
            reconcile(flush: false)
        }
    }
    /// Same policy, but an input of the rules (own prefixes, exit endpoints, relays) changed.
    func reloadInputs() {
        lock.lock(); defer { lock.unlock() }
        reconcile(flush: false)
    }
    /// Observability is not a policy change. Only permit the narrow,
    /// non-flushing operation when the existing generation is fully verified.
    func updateRejectedLogging(_ change: (UUID) throws -> TrustedExitReceipt) throws {
        lock.lock(); defer { lock.unlock() }
        guard driver != nil, assurance == .constraintsVerified,
              hasCurrentReceipt, !flushOwed else { throw Denial.notVerified }
        let result=try change(generation)
        guard result.generation == generation, result.effectiveBoundaryVerified, !result.onlyNewFlows else { throw Denial.notVerified }
        accept(result)
    }
    /// The loaded rules were altered or removed by something else: load them again.
    func repair() {
        lock.lock(); defer { lock.unlock() }
        reconcile(flush: true)
    }
    /// Another firewall's rule might be evaluated before ours. Shown, never fatal.
    func setAdvisory(_ text: String?) { lock.lock(); defer { lock.unlock() }; advisory = text }
    func needsRetry() -> Bool {
        lock.lock(); defer { lock.unlock() }
        return driver != nil && assurance != .constraintsVerified && assurance != .newFlowsOnly
    }

    public func snapshot() -> Snapshot {
        lock.lock(); defer { lock.unlock() }
        let manual = (config.fixedDirectIPs + config.manualIPs).compactMap { IPv4CIDR.parse($0) }
        let exclusions = IPv4CIDR.protectedRouteCIDRs + config.excludeCIDRs.compactMap { IPv4CIDR.parse($0) }
        let allowed = config.enabled ? (manual + domainIPv4).flatMap { $0.subtracting(exclusions) } : []
        return Snapshot(generation: generation, configuration: config, topology: topology, selectedNodeID: selectedNodeID,
            lanMode: lanMode, assurance: assurance, phase: phase,
            authorizedIPv4: allowed, authorizedIPv6: config.enabled ? domainIPv6 : [], authorizedIPv6Strings: config.enabled ? domainIPv6Strings : [],
            wildcardRoots: Set(WholeDomainRule.wildcardRoots(in: config.domainNames)),
            dynamicAnswers: config.enabled ? dynamic : [:], identityGrants: identityGrants)
    }
    /// Only the verified resolver result can supply derived addresses. The requested
    /// route itself is never a grant source. A stale answer cannot resurrect a removed domain.
    public func stageResolverAnswers(_ hosts: [HostAddress], generation expected: UUID) throws {
        lock.lock(); defer { lock.unlock() }
        guard expected == generation else { throw Denial.stale }
        let roots = Set(config.domainNames.map(WholeDomainRule.rootDomain))
        let explicit = Set(roots.flatMap { [$0, "www." + $0] })
        guard hosts.allSatisfy({ explicit.contains($0.domain) }) else { throw Denial.unapproved("解析域名不在列表") }
        let oldIPv4 = Set(domainIPv4), oldIPv6 = domainIPv6Strings
        domainIPv4 = hosts.flatMap(\.ipv4Addresses).compactMap { IPv4CIDR.parse($0 + "/32") }
        domainIPv6Strings = Set(hosts.flatMap(\.ipv6Addresses).filter { value in
            guard let address = LANAddress(value), let global = LANAddress("2000::") else { return false }; return address.belongs(to: global, prefix: 3)
        })
        domainIPv6 = Set(domainIPv6Strings.compactMap { LANAddressKey($0) })
        guard let driver else { return }
        let newIPv4 = Set(domainIPv4)
        if hasCurrentReceipt, oldIPv6 == domainIPv6Strings, oldIPv4.isSubset(of: newIPv4) {
            let added = newIPv4.subtracting(oldIPv4)
            if added.isEmpty { return }
            let approved = snapshot().authorizedIPv4.filter { added.contains($0) }.map(\.description)
            if (try? driver.addDirect(approved)) != nil { return }
        }
        try converge(flush: false)
    }
    /// The caller holds its route mutation lock for the duration of this callback, so
    /// the route cannot be inserted for an answer whose generation was revoked. `install`
    /// gets the addresses that need a route: every eligible answer except explicit user exclusions.
    public func withDNSAnswer<T>(domain: String, addresses: [String], generation expected: UUID,
                                 install: ([String]) throws -> T) throws -> T {
        lock.lock(); defer { lock.unlock() }
        guard expected == generation else { throw Denial.stale }
        guard topology != nil, snapshot().permitsDNS(domain), addresses.allSatisfy({ WholeDomainDNSRelay.routableAnswerAddresses([$0]) == [$0] })
        else { throw Denial.unapproved(domain) }
        let prior = dynamic[domain]
        let before = snapshot()
        let exclusions = config.excludeCIDRs.compactMap { IPv4CIDR.parse($0) }
        let eligible = addresses.filter { address in
            guard let host = IPv4CIDR.parse(address + "/32") else { return false }
            return !exclusions.contains { $0.overlaps(host) }
        }
        dynamic[domain, default: []].formUnion(eligible)
        do {
            if let driver {
                guard hasCurrentReceipt else { throw Denial.notVerified }
                // Usually every address is already open: then no firewall command runs.
                let fresh = eligible.filter { address in
                    guard let host = IPv4CIDR.parse(address + "/32") else { return false }
                    return !before.dynamicAnswers.values.contains { $0.contains(address) }
                        && !before.authorizedIPv4.contains { $0.overlaps(host) }
                }
                if !fresh.isEmpty { try driver.addDirect(fresh) } // before any route mutation
            }
            return try install(eligible)
        } catch {
            // An address opened for this answer may stay in the live table until the next
            // reload; it belongs to a listed domain, so nothing unapproved is opened.
            dynamic[domain] = prior
            throw error
        }
    }

    // MARK: Boundary

    /// Loads the blocking rules independently of node connectivity. On failure the authority
    /// stays inactive so the caller can simply try again.
    func activate(mode: LANMode, verifiedDriver: TrustedExitCommitDriver) throws {
        lock.lock(); defer { lock.unlock() }
        guard driver == nil, topology != nil else { throw Denial.notVerified }
        driver = verifiedDriver; lanMode = mode
        let previous = generation
        phase = .protecting
        newGeneration()
        do { try converge(flush: true) }
        catch {
            driver = nil; phase = .inactive
            // Nothing changed. Otherwise every retry would invalidate a route or DNS
            // request that is still running, and none could ever finish.
            generation = previous
            throw error
        }
    }
    func releaseConstraintForExplicitExit(fallback: TrustedExitCommitDriver?) throws {
        lock.lock(); defer { lock.unlock() }
        // The fallback covers rules left by an earlier Helper process.
        try (driver ?? fallback)?.emergencyRelease()
        driver = nil; phase = .inactive; assurance = .unverifiedLegacy; lastFailure = nil; advisory = nil; flushOwed = false
        newGeneration()
    }

    private var hasCurrentReceipt: Bool {
        (assurance == .constraintsVerified || assurance == .newFlowsOnly) && receipt?.generation == generation
    }
    private func accept(_ committed: TrustedExitReceipt) {
        receipt = committed
        boundTunnel = topology?.tailscaleInterface
        boundTunnelAddress = topology?.tailscaleAddress
        assurance = committed.onlyNewFlows ? .newFlowsOnly : .constraintsVerified
        lastFailure = committed.onlyNewFlows ? "旧连接尚未清除，正在重试" : nil
    }
    private func converge(flush: Bool) throws {
        guard let driver else { return }
        assurance = .awaitingEvidence; receipt = nil
        flushOwed = flushOwed || flush
        do { accept(try driver.commit(snapshot(), flush: flushOwed)); flushOwed = false }
        catch {
            // The previous ruleset stays loaded and still denies everything unapproved.
            assurance = .convergenceFailed
            lastFailure = error.localizedDescription
            throw error
        }
    }
    private func reconcile(flush: Bool) { try? converge(flush: flush) }
    /// Result of the periodic check: whether old connections still wait to be cleared.
    func observeOutstandingStates(_ count: Int) {
        lock.lock(); defer { lock.unlock() }
        guard assurance == .newFlowsOnly, count == 0 else { return }
        assurance = .constraintsVerified; lastFailure = nil
    }
    /// Enabling the switch and publishing a verified rule set are different
    /// operations. Never admit new routes during a failed or pending start.
    func readyForRoutes(protectionRequested: Bool) -> Bool {
        lock.lock(); defer { lock.unlock() }
        if driver == nil { return !protectionRequested }
        return hasCurrentReceipt
    }
    public func hasConstraintDriver() -> Bool { lock.lock(); defer { lock.unlock() }; return driver != nil }
    public func constraintStatus() -> (Assurance, LANMode, String?) {
        lock.lock(); defer { lock.unlock() }
        return (assurance, lanMode, lastFailure ?? advisory)
    }

    public func verifyRouteLocation(gateway: String, interface: String, origin: GuardRouteAdmission.Origin) throws {
        lock.lock(); defer { lock.unlock() }
        guard let topology, topology.physicalInterface == interface else { throw Denial.stale }
        switch origin {
        case .exactIPv6:
            guard let expected = topology.ipv6Gateway, let a = LANAddress(expected), let b = LANAddress(gateway), a == b
            else { throw Denial.stale }
        case .primary, .dnsAnswer:
            guard topology.gateway == gateway else { throw Denial.stale }
        }
    }

    /// Actual route backend entry. Removal never needs an authorization grant.
    public func authorize(_ destinations: [String], origin: GuardRouteAdmission.Origin) throws {
        lock.lock(); defer { lock.unlock() }
        let s = snapshot()
        if driver != nil, (assurance != .constraintsVerified && assurance != .newFlowsOnly) || receipt?.generation != generation { throw Denial.notVerified }
        guard destinations.isEmpty || s.topology != nil && s.configuration.enabled else {
            throw Denial.unavailable
        }
        switch origin {
        case .primary:
            for destination in destinations {
                guard let cidr = IPv4CIDR.parse(destination),
                      cidr.subtracting(s.authorizedIPv4).isEmpty else { throw Denial.unapproved(destination) }
            }
        case .exactIPv6:
            for destination in destinations {
                guard let addr = LANAddressKey(destination), s.authorizedIPv6.contains(addr) else { throw Denial.unapproved(destination) }
            }
        case .dnsAnswer(let domain):
            guard s.permitsDNS(domain) else { throw Denial.unapproved(domain) }
            for destination in destinations where s.dynamicAnswers[domain]?.contains(destination) != true {
                throw Denial.unapproved(destination)
            }
        }
    }
}
