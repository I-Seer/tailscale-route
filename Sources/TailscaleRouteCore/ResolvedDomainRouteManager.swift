import Foundation

/// One `/32` route the whole-domain relay installed for an address it saw in
/// a DNS answer.
public struct ResolvedRouteRecord: Codable, Equatable, Sendable {
    public var address: String
    public var gateway: String
    public var interfaceName: String
    public var domain: String
    public var firstSeen: Date
    public var lastSeen: Date

    /// Old ledgers only contain the first observed query name.
    public var owners: [String: Date]? = nil

    var spec: RouteSpec {
        RouteSpec(cidr: "\(address)/32", gateway: gateway, interfaceName: interfaceName)
    }
}

public struct ResolvedRouteEnsureResult: Equatable, Sendable {
    public var added: [String] = []
    public var warnings: [String] = []
}

/// Routes addresses that the whole-domain relay resolved through the
/// physical gateway, *before* the relay hands the answer to the client.
///
/// Ownership is exact and persisted in its own ledger file: only routes this
/// manager added (destination, gateway, interface) are ever deleted. An
/// address that already leaves through the physical interface (a configured
/// domain, a manual IP, a DNS server pin) is left
/// alone and not recorded. Routes are kept for `retention` after the last
/// answer that contained the address, so long-lived connections (WebSocket,
/// long polling) are not moved into the tunnel mid-stream.
public final class ResolvedDomainRouteManager: @unchecked Sendable {
    public static let retention: TimeInterval = 24 * 3600
    public static let maxRecords = 4096
    /// How long an "already direct, not ours" lookup is trusted.
    static let directCacheLifetime: TimeInterval = 300
    /// How long a physical-gateway reading is reused between explicit updates.
    static let networkCacheLifetime: TimeInterval = 15

    private let runner: any CommandRunning
    private let admission: GuardRouteAdmission?
    private let ledgerURL: URL
    private let now: @Sendable () -> Date
    /// User exclusions (never route these directly).
    private let exclusions: @Sendable () -> [IPv4CIDR]
    /// Targets owned by the main route list; on removal such a route is
    /// released instead of deleted because the main list now owns it.
    private let mainTargets: @Sendable () -> [IPv4CIDR]
    private let mainOwns: @Sendable (RouteSpec) -> Bool
    // nil is only used by standalone consumers. Helper installs its policy before opening the relay.
    private var allowedZones: Set<String>?
    private let lock = NSLock()
    private var records: [String: ResolvedRouteRecord] = [:]
    private var directCache: [String: Date] = [:]
    private var network: (gateway: String, interfaceName: String, at: Date)?

    public init(
        runner: any CommandRunning = ProcessCommandRunner(),
        ledgerURL: URL,
        admission: GuardRouteAdmission? = nil,
        now: @escaping @Sendable () -> Date = { Date() },
        exclusions: @escaping @Sendable () -> [IPv4CIDR] = { [] },
        mainTargets: @escaping @Sendable () -> [IPv4CIDR] = { [] },
        mainOwns: @escaping @Sendable (RouteSpec) -> Bool = { _ in false }
    ) {
        self.runner = runner
        self.ledgerURL = ledgerURL
        self.admission = admission
        self.now = now
        self.exclusions = exclusions
        self.mainOwns = mainOwns
        self.mainTargets = mainTargets
        if let data = try? Data(contentsOf: ledgerURL) {
            let decoder = JSONDecoder()
            decoder.dateDecodingStrategy = .iso8601
            if let saved = try? decoder.decode([ResolvedRouteRecord].self, from: data) {
                for record in saved { records[record.address] = record }
            }
        }
    }

    public var ownedRecords: [ResolvedRouteRecord] {
        lock.lock()
        defer { lock.unlock() }
        return records.values.sorted { $0.address < $1.address }
    }

    private static func name(_ domain: String) -> String {
        domain.lowercased().trimmingCharacters(in: CharacterSet(charactersIn: "."))
    }

    private func permits(_ domain: String) -> Bool {
        guard let allowedZones else { return true }
        let name = Self.name(domain)
        return allowedZones.contains { name == $0 || name.hasSuffix("." + $0) }
    }

    /// Configuration changes and DNS callbacks share a lock: a late answer for a
    /// removed zone cannot restore a direct route.
    @discardableResult public func reconcile(zones: Set<String>) -> [String] {
        lock.lock(); defer { lock.unlock() }
        allowedZones = Set(zones.map(Self.name).filter { !$0.isEmpty })
        directCache.removeAll()
        return pruneLocked()
    }

    private func pruneLocked() -> [String] {
        let cutoff = now().addingTimeInterval(-Self.retention)
        var warnings: [String] = []
        for var record in records.values {
            let owners = (record.owners ?? [record.domain: record.lastSeen])
                .filter { permits($0.key) && $0.value >= cutoff }
            if let newest = owners.max(by: { $0.value < $1.value }) {
                record.owners = owners
                record.domain = newest.key
                record.lastSeen = newest.value
                records[record.address] = record
            } else {
                warnings += removeLocked(record)
            }
        }
        return warnings + saveLocked()
    }

    /// Makes every address leave through the physical gateway. Blocking: the
    /// relay calls it before returning the DNS answer.
    public func ensureDirect(_ addresses: [String], domain: String) -> ResolvedRouteEnsureResult {
        lock.lock()
        defer { lock.unlock() }
        var result = ResolvedRouteEnsureResult()
        let domain = Self.name(domain)
        guard permits(domain) else { return result }
        let candidates = Array(Set(addresses.compactMap { address -> String? in
            guard let cidr = IPv4CIDR.parse("\(address)/32") else { return nil }
            return IPv4CIDR.addressString(from: cidr.description)
        })).sorted()
        guard !candidates.isEmpty else { return result }
        guard let physical = physicalNetwork() else {
            result.warnings.append("未找到物理网关，\(domain) 的解析结果未能直连")
            return result
        }
        let excluded = WholeDomainDNSRelay.unroutableAnswerCIDRs + exclusions()
        let current = now()
        var changed = false
        for address in candidates {
            guard let host = IPv4CIDR.parse("\(address)/32"),
                  !excluded.contains(where: { $0.overlaps(host) })
            else { continue }
            if let error = admission?.rejection([address], .dnsAnswer(domain: domain), gateway: physical.gateway, interface: physical.interfaceName) {
                result.warnings.append(error.failureReason); continue
            }
            if var record = records[address],
               record.gateway == physical.gateway, record.interfaceName == physical.interfaceName
            {
                var owners = record.owners ?? [record.domain: record.lastSeen]
                if owners[domain] == nil { changed = true }
                owners[domain] = current
                record.owners = owners
                record.lastSeen = current
                records[address] = record
                continue
            }
            if let checked = directCache[address], current.timeIntervalSince(checked) < Self.directCacheLifetime {
                continue
            }
            if selectedInterface(address) == physical.interfaceName {
                directCache[address] = current
                continue
            }
            let add = mutate(address: address, gateway: physical.gateway, action: "add")
            if add.succeeded && selectedInterface(address) == physical.interfaceName {
                records[address] = ResolvedRouteRecord(
                    address: address,
                    gateway: physical.gateway,
                    interfaceName: physical.interfaceName,
                    domain: domain,
                    firstSeen: current,
                    lastSeen: current, owners: [domain: current]
                )
                result.added.append(address)
                changed = true
            } else {
                if add.succeeded { _ = mutate(address: address, gateway: physical.gateway, action: "delete") }
                result.warnings.append("\(domain) 的 \(address) 未能直连：\(add.succeeded ? "路由未生效" : add.failureReason)")
            }
        }
        if records.count > Self.maxRecords {
            let overflow = records.values.sorted { $0.lastSeen < $1.lastSeen }.prefix(records.count - Self.maxRecords)
            for record in overflow {
                result.warnings.append(contentsOf: removeLocked(record))
            }
            changed = true
        }
        if changed { result.warnings.append(contentsOf: saveLocked()) }
        return result
    }

    /// Serialize the source-address change with DNS answers and expiry. The
    /// caller checks the combined ledgers against the kernel before deleting
    /// anything, then verifies the batch. Leave the old records on uncertainty.
    func rebindSource(gateway: String, interface: String, primary: Set<RouteSpec>,
                      purge: (Set<RouteSpec>) throws -> Int) throws -> Int {
        lock.lock()
        defer { lock.unlock() }
        let matching = records.values.filter { record in
            guard record.gateway == gateway, record.interfaceName == interface,
                  let ip = IPv4CIDR.parseAddress(record.address), IPv4CIDR.string(from: ip) == record.address
            else { return false }
            return true
        }
        let otherOwners = Set(mainTargets().map(\.description))
        let relay = Set(matching.map(\.spec).filter {
            !primary.contains($0) && !otherOwners.contains($0.cidr) && !mainOwns($0)
        })
        directCache.removeAll()
        let removed = try purge(relay)
        network = (gateway, interface, now())
        guard !matching.isEmpty else { return removed }

        // A wildcard's addresses cannot be regenerated by the main list.
        // Reinstall only still-current, approved answers. Do not renew TTLs.
        let excluded = WholeDomainDNSRelay.unroutableAnswerCIDRs + exclusions()
        let cutoff = now().addingTimeInterval(-Self.retention)
        var warnings: [String] = []
        for record in matching {
            records[record.address] = nil
            let owners = record.owners ?? [record.domain: record.lastSeen]
            guard relay.contains(record.spec),
                  let host = IPv4CIDR.parse(record.spec.cidr),
                  !excluded.contains(where: { $0.overlaps(host) }),
                  owners.contains(where: { domain, date in
                      date >= cutoff && permits(domain) &&
                          admission?.rejection([record.address], .dnsAnswer(domain: domain),
                                               gateway: gateway, interface: interface) == nil
                  }), selectedInterface(record.address) != interface else { continue }
            let result = mutate(address: record.address, gateway: gateway, action: "add")
            guard result.succeeded else {
                warnings.append("整域路由 \(record.address) 重新安装失败。\(result.failureReason)")
                continue
            }
            // Keep ownership even if the lookup fails after a successful add.
            records[record.address] = record
            if selectedInterface(record.address) != interface {
                warnings.append("整域路由 \(record.address) 的新出口未确认，保留账本。")
            }
        }
        warnings += saveLocked()
        if let first = warnings.first { throw PhysicalRouteRefresh.Failure(reason: first) }
        return removed
    }

    /// Re-points every owned route after the physical network changed.
    @discardableResult
    public func updateNetwork(gateway: String?, interfaceName: String?) -> [String] {
        lock.lock()
        defer { lock.unlock() }
        guard let gateway, IPv4CIDR.parseAddress(gateway) != nil,
              let interfaceName, !interfaceName.isEmpty, !Self.isVirtual(interfaceName)
        else { return [] }
        network = (gateway, interfaceName, now())
        directCache = [:]
        var warnings: [String] = purgeUnroutableLocked()
        var changed = !warnings.isEmpty
        for record in records.values where record.gateway != gateway || record.interfaceName != interfaceName {
            let stillAllowed = (record.owners ?? [record.domain: record.lastSeen]).keys.contains(where: permits)
            let oldIsMain = mainOwns(record.spec) || mainTargets().contains(where: { $0.description == record.spec.cidr })
            warnings += removeLocked(record)
            changed = true
            guard records[record.address] == nil, stillAllowed, !oldIsMain,
                  selectedInterface(record.address) != interfaceName else { continue }
            // Never recreate a prior-generation physical route on a changed network
            // merely because its old ledger still says "allowed". A fresh authorized
            // resolver response can submit it again through the ordinary path.
            if let admission {
                let owners = (record.owners ?? [record.domain: record.lastSeen]).keys.filter(permits)
                guard owners.contains(where: { owner in
                    admission.rejection([record.address], .dnsAnswer(domain: owner), gateway: gateway, interface: interfaceName) == nil
                }) else { warnings.append("整域地址需在新网络重新获得授权：\(record.address)"); continue }
            }
            var moved = record
            moved.gateway = gateway
            moved.interfaceName = interfaceName
            let add = mutate(address: record.address, gateway: gateway, action: "add")
            if add.succeeded && selectedInterface(record.address) == interfaceName {
                records[record.address] = moved
            } else {
                records[record.address] = nil
                if add.succeeded { _ = mutate(address: record.address, gateway: gateway, action: "delete") }
                warnings.append("网络切换后 \(record.address) 未能重新直连：\(add.failureReason)")
            }
            changed = true
        }
        if changed { warnings.append(contentsOf: saveLocked()) }
        return warnings
    }

    /// Removes routes whose address has not appeared in an answer for
    /// `retention`.
    @discardableResult
    public func sweep() -> [String] {
        lock.lock()
        defer { lock.unlock() }
        var warnings: [String] = purgeUnroutableLocked()
        let current = now()
        directCache = directCache.filter { current.timeIntervalSince($0.value) < Self.directCacheLifetime }
        // Also retries failed deletions for removed zones.
        warnings.append(contentsOf: pruneLocked())
        return warnings
    }

    /// Stop / quit: delete every owned route. Failed deletions stay recorded.
    @discardableResult
    public func removeAll() -> [String] {
        lock.lock()
        defer { lock.unlock() }
        var warnings: [String] = []
        allowedZones = []
        for record in records.values { warnings.append(contentsOf: removeLocked(record)) }
        directCache = [:]
        warnings.append(contentsOf: saveLocked())
        return warnings
    }

    /// Ledger records for local / reserved addresses (e.g. a sinkholed
    /// 127.0.0.1 recorded before 2026-12-20) are deleted and never re-added:
    /// such a host route overrides lo0 and breaks local services.
    private func purgeUnroutableLocked() -> [String] {
        var warnings: [String] = []
        for record in records.values {
            guard let host = IPv4CIDR.parse("\(record.address)/32"),
                  WholeDomainDNSRelay.unroutableAnswerCIDRs.contains(where: { $0.overlaps(host) })
            else { continue }
            warnings.append(contentsOf: removeLocked(record))
            warnings.append("已撤掉本机 / 保留地址 \(record.address) 的直连路由（不该加）")
        }
        return warnings
    }

    private func removeLocked(_ record: ResolvedRouteRecord) -> [String] {
        defer { if records[record.address] == nil { directCache[record.address] = nil } }
        if mainOwns(record.spec) || mainTargets().contains(where: { $0.description == record.spec.cidr }) {
            // The main list routes this address now; release, never delete.
            records[record.address] = nil
            return []
        }
        guard let present = routeExists(record.spec) else { return ["无法核实整域路由归属，暂留账本：\(record.address)"] }
        guard present else { records[record.address] = nil; return [] }
        let result = mutate(address: record.address, gateway: record.gateway, action: "delete")
        if result.succeeded || result.failureReason.contains("not in table") || routeExists(record.spec) == false {
            records[record.address] = nil
            return []
        }
        return ["删除整域直连路由 \(record.address) via \(record.gateway) 失败：\(result.failureReason)"]
    }

    private func saveLocked() -> [String] {
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        encoder.outputFormatting = [.sortedKeys]
        do {
            try FileManager.default.createDirectory(
                at: ledgerURL.deletingLastPathComponent(),
                withIntermediateDirectories: true
            )
            let data = try encoder.encode(records.values.sorted { $0.address < $1.address })
            try data.write(to: ledgerURL, options: .atomic)
            return []
        } catch {
            return ["保存整域直连路由账本失败：\(error.localizedDescription)"]
        }
    }

    private func physicalNetwork() -> (gateway: String, interfaceName: String)? {
        if let network, now().timeIntervalSince(network.at) < Self.networkCacheLifetime {
            return (network.gateway, network.interfaceName)
        }
        let result = runner.run("/usr/sbin/netstat", arguments: ["-rn", "-f", "inet"])
        guard result.succeeded else { return network.map { ($0.gateway, $0.interfaceName) } }
        let defaults = RouteOutputParser.parseRouteTable(result.stdout).filter {
            $0.destination == "default" && IPv4CIDR.parseAddress($0.gateway) != nil && !Self.isVirtual($0.interfaceName)
        }
        guard let entry = defaults.first else { return network.map { ($0.gateway, $0.interfaceName) } }
        // If the gateway changed underneath us, new routes use the new one;
        // HelperService moves the old ones on its next refresh.
        network = (entry.gateway, entry.interfaceName, now())
        return (entry.gateway, entry.interfaceName)
    }

    private func mutate(address: String, gateway: String, action: String) -> CommandResult {
        runner.run("/sbin/route", arguments: ["-n", action, "-host", address, gateway])
    }

    private func selectedInterface(_ address: String) -> String? {
        let result = runner.run("/sbin/route", arguments: ["-n", "get", address])
        guard result.succeeded else { return nil }
        return RouteOutputParser.parseRouteGetEntry(result.stdout)?.interfaceName
    }

    private func routeExists(_ spec: RouteSpec) -> Bool? {
        let result = runner.run("/usr/sbin/netstat", arguments: ["-rn", "-f", "inet"])
        guard result.succeeded, result.stdout.contains("Destination") else { return nil }
        let matching = RouteOutputParser.parseRouteTable(result.stdout).filter { entry in
            IPv4CIDR.canonical(entry.destination) == IPv4CIDR.canonical(spec.cidr) && entry.gateway == spec.gateway
        }
        guard matching.contains(where: { $0.interfaceName == spec.interfaceName && !$0.flags.contains("W") })
        else { return false }
        // The delete command is selected by host and gateway, not interface.
        // A scoped duplicate could select another owner's route: retry instead.
        return matching.count == 1 ? true : nil
    }

    static func isVirtual(_ interfaceName: String) -> Bool {
        interfaceName == "lo0"
            || interfaceName.hasPrefix("utun")
            || interfaceName.hasPrefix("bridge")
            || interfaceName.hasPrefix("awdl")
            || interfaceName.hasPrefix("llw")
            || interfaceName.hasPrefix("tap")
            || interfaceName.hasPrefix("tun")
            || interfaceName.hasPrefix("ipsec")
    }
}
