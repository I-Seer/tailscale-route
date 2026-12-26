import Foundation

/// The routing table can retain the previous interface address on a static
/// route after DHCP renewal. A gateway + interface comparison alone misses it.
/// Called under HelperService's mutation lock, before the full route apply.
enum PhysicalRouteRefresh {
    struct Failure: LocalizedError {
        let reason: String
        var errorDescription: String? { "物理地址变化后的路由重建未完成。\(reason)" }
    }

    private static func validAddress(_ address: String) -> Bool {
        guard let value = IPv4CIDR.parseAddress(address),
              IPv4CIDR.string(from: value) == address else { return false }
        let first = value >> 24
        return first > 0 && first != 127 && first < 224
    }

    static func required(previous: NetworkFingerprint?, current: NetworkFingerprint) -> Bool {
        guard let previous, let oldAddress = previous.physicalIPv4, let newAddress = current.physicalIPv4,
              oldAddress != newAddress, validAddress(oldAddress), validAddress(newAddress),
              let gateway = current.gateway, gateway == previous.gateway, validAddress(gateway),
              let interface = current.physicalInterface, !interface.isEmpty,
              interface == previous.physicalInterface, !ResolvedDomainRouteManager.isVirtual(interface)
        else { return false }
        return true
    }

    /// Only routes in the previous ownership ledgers can be candidates.
    /// Keep the primary ledger and successful fingerprint unchanged until the
    /// normal apply commits. If interrupted, the next apply can retry safely.
    @discardableResult
    static func prepare(previous: NetworkFingerprint?, current: NetworkFingerprint,
                        state: PersistedRouteState, backend: any RouteBackend,
                        resolvedRoutes: ResolvedDomainRouteManager) throws -> Int {
        guard required(previous: previous, current: current),
              let gateway = current.gateway, let interface = current.physicalInterface else { return 0 }
        let managed = state.managedRoutes + state.managedDomainIPv4Routes.map(\.route) + state.managedDNSServerRoutes
        let primary = Set(managed.compactMap { route -> RouteSpec? in
            guard route.gateway == gateway, route.interfaceName == interface,
                  let cidr = IPv4CIDR.parse(route.cidr), cidr.prefixLength > 0,
                  !IPv4CIDR.protectedRouteCIDRs.contains(where: { $0.overlaps(cidr) }) else { return nil }
            return RouteSpec(cidr: cidr.description, gateway: gateway, interfaceName: interface)
        })
        return try resolvedRoutes.rebindSource(gateway: gateway, interface: interface, primary: primary) { relay in
            let planned = primary.union(relay)
            guard !planned.isEmpty else { return 0 }
            let before = try readTable(backend)
            var removals: [RouteSpec] = []
            for spec in planned.sorted(by: { $0.cidr < $1.cidr }) {
                guard let entries = before[spec.cidr] else { continue }
                // PF_ROUTE deletes do not identify an interface. Never choose
                // between scoped duplicates, a clone, or another owner's entry.
                let exact = entries.filter { $0.gateway == spec.gateway && $0.interfaceName == spec.interfaceName
                    && !$0.flags.contains("W") }
                guard let entry = exact.first else { continue }
                guard entries.count == 1, entry.flags.contains("G"), entry.flags.contains("S"),
                      !entry.flags.contains("I"), !entry.flags.contains("R"), !entry.flags.contains("B")
                else { throw Failure(reason: "无法唯一确认静态路由 \(spec.cidr)，保留原账本。") }
                removals.append(spec)
            }
            guard !removals.isEmpty else { return 0 }
            let results = backend.removeBatch(removals, progress: nil)
            let after = try readTable(backend)
            for spec in removals {
                if after[spec.cidr]?.contains(where: {
                    $0.gateway == spec.gateway && $0.interfaceName == spec.interfaceName && !$0.flags.contains("W")
                }) == true {
                    throw Failure(reason: "\(spec.cidr) 旧路由仍在，保留原账本。")
                }
            }
            guard results.count == removals.count else { throw Failure(reason: "路由删除回执不完整。") }
            if let error = results.first(where: { !$0.succeeded }) { throw Failure(reason: error.failureReason) }
            return removals.count
        }
    }

    private static func readTable(_ backend: any RouteBackend) throws -> [String: [RouteEntry]] {
        let snapshot = backend.routeTableSnapshot()
        guard snapshot.succeeded else {
            throw Failure(reason: snapshot.failureReason ?? "无法核实路由表，保留原账本。")
        }
        var entries: [String: [RouteEntry]] = [:]
        for entry in snapshot.routes {
            guard entry.destination != "default", let cidr = IPv4CIDR.canonical(entry.destination) else { continue }
            entries[cidr, default: []].append(entry)
        }
        return entries
    }
}
