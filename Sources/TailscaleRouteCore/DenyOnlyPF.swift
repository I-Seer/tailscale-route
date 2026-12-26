import Darwin
import Foundation

/// Deny-only PF program: a matching rule can ONLY veto a packet. A packet not
/// denied here continues normal evaluation of Apple's and third-party rules.
/// This is a *new-flow* ceiling; incumbent PF states are a separate fact.
public struct DenyOnlyPFProgram: Sendable {
    struct Table: Sendable {
        let scope: String // relative named anchor path
        let name: String
        var members: Set<String>
        /// Contains the approved IPv4 direct set, so a newly approved address is
        /// added here in place instead of reloading the whole ruleset.
        var followsDirectIPv4 = false
    }
    /// Deterministic path-independent serialization for the generation digest.
    let text: String
    let scopeRules: [String:[String]]
    let childNames: [String:[String]]
    var tables: [Table]
    let anchors: Set<String>
    let limitations: [String]
    /// These addresses have their own immutable, higher-priority restriction.
    /// A later wildcard DNS answer must not put them in a general live table.
    let reservedDNS: Set<String>
    let dnsUID: uid_t?

    func directIPv4Updates(_ addresses: [String]) -> Set<String> {
        Set(addresses.filter { !$0.contains(":") }.compactMap(DenyOnlyPF.canonical)).subtracting(reservedDNS)
    }

    /// Only the logging attribute differs. Re-materialize live table members
    /// because DNS can add addresses in place after the last ruleset render.
    /// Never change a direction, match, action, rule order or table membership.
    func withRejectedLogging(unit: Int?) -> DenyOnlyPFProgram {
        precondition(unit.map { (1...15).contains($0) } ?? true)
        var rules = scopeRules
        for (scope, rows) in rules {
            rules[scope] = rows.map { row in
                if let table = tables.first(where: { $0.scope == scope &&
                    (row == "table <" + $0.name + ">" || row.hasPrefix("table <" + $0.name + "> {")) }) {
                    return "table <" + table.name + ">" + (table.members.isEmpty ? "" :
                        " { " + table.members.sorted().joined(separator: ", ") + " }")
                }
                guard row.hasPrefix("block drop ") else { return row }
                let base = row.replacingOccurrences(of: #" log \(user, to pflog[0-9]+\)"#,
                    with: "", options: .regularExpression)
                // Incoming traffic is not the requested observation. Directionless
                // denies may generate a record; the decoder discards inbound.
                guard let unit, !base.hasPrefix("block drop in "), let pos = base.range(of: " quick ") else { return base }
                var decorated = base
                decorated.insert(contentsOf: " log (user, to pflog\(unit))", at: pos.lowerBound)
                return decorated
            }
        }
        let serialized = rules.keys.sorted().map { "# SCOPE \($0)\n" + (rules[$0] ?? []).joined(separator: "\n") }.joined(separator: "\n") + "\n"
        return DenyOnlyPFProgram(text: serialized, scopeRules: rules, childNames: childNames,
            tables: tables, anchors: anchors, limitations: limitations, reservedDNS: reservedDNS, dnsUID: dnsUID)
    }

    private func fileName(_ scope: String, suffix: String) -> String {
        (scope.isEmpty ? "root" : scope.replacingOccurrences(of:"/",with:"--")) + suffix
    }
    /// One file per level, each loaded into exactly its own anchor. Table definitions
    /// are in the ruleset that uses them. The caller provides a fresh private directory.
    func writeFiles(in directory: URL) throws -> [String: URL] {
        var files: [String: URL] = [:]
        for (scope, rules) in scopeRules {
            for name in childNames[scope] ?? [] {
                guard scopeRules[scope.isEmpty ? name : scope + "/" + name] != nil else { throw DenyOnlyPF.Invalid.input("子锚缺失") }
            }
            let file = directory.appendingPathComponent(fileName(scope, suffix: ".pf"))
            try Data((rules.joined(separator: "\n") + "\n").utf8).write(to: file, options: .withoutOverwriting)
            try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: file.path)
            files[scope] = file
        }
        return files
    }
}

enum DenyOnlyPF {
    enum Invalid: LocalizedError {
        case input(String)
        var errorDescription: String? { switch self { case .input(let s): return "否决规则输入不可确认：\(s)" } }
    }
    struct Physical: Sendable {
        let interface: String
        let prefixes: [String]
        let dhcpServer: String?
    }
    private struct Endpoint: Hashable {
        let ip: String
        let port: UInt16
        let tcp: Bool
    }
    static func canonical(_ raw: String) -> String? {
        if !raw.contains(":") {
            guard let c = IPv4CIDR.parse(raw) else { return nil }
            return c.prefixLength == 32 ? String(c.description.dropLast(3)) : c.description
        }
        let p = raw.split(separator: "/", omittingEmptySubsequences: false)
        guard (1...2).contains(p.count), !p[0].contains("%"), let addr = LANAddress(String(p[0])),
              addr.bytes.count == 16 else { return nil }
        guard let n = p.count == 1 ? 128 : Int(p[1]), (0...128).contains(n) else { return nil }
        var bytes = addr.bytes
        for bit in n..<128 { bytes[bit/8] &= ~(UInt8(1) << (7-bit%8)) }
        var out = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
        guard bytes.withUnsafeBytes({ inet_ntop(AF_INET6, $0.baseAddress, &out, socklen_t(out.count)) }) != nil else { return nil }
        let ip = String(cString: out)
        return n == 128 ? ip : "\(ip)/\(n)"
    }

    /// Address bytes of a sockaddr. macOS shortens netmasks to their last non-zero byte
    /// (sa_len 7 for 255.255.255.0), so bytes beyond sa_len are zero, not an error.
    static func addressBytes(_ pointer: UnsafePointer<sockaddr>, family: Int32) -> [UInt8]? {
        let (offset, count): (Int, Int)
        switch family {
        case AF_INET: (offset, count) = (4, 4)   // after sin_len, sin_family, sin_port
        case AF_INET6: (offset, count) = (8, 16) // … and sin6_flowinfo
        default: return nil
        }
        let raw = UnsafeRawPointer(pointer), available = Int(pointer.pointee.sa_len)
        return (offset..<offset + count).map { $0 < available ? raw.load(fromByteOffset: $0, as: UInt8.self) : 0 }
    }

    /// Actual, binary prefix capture from selected physical interface, no fixed Wi-Fi CIDR.
    /// Called by the future explicitly activated verifier only.
    static func physicalPrefixes(interface: String) throws -> [String] {
        var list: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&list) == 0, let first = list else { throw Invalid.input("物理接口地址读取失败") }
        defer { freeifaddrs(first) }
        var p: UnsafeMutablePointer<ifaddrs>? = first
        var result = Set<String>()
        while let c = p {
            defer { p = c.pointee.ifa_next }
            guard String(cString: c.pointee.ifa_name) == interface,
                  let a = c.pointee.ifa_addr, let m = c.pointee.ifa_netmask,
                  a.pointee.sa_family == m.pointee.sa_family || m.pointee.sa_family == 0 else { continue }
            let family = Int32(a.pointee.sa_family)
            guard let address = addressBytes(a, family: family), let mask = addressBytes(m, family: family) else { continue }
            var length = 0, sawZero = false
            for b in mask {
                for i in (0..<8).reversed() {
                    if (b >> i) & 1 == 1 {
                        guard !sawZero else { throw Invalid.input("非连续掩码") }; length += 1
                    } else { sawZero = true }
                }
            }
            guard length > 0 else { throw Invalid.input("接口含默认范围而不是明确直连网段") }
            let network = zip(address,mask).map { $0.0 & $0.1 }
            var buf = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
            guard network.withUnsafeBytes({ inet_ntop(family, $0.baseAddress, &buf, socklen_t(buf.count)) }) != nil,
                  let text = canonical(String(cString: buf) + "/\(length)") else { continue }
            result.insert(text)
        }
        guard !result.isEmpty else { throw Invalid.input("未读到选中物理接口的真实前缀") }
        return result.sorted()
    }

    private final class Builder {
        var scopeRules: [String:[String]] = ["":["# DENY ONLY / NEW-FLOW CEILING; no pass or state actions"]]
        var childNames: [String:[String]] = [:]
        var tables: [DenyOnlyPFProgram.Table] = []
        var anchors: Set<String> = []
        var scope: [String] = []
        var current: String { scope.joined(separator:"/") }
        func emit(_ text: String) { scopeRules[current,default:[]].append(text) }
        func anchor(_ name: String, _ predicate: String, _ body: () throws -> Void) rethrows {
            emit("anchor \"\(name)\" \(predicate)")
            childNames[current,default:[]].append(name)
            scope.append(name); anchors.insert(current); scopeRules[current] = []
            defer { scope.removeLast() }
            try body()
        }
        func table(_ values: Set<String>, followsDirectIPv4: Bool = false) -> String {
            // The kernel cannot store the all-zero address in a table and drops it silently.
            // As a source it only occurs while an address is being assigned, which the
            // outgoing rules do not restrict.
            let canonical = Set(values.compactMap(DenyOnlyPF.canonical)).subtracting(["0.0.0.0", "::"])
            let name = "tr75_\(tables.count)"
            tables.append(.init(scope:current,name:name,members:canonical,followsDirectIPv4:followsDirectIPv4))
            // Not "const": approved addresses are added to the live table later.
            emit("table <\(name)>" + (canonical.isEmpty ? "" : " { \(canonical.sorted().joined(separator:", ")) }"))
            return "<\(name)>"
        }
        func deny(_ rest: String) {
            if rest.hasPrefix("out ") { emit("block drop out quick " + rest.dropFirst(4)) }
            else if rest.hasPrefix("in ") { emit("block drop in quick " + rest.dropFirst(3)) }
            else { emit("block drop quick " + rest) }
        }
    }

    static func allowedDNSUID(_ uid: uid_t?) -> uid_t? {
        guard let uid, uid > 0, uid <= uid_t(Int32.max) else { return nil }
        return uid
    }

    static func render(physical: [Physical], tunnel: String?,
                       reconnect: [GuardPFPreview.Endpoint], direct: [String], helperDNS: [String],
                       domainsPresent: Bool, dnsUID: uid_t? = nil) throws -> DenyOnlyPFProgram {
        guard physical.count == 1, let phys = physical.first,
              KillSwitchRules.isSafeInterfaceName(phys.interface),
              !phys.interface.hasPrefix("utun"), !phys.interface.hasPrefix("lo"),
              phys.prefixes.allSatisfy({ canonical($0) != nil }), !phys.prefixes.isEmpty,
              reconnect.count > 0, reconnect.count <= 4096,
              reconnect.allSatisfy({ KillSwitchRules.isAddressLiteral($0.ip) && $0.port != 0 && ![53,853].contains($0.port) }),
              helperDNS.allSatisfy({ !$0.utf8.contains(0) && KillSwitchRules.isAddressLiteral($0) }),
              direct.allSatisfy({ v in
                  if let network = IPv4CIDR.parse(v), !v.contains(":") {
                      return network.prefixLength >= 8 && !IPv4CIDR.protectedRouteCIDRs.contains { $0.overlaps(network) }
                  }
                  guard !v.contains("/"), let a = LANAddress(v), let g = LANAddress("2000::") else { return false }
                  return a.belongs(to: g, prefix: 3)
              }),
              tunnel.map({ $0.hasPrefix("utun") && !$0.dropFirst(4).isEmpty
                  && $0.dropFirst(4).allSatisfy { $0.isASCII && $0.isNumber }
                  && KillSwitchRules.isSafeInterfaceName($0) }) ?? true
        else { throw Invalid.input("接口、分流、重连或 DNS") }
        // Only the physical path is constrained. There is no fault mode,
        // node-wide exception or rule that filters the verified tunnel.
        let reserved = Set(helperDNS.compactMap(canonical)).subtracting(["0.0.0.0", "::"])
        let worker = domainsPresent && !reserved.isEmpty ? allowedDNSUID(dnsUID) : nil
        let ordinary = direct.filter { raw in canonical(raw).map { !reserved.contains($0) } ?? false }
        let endpoints = Set(reconnect.compactMap { e -> Endpoint? in
            guard let ip = canonical(e.ip), !reserved.contains(ip) else { return nil }
            return Endpoint(ip: ip, port: e.port, tcp: e.proto == .tcp)
        })
        let b = Builder()
        func outsideTunnel() throws {
            // This condition includes every newly appearing non-lo0/non-Tailscale
            // interface. Unknown interfaces are denied before any scoped exception.
            let linkLocal = b.table(["fe80::/10","ff02::/16"])
            b.deny("on ! \(phys.interface) inet all")
            b.deny("out on ! \(phys.interface) inet6 from any to ! \(linkLocal)")
            b.deny("in on ! \(phys.interface) inet6 from ! \(linkLocal) to any")
            try b.anchor("p", "on \(phys.interface)") {
                for ipv6 in [false,true] {
                    try familyRules(b, ipv6: ipv6, physical: phys,
                                    endpoints: endpoints, direct: ordinary, reservedDNS: reserved, dnsUID: worker)
                }
            }
        }
        try b.anchor("n","on ! lo0") {
            if let tunnel {
                try b.anchor("o","on ! \(tunnel)") { try outsideTunnel() }
            } else { try outsideTunnel() }
        }
        // Compact names keep full Darwin PF anchor path below its fixed rule field limit.
        let text = b.scopeRules.keys.sorted().map { "# SCOPE \($0)\n" + (b.scopeRules[$0] ?? []).joined(separator:"\n") }.joined(separator:"\n")+"\n"
        guard text.utf8.count <= 1_000_000,
              b.tables.allSatisfy({ $0.members.count <= 16384 }) else { throw Invalid.input("候选规模过大") }
        return DenyOnlyPFProgram(text:text,scopeRules:b.scopeRules,childNames:b.childNames,tables:b.tables,anchors:b.anchors,
            limitations: ["既有或其他防火墙新建 PF state 可绕过新规则；不清全局 state",
                          "包级地址/端口上限，不是应用身份保证；协议0等特殊原始包未获覆盖验证"],
            reservedDNS: reserved, dnsUID: worker)
    }

    private static func familyRules(_ b: Builder, ipv6: Bool,
                                    physical: Physical, endpoints: Set<Endpoint>, direct: [String],
                                    reservedDNS: Set<String>, dnsUID: uid_t?) throws {
        let af = ipv6 ? "inet6" : "inet"
        func family(_ s: String) -> Bool { s.contains(":") == ipv6 }
        var general = Set((physical.prefixes + direct).filter(family))
        general.formUnion(ipv6 ? ["fe80::/10","ff00::/8"] : ["169.254.0.0/16","224.0.0.0/4","255.255.255.255"])
        let ndp: Set<String> = ipv6 ? ["fe80::/10","ff02::/16","::"] : []
        var dhcp = Set(physical.prefixes.filter(family))
        dhcp.formUnion(ipv6 ? ["fe80::/10","ff02::1:2","::"] : ["0.0.0.0","255.255.255.255"])
        if let server = physical.dhcpServer, family(server), KillSwitchRules.isAddressLiteral(server) { dhcp.insert(server) }
        let ep = endpoints.filter { family($0.ip) }
        let reserved = reservedDNS.filter(family)
        let nameservers: Set<String> = dnsUID == nil ? [] : reserved
        var addressCeiling = general.union(dhcp).union(ndp).union(nameservers)
        addressCeiling.formUnion(ep.map(\.ip))
        let live = !ipv6
        let allTable = b.table(addressCeiling, followsDirectIPv4: live)
        let generalTable = b.table(general, followsDirectIPv4: live)
        let dnsTable = reserved.isEmpty ? "" : b.table(reserved)

        // This immutable ceiling precedes LAN, explicit CIDRs, dynamic tables,
        // DHCP and Tailscale exceptions. Only a verified worker may originate
        // TCP/UDP DNS, including when another rule covers a wider prefix.
        if !reserved.isEmpty {
            if let dnsUID {
                b.deny("out \(af) from any to \(dnsTable) fragment")
                b.deny("in \(af) from \(dnsTable) to any fragment")
                b.deny("out \(af) proto { tcp udp } from any to \(dnsTable) port != 53")
                b.deny("in \(af) proto { tcp udp } from \(dnsTable) port != 53 to any")
                // Darwin PF does not match an unattributed socket with a
                // numeric comparison alone. Explicitly deny unknown as well.
                for owner in ["= unknown", "!= \(dnsUID)"] {
                    b.deny("out \(af) proto { tcp udp } from any to \(dnsTable) port 53 user \(owner)")
                    b.deny("in \(af) proto { tcp udp } from \(dnsTable) port 53 to any user \(owner)")
                }
                let other = (1...255).filter { $0 != 6 && $0 != 17 && $0 != (ipv6 ? 1 : 58) }
                    .map(String.init).joined(separator: ", ")
                b.deny("out \(af) proto { \(other) } from any to \(dnsTable)")
                b.deny("in \(af) proto { \(other) } from \(dnsTable) to any")
            } else {
                // No service, no domain rules or no verified identity.
                b.deny("out \(af) from any to \(dnsTable)")
                b.deny("in \(af) from \(dnsTable) to any")
            }
        }

        // For nonselected interfaces, new flows are rejected by the enclosing
        // interface guard, including a network adapter appearing after this snapshot.
        b.deny("out \(af) from any to ! \(allTable)")
        b.deny("in \(af) from ! \(allTable) to any")

        for direction in ["out","in"] {
            let outgoing = direction == "out"
            for tcp in [true,false] {
                let proto = tcp ? "tcp" : "udp"
                var ports: [UInt16:Set<String>] = [:]
                for e in ep where e.tcp == tcp { ports[e.port,default:[]].insert(e.ip) }
                if !nameservers.isEmpty { ports[53,default:[]].formUnion(nameservers) }
                let dhcpRemote: UInt16 = ipv6 ? 547 : 67
                let dhcpLocal: UInt16 = ipv6 ? 546 : 68
                var unrestrictedDHCPPort = general
                if !tcp {
                    unrestrictedDHCPPort.formUnion(ports[dhcpRemote] ?? [])
                    ports[dhcpRemote,default:[]].formUnion(dhcp)
                }
                guard ports.count <= 128 else { throw Invalid.input("特殊端口数量异常") }
                func predicate(_ table: String, _ port: String) -> String {
                    outgoing ? "from any to ! \(table) port \(port)" : "from ! \(table) port \(port) to any"
                }
                // Explicit disjoint windows cover every TCP/UDP remote-port value.
                var next = 0
                for port in ports.keys.sorted() {
                    let i = Int(port)
                    if next < i {
                        let range = next == i-1 ? String(next) : "\(next):\(i-1)"
                        b.deny("\(direction) \(af) proto \(proto) \(predicate(generalTable,range))")
                    }
                    let allowed = b.table(general.union(ports[port] ?? []), followsDirectIPv4: live)
                    b.deny("\(direction) \(af) proto \(proto) \(predicate(allowed,String(port)))")
                    next = i+1
                }
                if next <= 65535 {
                    let range = next == 65535 ? "65535" : "\(next):65535"
                    b.deny("\(direction) \(af) proto \(proto) \(predicate(generalTable,range))")
                }
                if !tcp {
                    let unrestricted = b.table(unrestrictedDHCPPort, followsDirectIPv4: live)
                    if outgoing { b.deny("out \(af) proto udp from any port != \(dhcpLocal) to ! \(unrestricted) port \(dhcpRemote)") }
                    else { b.deny("in \(af) proto udp from ! \(unrestricted) port \(dhcpRemote) to any port != \(dhcpLocal)") }
                }
            }
            // macOS PF's documented protocol grammar does not allow proto !.
            // Enumerate recognized non-TCP/UDP protocol values except ICMPv6;
            // protocol value 0/raw handling remains an explicit coverage gap.
            let denied = (1...255).filter { $0 != 6 && $0 != 17 && $0 != 58 && (!ipv6 || $0 != 1) }
                .map(String.init).joined(separator:", ")
            let peer = outgoing ? "from any to ! \(generalTable)" : "from ! \(generalTable) to any"
            b.deny("\(direction) \(af) proto { \(denied) } \(peer)")
            if ipv6 {
                let icmpTable = b.table(general.union(ndp))
                let p = outgoing ? "from any to ! \(icmpTable)" : "from ! \(icmpTable) to any"
                b.deny("\(direction) inet6 proto icmp6 \(p)")
                let types = (0...255).filter { ![133,134,135,136].contains($0) }.map(String.init).joined(separator:", ")
                b.deny("\(direction) inet6 proto icmp6 \(peer) icmp6-type { \(types) }")
            }
        }
        // Enforce DNS and DoT even for otherwise authorized direct addresses.
        b.deny("out \(af) proto { tcp udp } from any to any port 853")
        if nameservers.isEmpty {
            b.deny("out \(af) proto { tcp udp } from any to any port 53")
            b.deny("in \(af) proto { tcp udp } from any port 53 to any")
        } else {
            b.deny("out \(af) proto { tcp udp } from any to ! \(dnsTable) port 53")
            b.deny("in \(af) proto { tcp udp } from ! \(dnsTable) port 53 to any")
        }
        b.deny("in \(af) proto { tcp udp } from any to any port { 53, 853 }")
        b.deny("in \(af) proto { tcp udp } from any port 853 to any")
    }
}
