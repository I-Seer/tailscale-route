import Foundation
import Darwin
import Testing
@testable import TailscaleRouteCore

private let splitResolvers = ["203.0.113.53", "198.51.100.53"]
private let splitWorker: uid_t = 42042

/// Include exact manual/relay collisions and a broader direct prefix.
private func splitProgram(uid: uid_t? = nil, domains: Bool = true) throws -> DenyOnlyPFProgram {
    let link = DenyOnlyPF.Physical(interface: "en0", prefixes: ["192.168.10.0/24", "fe80::/64"],
                                   dhcpServer: "192.168.10.1")
    return try DenyOnlyPF.render(physical: [link], tunnel: "utun2",
        reconnect: [.init(splitResolvers[0], 443, .tcp), .init(splitResolvers[1], 41641, .udp),
                    .init("203.0.114.10", 443, .tcp), .init("203.0.114.20", 41641, .udp)],
        direct: [splitResolvers[0] + "/32", splitResolvers[1], "203.0.113.0/24", "203.0.114.30"],
        helperDNS: splitResolvers, domainsPresent: domains, dnsUID: uid)
}

@Test func splitDNSProducesOfflinePFScopes() throws {
    let active = try splitProgram(uid: splitWorker)
    let variants = ["active": active, "logged": active.withRejectedLogging(unit: 15),
                    "missing": try splitProgram(), "paused": try splitProgram(uid: splitWorker, domains: false)]
    #expect(variants.count == 4)
    // Explicit opt-in: write each candidate scope to an empty test directory.
    // No root, pfctl invocation or live anchor is involved.
    guard let path = ProcessInfo.processInfo.environment["TAILSCALE_ROUTE_PF_TEST_DIR"] else { return }
    let base = URL(fileURLWithPath: path, isDirectory: true)
    let contents = try FileManager.default.contentsOfDirectory(atPath: path)
    try #require(path.hasPrefix("/") && contents.isEmpty)
    for (name, program) in variants {
        let folder = base.appendingPathComponent(name, isDirectory: true)
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: false,
                                                attributes: [.posixPermissions: 0o700])
        let files = try program.writeFiles(in: folder)
        #expect(files.count == program.scopeRules.count)
    }
}

private func dnsRestriction(_ program: DenyOnlyPFProgram) throws -> (table: String, rules: [String]) {
    let entry = try #require(program.tables.first {
        !$0.followsDirectIPv4 && $0.members == Set(splitResolvers)
    })
    let scope = try #require(program.scopeRules[entry.scope])
    return ("<\(entry.name)>", scope.filter { $0.hasPrefix("block ") })
}

@Test func splitDNSRequiresPositiveVerifiedWorkerAndActiveDomainRules() throws {
    for policy in [try splitProgram(), try splitProgram(uid: 0), try splitProgram(uid: uid_t.max),
                   try splitProgram(uid: splitWorker, domains: false)] {
        let (table, rules) = try dnsRestriction(policy)
        #expect(policy.dnsUID == nil)
        #expect(rules.contains("block drop out quick inet from any to \(table)"))
        #expect(rules.contains("block drop in quick inet from \(table) to any"))
        #expect(rules.contains("block drop out quick inet proto { tcp udp } from any to any port 53"))
        #expect(!rules.contains { $0.contains(" user ") })
        #expect(policy.tables.filter(\.followsDirectIPv4).allSatisfy { $0.members.isDisjoint(with: splitResolvers) })
    }
}

@Test func splitDNSOverridesManualCIDRsReconnectAndWildcardTables() throws {
    let policy = try splitProgram(uid: splitWorker)
    let (table, rules) = try dnsRestriction(policy)
    #expect(policy.dnsUID == splitWorker)
    #expect(policy.reservedDNS == Set(splitResolvers))
    let updates = policy.directIPv4Updates([splitResolvers[0], splitResolvers[1] + "/32", "203.0.114.90"])
    #expect(updates == ["203.0.114.90"])
    let otherAddresses = policy.tables.filter(\.followsDirectIPv4)
    #expect(otherAddresses.allSatisfy { $0.members.contains("203.0.114.30") && $0.members.contains("203.0.113.0/24") })
    #expect(otherAddresses.contains { $0.members.contains("203.0.114.10") })
    #expect(otherAddresses.contains { $0.members.contains("203.0.114.20") })
    for direction in ["out", "in"] {
        let prefix = "block drop \(direction) quick inet"
        let peer = direction == "out" ? "from any to \(table)" : "from \(table) to any"
        let traffic = prefix + " proto { tcp udp } "
        let restricted = direction == "out" ? "from any to \(table) port != 53" : "from \(table) port != 53 to any"
        let dns = direction == "out" ? "from any to \(table) port 53" : "from \(table) port 53 to any"
        #expect(rules.contains(prefix + " " + peer + " fragment"))
        #expect(rules.contains(traffic + restricted))
        let ownerPrefix = traffic + dns + " user "
        let owners = rules.filter { $0.hasPrefix(ownerPrefix) }.map { String($0.dropFirst(ownerPrefix.count)) }
        #expect(owners == ["= unknown", "!= \(splitWorker)"])
        // Evaluate the actual emitted owner comparisons. UID 0 must hit
        // the same denial as any other process outside the worker account.
        for uid: uid_t? in [nil, 0, 501, splitWorker] {
            let denied = owners.contains { expression in
                guard let uid else { return expression == "= unknown" }
                return expression.hasPrefix("!= ") && uid_t(expression.dropFirst(3)) != uid
            }
            #expect(denied == (uid != splitWorker))
        }
        let nonTCPUDP = try #require(rules.first { $0.hasPrefix(prefix + " proto { 1,") && $0.hasSuffix(peer) })
        #expect(!nonTCPUDP.contains(", 6,") && !nonTCPUDP.contains(", 17,"))
        #expect(nonTCPUDP.contains(", 47,") && nonTCPUDP.contains(", 132,"))
    }
    #expect(rules.contains("block drop out quick inet proto { tcp udp } from any to ! \(table) port 53"))
    #expect(rules.contains("block drop out quick inet proto { tcp udp } from any to any port 853"))
    #expect(!policy.text.contains("pass quick"))
    let logged = policy.withRejectedLogging(unit: 15)
    #expect(logged.dnsUID == policy.dnsUID && logged.reservedDNS == policy.reservedDNS)
    #expect(logged.withRejectedLogging(unit: nil).text == policy.text)
}

@Test func splitDNSReadbackNormalizesOnlyTheVerifiedWorkerName() throws {
    let base = "block drop out quick inet proto udp from any to <servers> port = 53 user != "
    let numeric = base + String(splitWorker)
    let name = "_fixture_dns"
    #expect(try NativeTrustedExitBackend.normalizedDNSOwner(numeric, uid: splitWorker, account: nil) == numeric)
    #expect(try NativeTrustedExitBackend.normalizedDNSOwner(base + name, uid: splitWorker, account: name) == numeric)
    for other in ["0", "root", "501", "unknown", "_different", name + "_different"] {
        #expect(throws: NativeTrustedExitBackend.Refusal.self) {
            try NativeTrustedExitBackend.normalizedDNSOwner(base + other, uid: splitWorker, account: name)
        }
    }
    #expect(throws: NativeTrustedExitBackend.Refusal.self) {
        try NativeTrustedExitBackend.normalizedDNSOwner(numeric, uid: nil, account: nil)
    }
}

// Pure source tests, added for future authorized offline regression. Never
// execute pfctl, sockets, or system observation.
@Test func denyOnlyNeverGrantsAndKeepsUnknownInterfaceOutside() throws {
    let physical = DenyOnlyPF.Physical(interface:"en7",prefixes:["192.168.10.0/24","fe80::/64"],dhcpServer:"192.168.10.1")
    let program = try DenyOnlyPF.render(physical:[physical],tunnel:"utun2",
        reconnect:[.init("198.51.100.8",41641,.udp)],direct:["203.0.113.9"],helperDNS:["8.8.8.8"],domainsPresent:true)
    #expect(!program.text.split(whereSeparator:\.isNewline).contains{$0.trimmingCharacters(in:.whitespaces).hasPrefix("pass ")})
    #expect(program.text.contains("anchor \"n\" on ! lo0"))
    #expect(program.text.contains("anchor \"o\" on ! utun2"))
    #expect(program.text.contains("block drop quick on ! en7 inet all"))
    // Live tables receive new approved addresses in place, so none may be const.
    #expect(!program.text.contains(" const"))
    #expect(program.tables.contains { $0.followsDirectIPv4 && $0.members.contains("203.0.113.9") })
    // A transport UDP exception is never a general direct address.
    #expect(program.tables.filter(\.followsDirectIPv4).contains { !$0.members.contains("198.51.100.8") })
    #expect(program.tables.filter(\.followsDirectIPv4).allSatisfy { $0.members.contains("203.0.113.9") })
    #expect(!program.text.contains("on utun2"))
    #expect(!program.text.contains("8854"))
    let offline = try DenyOnlyPF.render(physical:[physical], tunnel:nil,
        reconnect:[.init("198.51.100.8",41641,.udp)], direct:["203.0.113.9"], helperDNS:["8.8.8.8"],domainsPresent:true)
    #expect(offline.tables.map(\.members) == program.tables.map(\.members))
    #expect(offline.scopeRules["n/p"] == program.scopeRules["n/o/p"])
}
@Test func denyOnlyOrderAcceptsLaterIncumbentsButRejectsEarlyPass() throws {
    let root = ["-sr"]
    let children = ["-a","com.apple","-s","Anchors"]
    let translation = ["-a","*","-sn"]
    let read: PFCoexistenceEvidence.Read = { args in
        if args == root { return "block drop all\nanchor \"com.apple/*\" all\nanchor \"incumbent\" all\n" }
        if args == children { return "100.ExampleFilter\n250.Example\n" }
        if args == translation { return "" }
        throw PFCoexistenceEvidence.Refusal(reason:"unexpected fixture query")
    }
    try PFCoexistenceEvidence.verify(read:read)
    #expect(throws: PFCoexistenceEvidence.Refusal.self) {
        try PFCoexistenceEvidence.verify { args in
            args == root ? "pass quick all\nanchor \"com.apple/*\" all\n" : try read(args)
        }
    }
    #expect(throws: PFCoexistenceEvidence.Refusal.self) {
        try PFCoexistenceEvidence.verify { args in
            args == translation ? "rdr pass on en0 proto tcp from any to any port 80 -> 127.0.0.1\n" : try read(args)
        }
    }
}
