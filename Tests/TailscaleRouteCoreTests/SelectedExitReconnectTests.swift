import Foundation
import Testing
@testable import TailscaleRouteCore

private func relayedExit(_ id: String = "A", state: String = "Running") throws -> KillSwitchTailscaleStatus {
    let json = """
    {"BackendState":"\(state)","ExitNodeStatus":{"ID":"\(id)"},
     "Peer":{"selected":{"ID":"\(id)","ExitNode":true,"Addrs":null,"CurAddr":""},
             "other":{"ID":"C","CurAddr":"203.0.113.8:41641"}}}
    """
    return try #require(KillSwitchTailscaleStatus.parse(Data(json.utf8)))
}

@Test func selectedExitRecoveryRestrictsMapToExactPublicUDP() throws {
    let status = try relayedExit()
    let map = Data("""
    {"PrivateKey":"never-cache-this","Peers":[
      {"StableID":"C","Endpoints":["203.0.113.8:41641"]},
      {"StableID":"A","Endpoints":["203.0.113.7:41641","203.0.113.7:41641","[2001:db8::1]:54321",
        "203.0.113.7:0","203.0.113.7:53","203.0.113.7:853","203.0.113.7:65536","example.com:443",
        "192.168.1.1:41641","100.64.0.1:41641","0.0.0.0:41641","127.0.0.1:1","[fe80::1]:41641",
        "[2001:db8::1]junk:123","2001:db8::1:123","[2001:db8::2%en0]:1024"]}]}
    """.utf8)
    var resolver = SelectedExitReconnect()
    let result = resolver.resolve(status: status, expectedNode: "A", lookup: {
        SelectedExitReconnect.candidates(in: map, nodeID: $0)
    })
    #expect(result.reconnect == [.init("2001:db8::1", 54321, .udp), .init("203.0.113.7", 41641, .udp)])
    let encoded = try JSONEncoder().encode(resolver.recent)
    let cache = String(decoding: encoded, as: UTF8.self)
    #expect(!cache.contains("never-cache-this") && !cache.contains("203.0.113.8"))

    let rules = try DenyOnlyPF.render(
        physical: [.init(interface: "en0", prefixes: ["192.168.1.0/24"], dhcpServer: nil)],
        tunnel: "utun2", reconnect: result.reconnect, direct: [], helperDNS: [],
        domainsPresent: false)
    // The candidate is present in the address ceiling and narrow UDP table,
    // but absent from the general direct table and every TCP port exception.
    let tables = rules.tables.filter { $0.members.contains("203.0.113.7") }
    #expect(!tables.isEmpty)
    for name in tables.map(\.name) {
        let references = rules.text.split(separator: "\n").filter { $0.contains("<\(name)>") }
        #expect(!references.contains { $0.contains("proto tcp") })
    }
    #expect(rules.text.contains("proto udp") && rules.text.contains("port 41641"))
}

@Test func selectedExitRecoveryRejectsAmbiguousOrDifferentPeers() throws {
    let duplicate = Data("""
    {"Peers":[{"StableID":"A","Endpoints":["203.0.113.7:41641"]},{"StableID":"A","Endpoints":[]}]}
    """.utf8)
    #expect(SelectedExitReconnect.candidates(in: duplicate, nodeID: "A").isEmpty)
    #expect(SelectedExitReconnect.candidates(in: duplicate, nodeID: "B").isEmpty)
    let switched = Data("""
    {"BackendState":"Running","ExitNodeStatus":{"ID":"B"},
     "Peer":{"old":{"ID":"A","ExitNode":true,"CurAddr":"203.0.113.7:41641"},
             "new":{"ID":"B","CurAddr":"203.0.113.8:41641"}}}
    """.utf8)
    let status = try #require(KillSwitchTailscaleStatus.parse(switched))
    #expect(status.selectedEndpointStrings == ["203.0.113.8:41641"])
    var resolver = SelectedExitReconnect()
    let unused: (String) -> [GuardPFPreview.Endpoint] = { _ in
        Issue.record("Unexpected netmap lookup")
        return []
    }
    let current = resolver.resolve(status: status, expectedNode: "B", lookup: unused)
    #expect(current.reconnect == [.init("203.0.113.8", 41641, .udp)])
    #expect(resolver.resolve(status: status, expectedNode: "A", lookup: unused) == .init())
    #expect(resolver.resolve(status: nil, expectedNode: "B", lookup: unused) == current)
    let stopped = try relayedExit("B", state: "Stopped")
    #expect(resolver.resolve(status: stopped, expectedNode: "B", lookup: unused) == current)
}

@Test func selectedExitDiscoveryUsesExactUDPForLiveAndAdvertisedCandidates() throws {
    func status(_ addresses: [String], _ current: String) throws -> KillSwitchTailscaleStatus {
        let json: [String: Any] = [
            "BackendState": "Running", "ExitNodeStatus": ["ID": "A"],
            "Peer": ["peer": ["ID": "A", "Addrs": addresses, "CurAddr": current] as [String: Any]]
        ]
        let data = try JSONSerialization.data(withJSONObject: json)
        return try #require(KillSwitchTailscaleStatus.parse(data))
    }
    var resolver = SelectedExitReconnect()
    var calls = 0
    let lookup: (String) -> [GuardPFPreview.Endpoint] = { _ in
        calls += 1
        return [.init("203.0.113.9", 12345, .udp)]
    }
    let direct = try status(["203.0.113.8:41641"], "203.0.113.7:41641")
    let live = resolver.resolve(status: direct, expectedNode: "A", lookup: lookup)
    #expect(live.reconnect == [.init("203.0.113.7", 41641, .udp), .init("203.0.113.8", 41641, .udp)])
    let advertised = try status(["203.0.113.8:41641"], "")
    let candidate = resolver.resolve(status: advertised, expectedNode: "A", lookup: lookup)
    #expect(candidate == live)
    #expect(calls == 0)
    let privateOnly = try status(["192.168.1.1:41641", "[fe80::1]:41641"], "10.0.0.1:41641")
    let recovered = resolver.resolve(status: privateOnly, expectedNode: "A", lookup: lookup)
    #expect(calls == 1)
    #expect(recovered.reconnect == [.init("203.0.113.9", 12345, .udp)])
}

@Test func survivingAdvertisementsDoNotExtendOrBroadenMissingDirectTuple() throws {
    let start = Date()
    var resolver = SelectedExitReconnect()
    var status = try relayedExit()
    status.selectedCurrentEndpoint = "203.0.113.8:41641"
    status.selectedEndpointStrings = ["203.0.113.8:41641", "203.0.113.9:41500"]
    let first = resolver.resolve(status: status, expectedNode: "A", now: start, lookup: { _ in [] })
    status.selectedCurrentEndpoint = nil
    status.selectedEndpointStrings = ["203.0.113.9:41500"]
    let transient = resolver.resolve(status: status, expectedNode: "A", now: start.addingTimeInterval(599), lookup: { _ in [] })
    #expect(transient == first)
    let after = resolver.resolve(status: status, expectedNode: "A", now: start.addingTimeInterval(600), lookup: { _ in [] })
    #expect(after.reconnect == [.init("203.0.113.9", 41500, .udp)])
    let logout = try relayedExit(state: "NeedsLogin")
    #expect(resolver.resolve(status: logout, expectedNode: "A", lookup: { _ in [] }).reconnect.isEmpty)
    #expect(resolver.recent == nil)
}

@Test func selectedExitRecoveryThrottlesAndDoesNotReloadForAnUnchangedMap() throws {
    let status = try relayedExit()
    var resolver = SelectedExitReconnect()
    var lookups: [String] = []
    let lookup: (String) -> [GuardPFPreview.Endpoint] = { id in
        lookups.append(id)
        return id == "A" ? [.init("203.0.113.7", 41641, .udp)] : []
    }
    let first = resolver.resolve(status: status, expectedNode: "A", uptime: 0, lookup: lookup)
    let second = resolver.resolve(status: status, expectedNode: "A", uptime: 1, lookup: lookup)
    let refreshed = resolver.resolve(status: status, expectedNode: "A", uptime: 11, lookup: lookup)
    #expect(first == second && first == refreshed)
    #expect(lookups == ["A", "A"])
    let switched = try relayedExit("B")
    #expect(resolver.resolve(status: switched, expectedNode: "B", uptime: 12, lookup: lookup) == .init())
    #expect(resolver.resolve(status: switched, expectedNode: "B", uptime: 13, lookup: lookup) == .init())
    #expect(lookups == ["A", "A", "B"])
}

@Test func selectedExitRecoveryCacheExpiresAndCannotGrantAllPorts() throws {
    let now = Date()
    let cache = SelectedExitReconnect.Recent(nodeID: "A", observedAt: now, endpoints: ["203.0.113.7:41641"])
    var resolver = SelectedExitReconnect(recent: cache)
    #expect(resolver.cached(for: nil).isEmpty)
    #expect(resolver.cached(for: "B").isEmpty)
    #expect(resolver.cached(for: "A", now: now.addingTimeInterval(-1)).isEmpty)
    let status = try relayedExit()
    let restored = resolver.resolve(status: status, expectedNode: "A", now: now, uptime: 0, lookup: { _ in [] })
    #expect(restored.reconnect == [.init("203.0.113.7", 41641, .udp)])
    let expired = resolver.resolve(status: status, expectedNode: "A", now: now.addingTimeInterval(600),
                                   uptime: 600, lookup: { _ in [] })
    #expect(expired.reconnect.isEmpty)
}

private func fixtureRules(_ endpoints: [GuardPFPreview.Endpoint], direct: [String] = []) throws -> DenyOnlyPFProgram {
    try DenyOnlyPF.render(physical: [.init(interface: "en0", prefixes: ["192.168.10.0/24"], dhcpServer: nil)],
                          tunnel: "utun2", reconnect: endpoints, direct: direct, helperDNS: [], domainsPresent: false)
}

private func specialRules(_ rules: DenyOnlyPFProgram, referencing ip: String) -> [String] {
    let names = rules.tables.filter { $0.members.contains(ip) }.map { "<\($0.name)>" }
    return rules.text.split(whereSeparator: \.isNewline).map(String.init).filter { line in
        line.contains(" proto ") && names.contains(where: { line.contains($0) })
    }
}

@Test func protectionBeforeClientStartupPreservesExactUDPThroughRelayDirectAndStopped() throws {
    let relay = "203.0.113.20"
    let server = "203.0.113.30"
    let stable = try #require(NativeTrustedExitBackend.bootstrapEndpoints(
        relays: [.init(relay, 443, .tcp), .init(relay, 3478, .udp)],
        controlHosts: ["login.example", "control.example"], retainingCache: false
    ) { host, type in
        type == "A" ? [host == "login.example" ? "203.0.113.21" : "203.0.113.22"] : []
    })
    let base = try fixtureRules(stable)
    #expect(!base.text.contains(server))
    #expect(specialRules(base, referencing: relay).contains { $0.contains("proto udp") && $0.contains("port 3478") })
    for address in [relay, "203.0.113.21", "203.0.113.22"] {
        let tcp = specialRules(base, referencing: address).filter { $0.contains("proto tcp") }
        #expect(!tcp.isEmpty && tcp.allSatisfy { $0.contains("port 443") })
    }

    let now = Date()
    var resolver = SelectedExitReconnect()
    let empty: (String) -> [GuardPFPreview.Endpoint] = { _ in [] }
    let starting = try relayedExit(state: "Starting")
    let first = resolver.resolve(status: starting, expectedNode: "A", now: now, uptime: 0) { id in
        #expect(id == "A")
        return [.init(server, 41641, .udp), .init(server, 443, .tcp), .init("10.0.0.9", 41641, .udp)]
    }
    #expect(first.reconnect == [.init(server, 41641, .udp)])
    var direct = try relayedExit()
    direct.selectedCurrentEndpoint = server + ":41641"
    direct.selectedEndpointStrings = [server + ":41641"]
    var stopped = try relayedExit(state: "Stopped")
    stopped.selectedEndpointStrings = ["203.0.113.99:9999"]
    let relayed = try relayedExit()
    let expected = try fixtureRules(stable + first.reconnect)
    let exceptions = specialRules(expected, referencing: server)
    #expect(!exceptions.isEmpty && exceptions.allSatisfy { $0.contains("proto udp") && $0.contains("port 41641") })
    let transitions: [KillSwitchTailscaleStatus?] = [relayed, direct, relayed, stopped, nil, starting]
    for (step, status) in transitions.enumerated() {
        let next = resolver.resolve(status: status, expectedNode: "A", now: now.addingTimeInterval(Double(step + 1)),
                                    uptime: Double(step + 1), lookup: empty)
        #expect(next == first)
        let rendered = try fixtureRules(stable + next.reconnect)
        #expect(rendered.text == expected.text)
    }
    // Only an explicit split grant changes a web service's direct permission.
    let userAllowed = try fixtureRules(stable + first.reconnect, direct: [server + "/32"])
    #expect(specialRules(userAllowed, referencing: server).contains { $0.contains("proto tcp") })
    let expired = resolver.resolve(status: stopped, expectedNode: "A", now: now.addingTimeInterval(605),
                                   uptime: 605, lookup: empty)
    #expect(expired.reconnect.isEmpty)
    #expect(try fixtureRules(stable + expired.reconnect).text == base.text)
}

@Test func protectionSwitchRevokesOldPeerAndCannotLearnFromAMismatchedSelection() throws {
    var resolver = SelectedExitReconnect()
    let old = try relayedExit()
    var new = try relayedExit("B", state: "Starting")
    new.selectedCurrentEndpoint = "203.0.113.32:41644"
    new.selectedEndpointStrings = ["203.0.113.32:41644"]
    let oldGrant = resolver.resolve(status: old, expectedNode: "A", uptime: 0) { _ in [.init("203.0.113.31", 41641, .udp)] }
    #expect(oldGrant.reconnect.count == 1)
    let mismatch = resolver.resolve(status: new, expectedNode: "A", uptime: 1) { _ in
        Issue.record("Do not read candidates for a mismatched node")
        return []
    }
    #expect(mismatch.reconnect.isEmpty)
    #expect(resolver.cached(for: "A").isEmpty)
    let current = resolver.resolve(status: new, expectedNode: "B", uptime: 2, lookup: { _ in [] })
    #expect(current.reconnect == [.init("203.0.113.32", 41644, .udp)])
    let policy = try fixtureRules(current.reconnect)
    #expect(!policy.text.contains("203.0.113.31"))
    #expect(!specialRules(policy, referencing: "203.0.113.32").contains { $0.contains("proto tcp") })
    #expect(resolver.resolve(status: nil, expectedNode: nil, lookup: { _ in [] }).reconnect.isEmpty)
}

@Test func bootstrapKeepsKnownGoodControlAndRelayOnPartialDNSFailure() {
    let relays: [GuardPFPreview.Endpoint] = [.init("203.0.113.10", 443, .tcp), .init("203.0.113.10", 3478, .udp)]
    let hosts: Set<String> = ["control.example", "login.example"]
    let incomplete = NativeTrustedExitBackend.bootstrapEndpoints(
        relays: relays, controlHosts: hosts, retainingCache: true
    ) { host, type in
        if host == "control.example" && type == "A" { return nil }
        return type == "A" ? ["203.0.113.11"] : ["2001:db8::12"]
    }
    #expect(incomplete == nil)
    let noAAAA = NativeTrustedExitBackend.bootstrapEndpoints(
        relays: relays, controlHosts: hosts, retainingCache: true
    ) { _, type in type == "A" ? ["203.0.113.11"] : [] }
    #expect(noAAAA?.count == 3)
    let missing = NativeTrustedExitBackend.bootstrapEndpoints(
        relays: relays, controlHosts: hosts, retainingCache: false
    ) { host, _ in host == "control.example" ? ["192.168.1.1"] : ["203.0.113.11"] }
    #expect(missing == nil)
    let noRelay = NativeTrustedExitBackend.bootstrapEndpoints(
        relays: [.init("203.0.113.10", 3478, .udp)], controlHosts: hosts, retainingCache: false
    ) { _, _ in ["203.0.113.11"] }
    #expect(noRelay == nil)
}

@Test func legacyPermitRequiresExplicitCleanupAndReadback() throws {
    var old = ["pass out quick all"]
    var clears = 0
    func run(_ explicit: Bool, succeeds: Bool = true) throws {
        try NativeTrustedExitBackend.handleLegacyAnchor(explicitRelease: explicit, read: { old }) {
            clears += 1
            if succeeds { old = [] }
        }
    }
    #expect(throws: NativeTrustedExitBackend.Refusal.self) { try run(false) }
    #expect(clears == 0 && !old.isEmpty)
    #expect(throws: NativeTrustedExitBackend.Refusal.self) { try run(true, succeeds: false) }
    #expect(clears == 1 && !old.isEmpty)
    try run(true)
    try run(false)
    #expect(clears == 2 && old.isEmpty)
}
