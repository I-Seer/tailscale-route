import Darwin
import Foundation
import Testing
@testable import TailscaleRouteCore

// Offline: a recording driver stands in for pf. No command, socket or system file is used.
private final class FakeBoundary: @unchecked Sendable {
    struct Failure: Error {}
    var commits: [(open: Bool, flush: Bool)] = []
    var programs: [DenyOnlyPFProgram] = []
    var added: [[String]] = []
    var releases = 0
    var failCommits = false
    var dnsUID: uid_t?

    var driver: TrustedExitCommitDriver {
        TrustedExitCommitDriver(evidence: { s, _ in
            let t = try #require(s.topology)
            return TrustedExitBoundaryEvidence(generation: s.generation, fingerprint: t.fingerprint, nodeID: s.selectedNodeID,
                physical: ["en0"], physicalPrefixes: ["en0": ["192.168.10.0/24"]], dhcpServers: [:], unprovedStateCount: 0,
                tunnel: t.tailscaleInterface, reconnect: [.init("198.51.100.8", 41641, .udp)],
                helperDNS: s.configuration.enabled && !s.configuration.domainNames.isEmpty ? s.configuration.effectiveDNSServers : [],
                nativeLANCeilingVerified: true, recoveryVerified: true,
                parentOrderAndStateVerified: true, helperDNSAndReconnectScoped: true, signedIdentityVerified: false,
                dnsUID: self.dnsUID)
        }, replaceAndReadBack: { program, generation, flush in
            if self.failCommits { throw Failure() }
            self.programs.append(program)
            self.commits.append((program.tables.contains { $0.followsDirectIPv4 }, flush))
            return Self.receipt(generation, program.text)
        }, addDirect: { self.added.append($0) }, emergencyRelease: { self.releases += 1 })
    }
    static func receipt(_ generation: UUID, _ text: String) -> TrustedExitReceipt {
        TrustedExitReceipt(generation: generation, digest: TrustedExitReceipt.digest(text), effectiveBoundaryVerified: true,
                           onlyNewFlows: false, unprovedStateCount: 0)
    }
}

private func network(gateway: String = "192.168.10.1", tunnel: String? = "utun2", physical: String? = "en0",
                     endpoint: String? = "198.51.100.8") -> NetworkSnapshot {
    NetworkSnapshot(physicalInterface: physical, physicalPortName: "Wi-Fi", gateway: gateway, ipv6Gateway: nil,
                    defaultRouteSignature: "d", tailscaleInterface: tunnel, tailscaleAddress: "100.64.0.1",
                    tailscaleExitNode: "exit", tailscaleExitNodeEndpoint: endpoint)
}
private func configuration(_ domains: [String]) -> TailscaleRouteConfiguration {
    var c = TailscaleRouteConfiguration(); c.enabled = true; c.domainNames = domains; return c
}
private func protecting(_ fake: FakeBoundary, domains: [String] = ["*.example.cn"]) throws -> NetworkPolicyAuthority {
    let a = NetworkPolicyAuthority()
    a.replaceConfiguration(configuration(domains))
    a.observeNetwork(network(), nodeID: "A")
    try a.activate(mode: .nativePermissions, verifiedDriver: fake.driver)
    #expect(a.snapshot().phase == .protecting)
    return a
}

@Test func splitDNSCommitNeedsBothCurrentIdentityAndDomainPolicy() throws {
    let fake = FakeBoundary()
    let authority = try protecting(fake)
    let servers = Set(authority.snapshot().configuration.effectiveDNSServers)
    #expect(fake.programs.last?.dnsUID == nil)
    #expect(authority.snapshot().assurance == .constraintsVerified)
    fake.dnsUID = 418
    authority.reloadInputs()
    #expect(fake.programs.last?.dnsUID == 418)
    #expect(fake.programs.last?.reservedDNS == servers)
    fake.dnsUID = nil
    authority.reloadInputs()
    #expect(fake.programs.last?.dnsUID == nil)
    #expect(authority.snapshot().assurance == .constraintsVerified)
    fake.dnsUID = 418
    var config = authority.snapshot().configuration
    config.enabled = false
    authority.replaceConfiguration(config)
    #expect(fake.programs.last?.dnsUID == nil)
    #expect(fake.programs.last?.reservedDNS == servers)
    config.enabled = true
    config.domainNames = []
    authority.replaceConfiguration(config)
    #expect(fake.programs.last?.dnsUID == nil)
    #expect(fake.programs.last?.reservedDNS == servers)
    #expect(authority.snapshot().phase == .protecting)
}

@Test func nodeLossAndRecoveryCannotChangeTheFirewallOrSplitList() throws {
    let fake = FakeBoundary()
    let a = try protecting(fake)
    let generation = a.snapshot().generation
    let original = try #require(fake.programs.first)
    #expect(fake.commits.count == 1 && fake.commits[0].open && fake.commits[0].flush)
    for _ in 0..<10 {
        a.observeNetwork(network(endpoint: nil), nodeID: "A")
        a.observeNetwork(network(tunnel: nil, endpoint: nil), nodeID: nil)
        try a.withDNSAnswer(domain: "a.example.cn", addresses: ["203.0.114.9"], generation: generation) { _ in }
        try a.authorize(["203.0.114.9"], origin: .dnsAnswer(domain: "a.example.cn"))
        #expect(throws: (any Error).self) { try a.authorize(["203.0.115.1/32"], origin: .primary) }
        a.observeNetwork(network(), nodeID: "A")
        #expect(a.snapshot().phase == .protecting && a.snapshot().generation == generation)
    }
    #expect(fake.commits.count == 1 && fake.releases == 0)
    #expect(fake.programs.last?.text == original.text)
    #expect(fake.added == [["203.0.114.9"]])
}

@Test func coldStartWithoutExitAcceptsApprovedTrafficAndBindsOnlyNewTunnel() throws {
    let fake = FakeBoundary()
    let a = NetworkPolicyAuthority()
    var c = configuration(["*.example.cn"])
    c.manualIPs = ["203.0.114.3"]
    a.replaceConfiguration(c)
    let offline = NetworkSnapshot(physicalInterface: "en0", physicalPortName: "Wi-Fi", gateway: "192.168.10.1",
        defaultRouteSignature: "d", tailscaleInterface: nil, tailscaleAddress: nil, tailscaleExitNode: nil)
    a.observeNetwork(offline, nodeID: nil)
    try a.activate(mode: .nativePermissions, verifiedDriver: fake.driver)
    try a.authorize(["203.0.114.3/32"], origin: .primary)
    let initial = try #require(fake.programs.first)
    #expect(a.snapshot().phase == .protecting)
    #expect(initial.tables.filter(\.followsDirectIPv4).allSatisfy { $0.members.contains("203.0.114.3") })
    a.observeNetwork(network(), nodeID: "A")
    let attached = try #require(fake.programs.last)
    #expect(fake.commits.count == 2 && fake.commits.last?.flush == false)
    #expect(attached.text.contains("on ! utun2"))
    #expect(!attached.text.contains("on utun2"))
    #expect(initial.tables.map(\.members) == attached.tables.map(\.members))
    a.observeNetwork(network(tunnel: nil, endpoint: nil), nodeID: nil)
    #expect(fake.commits.count == 2 && fake.releases == 0)
    try a.releaseConstraintForExplicitExit(fallback: nil)
    #expect(fake.releases == 1 && a.snapshot().phase == .inactive)
}

@Test func matchingTheNodeDoesNotEraseAnExplicitDomainAnswer() throws {
    let fake = FakeBoundary()
    let a = try protecting(fake)
    let ip = "203.0.114.9"
    a.observeNetwork(network(endpoint: ip), nodeID: "A")
    try a.withDNSAnswer(domain: "web.example.cn", addresses: [ip], generation: a.snapshot().generation) {
        #expect($0 == [ip])
    }
    try a.authorize([ip], origin: .dnsAnswer(domain: "web.example.cn"))
    #expect(fake.added == [[ip]])
    a.observeNetwork(network(endpoint: nil), nodeID: "A")
    try a.authorize([ip], origin: .dnsAnswer(domain: "web.example.cn"))
    #expect(fake.commits.count == 1)
}

@Test func repeatedDNSAnswersDoNotTouchTheFirewall() throws {
    let fake = FakeBoundary()
    let a = try protecting(fake)
    let commits = fake.commits.count, generation = a.snapshot().generation
    var installs = 0
    for _ in 0..<3 {
        try a.withDNSAnswer(domain: "a.example.cn", addresses: ["203.0.114.9"], generation: generation) { _ in installs += 1 }
    }
    #expect(installs == 3 && fake.added == [["203.0.114.9"]] && fake.commits.count == commits)
    #expect(throws: (any Error).self) {
        try a.withDNSAnswer(domain: "other.cn", addresses: ["203.0.114.10"], generation: generation) { _ in }
    }
    // Removing the domain closes its addresses at once, without leaving protection.
    a.replaceConfiguration(configuration(["*.different.cn"]))
    #expect(a.snapshot().phase == .protecting && a.snapshot().dynamicAnswers.isEmpty)
    #expect(fake.commits.last?.flush == true)
    #expect(fake.programs.last?.tables.contains { $0.members.contains("203.0.114.9") } == false)
}

@Test func failedLoadIsReportedAndRetried() throws {
    let fake = FakeBoundary(); fake.failCommits = true
    let a = NetworkPolicyAuthority()
    a.observeNetwork(network(), nodeID: "A")
    #expect(throws: (any Error).self) { try a.activate(mode: .nativePermissions, verifiedDriver: fake.driver) }
    #expect(!a.hasConstraintDriver() && a.snapshot().phase == .inactive && a.constraintStatus().0 == .convergenceFailed)
    // Failed retries must not invalidate a route request that is in progress.
    let running = a.snapshot().generation
    #expect(throws: (any Error).self) { try a.activate(mode: .nativePermissions, verifiedDriver: fake.driver) }
    #expect(a.snapshot().generation == running)
    fake.failCommits = false
    try a.activate(mode: .nativePermissions, verifiedDriver: fake.driver)
    #expect(a.snapshot().phase == .protecting)
    // A failed reload is retried, including the clearing of old connections it owed.
    fake.failCommits = true
    a.observeNetwork(network(gateway: "10.0.0.1"), nodeID: "A")
    #expect(a.needsRetry())
    fake.failCommits = false
    a.reloadInputs()
    #expect(!a.needsRetry() && fake.commits.last?.flush == true)
}

@Test func shortenedIPv4NetmaskIsRead() {
    // As returned by getifaddrs for 255.255.255.0: seven bytes, the rest is not valid data.
    var bytes: [UInt8] = [7, UInt8(AF_INET), 0, 0, 255, 255, 255, 99, 99, 99, 99, 99, 99, 99, 99, 99]
    let mask = bytes.withUnsafeMutableBytes {
        DenyOnlyPF.addressBytes($0.baseAddress!.assumingMemoryBound(to: sockaddr.self), family: AF_INET)
    }
    #expect(mask == [255, 255, 255, 0])
    #expect(["127.0.0.0/8"].allSatisfy((try? DenyOnlyPF.physicalPrefixes(interface: "lo0"))?.contains ?? { _ in false }))
}

@Test func rejectedLoggingObservationDoesNotReconcileOrFlushVerifiedPolicy() throws {
    let fake=FakeBoundary()
    let a=try protecting(fake)
    let before=a.snapshot(), original=try #require(fake.programs.last)
    let logged=original.withRejectedLogging(unit:15)
    try a.updateRejectedLogging { generation in
        #expect(generation == before.generation)
        return FakeBoundary.receipt(generation,logged.text)
    }
    #expect(fake.commits.count == 1 && fake.releases == 0)
    #expect(a.snapshot().generation == before.generation)
    #expect(a.snapshot().assurance == .constraintsVerified)
    #expect(a.snapshot().phase == before.phase)
    #expect(a.snapshot().authorizedIPv4 == before.authorizedIPv4)
    try a.updateRejectedLogging { generation in
        FakeBoundary.receipt(generation,logged.withRejectedLogging(unit:nil).text)
    }
    #expect(fake.commits.count == 1 && fake.releases == 0)
    #expect(a.snapshot().generation == before.generation && !a.needsRetry())
}

@Test func actualTunnelIsIdentifiedFromLocalAddressesIndependentlyOfExitNode() {
    var identity = LocalTunnelIdentity()
    let own = "100.64.0.22"
    #expect(identity.resolve(reported: [], hint: nil, preferred: "utun3") { _ in ["utun3"] } == nil)
    #expect(identity.resolve(reported: [own], hint: nil, preferred: nil) { _ in ["utun3"] } == "utun3")
    #expect(identity.resolve(reported: [], hint: nil, preferred: nil) { local in
        local == [own] ? ["utun8"] : []
    } == "utun8")
    #expect(identity.resolve(reported: [], hint: nil, preferred: "utun8") { _ in [] } == nil)
    #expect(identity.resolve(reported: [], hint: nil, preferred: nil) { _ in ["utun2", "utun3"] } == nil)
    #expect(identity.resolve(reported: [own], hint: nil, preferred: "en0") { _ in ["en0"] } == nil)
}

@Test func editedExclusionsRevokeHistoricalWildcardAnswerWithoutUsingNodeState() throws {
    let fake = FakeBoundary()
    let a = try protecting(fake)
    let ip = "203.0.114.92"
    try a.withDNSAnswer(domain: "api.example.cn", addresses: [ip], generation: a.snapshot().generation) { _ in }
    var c = a.snapshot().configuration
    c.excludeCIDRs = [ip + "/32"]
    a.replaceConfiguration(c)
    #expect(a.snapshot().dynamicAnswers.isEmpty)
    #expect(fake.programs.last?.tables.contains { $0.members.contains(ip) } == false)
    #expect(throws: (any Error).self) { try a.authorize([ip], origin: .dnsAnswer(domain: "api.example.cn")) }
}

@Test func failedActivationCannotAuthorizeNewSplitWritesUntilVerified() throws {
    let fake = FakeBoundary()
    let a = NetworkPolicyAuthority()
    a.replaceConfiguration(configuration(["*.site.example"]))
    a.observeNetwork(network(tunnel: nil), nodeID: nil)
    fake.failCommits = true
    #expect(throws: (any Error).self) { try a.activate(mode: .nativePermissions, verifiedDriver: fake.driver) }
    #expect(!a.readyForRoutes(protectionRequested: true))
    #expect(a.readyForRoutes(protectionRequested: false))
    fake.failCommits = false
    try a.activate(mode: .nativePermissions, verifiedDriver: fake.driver)
    #expect(a.readyForRoutes(protectionRequested: true))
}
