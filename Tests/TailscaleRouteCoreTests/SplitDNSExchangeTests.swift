import Foundation
import Testing
@testable import TailscaleRouteCore

/// In-memory production exchange boundary. No listener, child, shell, routing
/// backend or filesystem. Count calls into the exchange separately from
/// questions that pass the real worker's authorization and wire encoder.
private final class OfflineSplitExchange: CommandRunning, @unchecked Sendable {
    enum Reply: Equatable, Sendable { case valid, timeout, wrongQuestion, revoke, cancel }
    struct Request: Equatable {
        let bytes: [UInt8]
        let server: String
    }
    private let lock = NSLock()
    private let reply: Reply
    private let policy = NetworkPolicyAuthority()
    private var attempted = 0
    private var sent: [Request] = []
    private var installed: [[String]] = []
    private var commands: [String] = []
    private var stopped = false
    let servers = ["192.0.2.53"]
    var calls: Int { lock.withLock { attempted } }
    var questions: [Request] { lock.withLock { sent } }
    var commits: [[String]] { lock.withLock { installed } }
    var fallbacks: [String] { lock.withLock { commands } }

    init(_ reply: Reply = .valid) {
        self.reply = reply
        policy.replaceConfiguration(TailscaleRouteConfiguration(
            domainNames: ["plain.example", "*.all.example"], enabled: true, dnsServers: servers))
    }

    func run(_ executable: String, arguments: [String]) -> CommandResult {
        lock.withLock { commands.append(executable) }
        return CommandResult(executable: executable, arguments: arguments, stdout: "", stderr: "", exitCode: 127)
    }

    func disable() {
        var config = policy.snapshot().configuration
        config.enabled = false
        policy.replaceConfiguration(config)
    }

    private func exchange(_ host: String, _ type: UInt16, _ server: String) -> [UInt8]? {
        lock.withLock { attempted += 1 }
        guard SplitDNSQuery.allowed(host: host, type: type, server: server, config: policy.snapshot().configuration),
              var bytes = SplitDNSQuery.request(host: host, type: type, id: 0x5678) else { return nil }
        lock.withLock { sent.append(Request(bytes: bytes, server: server)) }
        switch reply {
        case .timeout: return nil
        case .wrongQuestion: bytes[13] = 120
        case .revoke: disable()
        case .cancel: lock.withLock { stopped = true }
        case .valid: break
        }
        bytes[2] = 0x81
        bytes[3] = 0x80
        bytes[7] = 1
        let ip: [UInt8] = type == 1 ? [203, 0, 113, 18] : [32, 1, 13, 184, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]
        bytes += [0xc0, 12, 0, UInt8(type), 0, 1, 0, 0, 0, 60, 0, UInt8(ip.count)]
        bytes += ip
        return bytes
    }

    func relay() -> WholeDomainDNSRelay {
        WholeDomainDNSRelay(
            upstreams: ["192.0.2.99"], authorizedRoots: ["not-authorized.example"],
            policySnapshot: { self.policy.snapshot() },
            exchange: { self.exchange($0, $1, $2) },
            commitAuthorized: { addresses, name, generation in
                guard self.policy.snapshot().generation == generation, self.policy.snapshot().permitsDNS(name) else {
                    Issue.record("Stale policy reached the route installation gate")
                    return false
                }
                self.lock.withLock { self.installed.append(addresses) }
                return true
            },
            installRoutes: { _, _ in Issue.record("Unexpected legacy route callback") })
    }

    func resolver(_ upstreams: [String]? = nil) -> DirectDNSDomainResolver {
        DirectDNSDomainResolver(runner: self, servers: upstreams ?? servers,
            exchange: { self.exchange($0, $1, $2) },
            cancelled: { self.lock.withLock { self.stopped } })
    }
}

@Test func splitRelayRejectsUnauthorizedAndMalformedQuestionsBeforeExchange() throws {
    let mock = OfflineSplitExchange()
    let relay = mock.relay()
    for host in ["outside.example", "not-authorized.example", "notall.example", "all.example.outside", "plain.example"] {
        let query = try #require(SplitDNSQuery.request(host: host, type: 1, id: 9))
        let reply = try #require(relay.respond(to: query, overTCP: false))
        #expect(reply[3] & 15 == 2)
    }
    let query = try #require(SplitDNSQuery.request(host: "edge.all.example", type: 1, id: 9))
    var multi = query
    multi[5] = 2
    multi += query.dropFirst(12)
    #expect(relay.respond(to: multi, overTCP: true) == nil)
    #expect(relay.respond(to: query + [0, 1, 2], overTCP: false) == nil)
    for type: UInt8 in [28, 64, 65] {
        var local = query
        local[query.count - 3] = type
        #expect(relay.respond(to: local, overTCP: false) == DNSWireMessage.emptyAnswer(forQuery: local))
    }
    mock.disable()
    #expect(relay.respond(to: query, overTCP: true) == DNSWireMessage.serverFailure(forQuery: query))
    #expect(mock.calls == 0 && mock.questions.isEmpty && mock.commits.isEmpty)
}

@Test func splitRelayRebuildsOnlyTheApprovedQuestionAndRestoresClientIDAndCase() throws {
    let mock = OfflineSplitExchange()
    let relay = mock.relay()
    let expected = try #require(SplitDNSQuery.request(host: "edge.all.example", type: 1, id: 0x5678))
    var client = try #require(SplitDNSQuery.request(host: "edge.all.example", type: 1, id: 0x1234))
    client[13] = 69 // uppercase E
    client[3] = 0x30
    client[11] = 1
    // One EDNS(0) option carrying a client-only marker.
    client += [0, 0, 41, 4, 208, 0, 0, 0x80, 0, 0, 10, 253, 233, 0, 6]
    client += "SECRET".utf8
    for tcp in [false, true] {
        let reply = try #require(relay.respond(to: client, overTCP: tcp))
        #expect(DNSWireMessage.id(reply) == 0x1234)
        #expect(reply[12..<expected.count] == client[12..<expected.count])
        #expect(DNSWireMessage.read16(reply, 10) == 0)
        #expect(mock.questions.last == OfflineSplitExchange.Request(bytes: expected, server: "192.0.2.53"))
    }
    #expect(mock.calls == 2)
    #expect(mock.commits == [["203.0.113.18"], ["203.0.113.18"]])
}

@Test func splitRelayNeverInstallsOnWorkerFailureOrGenerationChange() throws {
    let query = try #require(SplitDNSQuery.request(host: "edge.all.example", type: 1, id: 9))
    for mode in [OfflineSplitExchange.Reply.timeout, .wrongQuestion, .revoke] {
        let mock = OfflineSplitExchange(mode)
        let result = mock.relay().respond(to: query, overTCP: true)
        #expect(result == DNSWireMessage.serverFailure(forQuery: query))
        #expect(mock.calls == 1 && mock.commits.isEmpty && mock.fallbacks.isEmpty)
    }
}

@Test func splitDirectResolverUsesTheWorkerAuthorizationForBothFamiliesWithoutDigFallback() {
    let mock = OfflineSplitExchange()
    let resolver = mock.resolver()
    #expect(resolver.resolveIPv4("other.plain.example") == nil)
    #expect(resolver.resolveIPv6("notall.example") == nil)
    #expect(resolver.resolveIPv4("edge.all.example\0.invalid") == nil)
    #expect(resolver.resolveIPv4("controlplane.tailscale.com") == nil)
    #expect(mock.resolver(["192.0.2.54"]).resolveIPv4("plain.example") == nil)
    #expect(mock.questions.isEmpty)
    #expect(resolver.resolveIPv4("www.plain.example") == ["203.0.113.18"])
    #expect(resolver.resolveIPv6("edge.all.example") == ["2001:db8::1"])
    #expect(mock.questions.count == 2)
    mock.disable()
    #expect(resolver.resolveIPv4("plain.example") == nil)
    #expect(mock.questions.count == 2 && mock.fallbacks.isEmpty)
}

@Test func splitDirectResolverFailsWithoutFallbackOnTimeoutWrongReplyOrCancellation() {
    for mode in [OfflineSplitExchange.Reply.timeout, .wrongQuestion, .cancel] {
        let mock = OfflineSplitExchange(mode)
        let result = mock.resolver().resolveBatch(["plain.example"])
        #expect(result.lookups.isEmpty)
        #expect(result.cancelled == (mode == .cancel))
        #expect(mock.calls > 0 && mock.fallbacks.isEmpty)
    }
}
