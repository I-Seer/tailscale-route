import Darwin
import Foundation
import Testing
@testable import TailscaleRouteCore

// MARK: - DNS message fixtures

/// Query for `name`/`type` with id 0x1234 and RD set.
private func dnsQuery(_ name: String, type: UInt16, id: UInt16 = 0x1234) -> [UInt8] {
    var bytes: [UInt8] = [UInt8(id >> 8), UInt8(id & 0xFF), 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]
    for label in name.split(separator: ".") {
        bytes.append(UInt8(label.utf8.count))
        bytes.append(contentsOf: label.utf8)
    }
    bytes.append(0)
    bytes.append(contentsOf: [UInt8(type >> 8), UInt8(type & 0xFF), 0, 1])
    return bytes
}

/// Upstream-style answer: a CNAME (compressed owner) followed by A records.
private func dnsAnswer(to query: [UInt8], cname: String, addresses: [String], ttl: UInt32 = 60) -> [UInt8] {
    var bytes = query
    bytes[2] = 0x81
    bytes[3] = 0x80
    bytes[6] = 0
    bytes[7] = UInt8(1 + addresses.count)
    var target: [UInt8] = []
    for label in cname.split(separator: ".") {
        target.append(UInt8(label.utf8.count))
        target.append(contentsOf: label.utf8)
    }
    target.append(0)
    let ttlBytes = [UInt8(ttl >> 24), UInt8(ttl >> 16 & 0xFF), UInt8(ttl >> 8 & 0xFF), UInt8(ttl & 0xFF)]
    let cnameOffset = bytes.count + 12
    // CNAME: owner = pointer to the question name (offset 12).
    bytes.append(contentsOf: [0xC0, 0x0C, 0, 5, 0, 1] + ttlBytes + [0, UInt8(target.count)] + target)
    for address in addresses {
        let octets = address.split(separator: ".").compactMap { UInt8($0) }
        bytes.append(contentsOf: [0xC0 | UInt8(cnameOffset >> 8), UInt8(cnameOffset & 0xFF), 0, 1, 0, 1] + ttlBytes + [0, 4] + octets)
    }
    return bytes
}

@Test
func dnsWireParsesQuestionAndCNAMEChainAddresses() {
    let query = dnsQuery("NodeA.chat.example", type: DNSWireMessage.typeA)
    let question = DNSWireMessage.firstQuestion(query)
    #expect(question?.name == "nodea.chat.example")
    #expect(question?.type == DNSWireMessage.typeA)

    let answer = dnsAnswer(to: query, cname: "edge.chat.example", addresses: ["192.0.2.61", "192.0.2.62"], ttl: 120)
    #expect(DNSWireMessage.ipv4Answers(answer) == [
        DNSWireMessage.AddressAnswer(address: "192.0.2.61", ttl: 120),
        DNSWireMessage.AddressAnswer(address: "192.0.2.62", ttl: 120)
    ])
    #expect(DNSWireMessage.isResponse(answer))
}

@Test
func dnsWireBuildsEmptyAndFailureRepliesAndRejectsGarbage() {
    let query = dnsQuery("im.mail.example", type: DNSWireMessage.typeAAAA)
    let empty = DNSWireMessage.emptyAnswer(forQuery: query)!
    #expect(Array(empty[0..<2]) == [0x12, 0x34])
    #expect(empty[2] & 0x80 != 0)       // QR
    #expect(empty[2] & 0x01 != 0)       // RD kept
    #expect(empty[3] & 0x0F == 0)       // NOERROR
    #expect(Array(empty[4..<12]) == [0, 1, 0, 0, 0, 0, 0, 0])
    #expect(DNSWireMessage.firstQuestion(empty)?.name == "im.mail.example")
    #expect(DNSWireMessage.serverFailure(forQuery: query)![3] & 0x0F == 2)

    #expect(DNSWireMessage.firstQuestion([1, 2, 3]) == nil)
    #expect(DNSWireMessage.ipv4Answers([0xFF, 0xFF, 0x81, 0x80, 0, 1, 0, 9, 0, 0, 0, 0, 63]) == [])
    // A pointer loop must not hang.
    #expect(DNSWireMessage.readName([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xC0, 12], 12) == nil)
}

@Test
func resolverFilePointsAtRelayWhenPortGiven() throws {
    let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    defer { try? FileManager.default.removeItem(at: directory) }
    let result = WholeDomainResolverManager.apply(
        domains: ["mail.example"],
        servers: ["223.6.6.6"],
        directory: directory.path,
        relayPort: 53535
    )
    #expect(result.activeDomains == ["mail.example"])
    let text = try String(contentsOf: directory.appendingPathComponent("mail.example"), encoding: .utf8)
    #expect(text == "\(WholeDomainResolverManager.marker)\nnameserver 127.0.0.1\nport 53535\n")
}

// MARK: - Route manager

private let homeGateway = "192.168.44.1"

private final class ResolvedRouteStubRunner: CommandRunning, @unchecked Sendable {
    struct HostRoute: Equatable { let address: String; let gateway: String; let interface: String }
    private let lock = NSLock()
    var routes: [HostRoute] = []
    var denyDelete = false
    var physicalGateway = homeGateway
    var physicalInterface = "en0"
    private(set) var commands: [[String]] = []

    func interface(for address: String) -> String {
        lock.lock(); defer { lock.unlock() }
        return routes.last(where: { $0.address == address })?.interface ?? "utun5"
    }

    var addCount: Int { lock.lock(); defer { lock.unlock() }; return commands.filter { $0.count > 1 && $0[1] == "add" }.count }

    func run(_ executable: String, arguments: [String]) -> CommandResult {
        lock.lock()
        defer { lock.unlock() }
        switch executable {
        case "/usr/sbin/netstat":
            let lines = routes.map { "\($0.address)    \($0.gateway)    UGHS    \($0.interface)" }
            let table = """
            Routing tables

            Internet:
            Destination        Gateway            Flags        Netif Expire
            default            link#27            UCSg         utun5
            default            \(physicalGateway)        UGScIg       \(physicalInterface)
            \(lines.joined(separator: "\n"))
            """
            return CommandResult(executable: executable, arguments: arguments, stdout: table, stderr: "", exitCode: 0)
        case "/sbin/route":
            if arguments.count >= 3, arguments[1] == "get" {
                let interface = routes.last(where: { $0.address == arguments[2] })?.interface ?? "utun5"
                return CommandResult(executable: executable, arguments: arguments, stdout: "   interface: \(interface)\n", stderr: "", exitCode: 0)
            }
            commands.append(arguments)
            if arguments.count == 5, arguments[2] == "-host" {
                let (address, gateway) = (arguments[3], arguments[4])
                if arguments[1] == "add" {
                    let interface = gateway == physicalGateway ? physicalInterface : "en9"
                    routes.append(HostRoute(address: address, gateway: gateway, interface: interface))
                    return CommandResult(executable: executable, arguments: arguments, stdout: "", stderr: "", exitCode: 0)
                }
                if arguments[1] == "delete" {
                    if denyDelete { return CommandResult(executable: executable, arguments: arguments, stdout: "", stderr: "busy", exitCode: 1) }
                    let before = routes.count
                    routes.removeAll { $0.address == address && $0.gateway == gateway }
                    let ok = routes.count < before
                    return CommandResult(executable: executable, arguments: arguments, stdout: "",
                                         stderr: ok ? "" : "route: writing to routing socket: not in table", exitCode: ok ? 0 : 1)
                }
            }
            return CommandResult(executable: executable, arguments: arguments, stdout: "", stderr: "unexpected", exitCode: 127)
        default:
            return CommandResult(executable: executable, arguments: arguments, stdout: "", stderr: "unexpected", exitCode: 127)
        }
    }
}

private final class Clock: @unchecked Sendable {
    private let lock = NSLock()
    private var value = Date(timeIntervalSince1970: 1_800_000_000)
    var now: Date { lock.lock(); defer { lock.unlock() }; return value }
    func advance(_ seconds: TimeInterval) { lock.lock(); value += seconds; lock.unlock() }
}

private func makeManager(
    _ runner: ResolvedRouteStubRunner,
    clock: Clock = Clock(),
    ledger: URL = FileManager.default.temporaryDirectory.appendingPathComponent("\(UUID().uuidString).json"),
    mainTargets: [String] = [],
    exclusions: [String] = []
) -> ResolvedDomainRouteManager {
    ResolvedDomainRouteManager(
        runner: runner,
        ledgerURL: ledger,
        now: { clock.now },
        exclusions: { exclusions.compactMap { IPv4CIDR.parse($0) } },
        mainTargets: { mainTargets.compactMap { IPv4CIDR.parse($0) } }
    )
}

@Test
func resolvedRoutesAreAddedOnceAndSkipPrivateExcludedAndAlreadyDirect() {
    let runner = ResolvedRouteStubRunner()
    // Already direct through another owner (e.g. a configured domain).
    runner.routes.append(.init(address: "192.0.2.64", gateway: homeGateway, interface: "en0"))
    let manager = makeManager(runner, exclusions: ["1.2.3.0/24"])

    let first = manager.ensureDirect(
        ["192.0.2.61", "192.0.2.61", "192.0.2.64", "10.0.0.8", "100.100.100.100", "1.2.3.4", "bogus"],
        domain: "nodea.chat.example"
    )
    #expect(first.warnings.isEmpty)
    #expect(first.added == ["192.0.2.61"])
    #expect(runner.interface(for: "192.0.2.61") == "en0")
    #expect(manager.ownedRecords.map(\.address) == ["192.0.2.61"])

    let second = manager.ensureDirect(["192.0.2.61", "192.0.2.64"], domain: "nodea.chat.example")
    #expect(second.added.isEmpty)
    #expect(runner.addCount == 1)
}

@Test
func resolvedRoutesRemoveAllDeletesOwnedAndReleasesMainListTargets() {
    let runner = ResolvedRouteStubRunner()
    let manager = makeManager(runner, mainTargets: ["192.0.2.62/32"])
    _ = manager.ensureDirect(["192.0.2.61", "192.0.2.62"], domain: "a.mail.example")
    #expect(manager.ownedRecords.count == 2)

    let warnings = manager.removeAll()
    #expect(warnings.isEmpty)
    #expect(manager.ownedRecords.isEmpty)
    #expect(runner.interface(for: "192.0.2.61") == "utun5")
    // Owned by the main list now: released, not deleted.
    #expect(runner.interface(for: "192.0.2.62") == "en0")
}

@Test
func resolvedRoutesExpireAfterRetentionAndPersistAcrossRestart() {
    let runner = ResolvedRouteStubRunner()
    let clock = Clock()
    let ledger = FileManager.default.temporaryDirectory.appendingPathComponent("\(UUID().uuidString).json")
    defer { try? FileManager.default.removeItem(at: ledger) }
    let manager = makeManager(runner, clock: clock, ledger: ledger)
    _ = manager.ensureDirect(["192.0.2.61", "192.0.2.63"], domain: "a.mail.example")

    clock.advance(ResolvedDomainRouteManager.retention - 60)
    _ = manager.ensureDirect(["192.0.2.63"], domain: "a.mail.example")   // seen again: stays
    clock.advance(120)
    #expect(manager.sweep().isEmpty)
    #expect(manager.ownedRecords.map(\.address) == ["192.0.2.63"])
    #expect(runner.interface(for: "192.0.2.61") == "utun5")

    // A restarted Helper reads the ledger and still owns (and can remove) it.
    let restarted = makeManager(runner, clock: clock, ledger: ledger)
    #expect(restarted.ownedRecords.map(\.address) == ["192.0.2.63"])
    #expect(restarted.removeAll().isEmpty)
    #expect(runner.interface(for: "192.0.2.63") == "utun5")
}

@Test
func resolvedRoutesMoveToNewGatewayOnNetworkChange() {
    let runner = ResolvedRouteStubRunner()
    let manager = makeManager(runner)
    _ = manager.ensureDirect(["192.0.2.61"], domain: "a.mail.example")

    runner.physicalGateway = "192.168.32.1"
    runner.physicalInterface = "en7"
    let warnings = manager.updateNetwork(gateway: "192.168.32.1", interfaceName: "en7")
    #expect(warnings.isEmpty)
    #expect(manager.ownedRecords.first?.gateway == "192.168.32.1")
    #expect(runner.routes == [.init(address: "192.0.2.61", gateway: "192.168.32.1", interface: "en7")])
    // A tunnel interface is never accepted as the physical network.
    #expect(manager.updateNetwork(gateway: "100.100.100.100", interfaceName: "utun5").isEmpty)
    #expect(manager.ownedRecords.first?.interfaceName == "en7")
}

// MARK: - Relay end to end

/// Fake upstream DNS server on 127.0.0.1 answering every A query.
private final class FakeUpstream: @unchecked Sendable {
    let port: UInt16
    private let socket: Int32
    private let addresses: [String]
    private let lock = NSLock()
    private var queries = 0

    init(addresses: [String]) throws {
        self.addresses = addresses
        let fd = Darwin.socket(AF_INET, SOCK_DGRAM, 0)
        var address = sockaddr_in()
        address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        address.sin_family = sa_family_t(AF_INET)
        address.sin_port = 0
        inet_pton(AF_INET, "127.0.0.1", &address.sin_addr)
        _ = withUnsafePointer(to: &address) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
            Darwin.bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
        } }
        var bound = sockaddr_in()
        var length = socklen_t(MemoryLayout<sockaddr_in>.size)
        _ = withUnsafeMutablePointer(to: &bound) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
            getsockname(fd, $0, &length)
        } }
        socket = fd
        port = UInt16(bigEndian: bound.sin_port)
        Thread.detachNewThread { [self] in serve() }
    }

    var queryCount: Int { lock.lock(); defer { lock.unlock() }; return queries }

    private func serve() {
        var buffer = [UInt8](repeating: 0, count: 2048)
        while true {
            var client = sockaddr_storage()
            var length = socklen_t(MemoryLayout<sockaddr_storage>.size)
            let count = withUnsafeMutablePointer(to: &client) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                recvfrom(socket, &buffer, buffer.count, 0, $0, &length)
            } }
            guard count > 0 else { return }
            lock.lock(); queries += 1; lock.unlock()
            let reply = dnsAnswer(to: Array(buffer[0..<count]), cname: "edge.example.net", addresses: addresses)
            _ = withUnsafePointer(to: &client) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                sendto(socket, reply, reply.count, 0, $0, length)
            } }
        }
    }

    func close() { shutdown(socket, SHUT_RDWR); Darwin.close(socket) }
}

private final class InstallLog: @unchecked Sendable {
    private let lock = NSLock()
    private var entries: [(addresses: [String], domain: String, at: Date)] = []
    func add(_ addresses: [String], _ domain: String) {
        Thread.sleep(forTimeInterval: 0.05)  // a slow route add must still finish first
        lock.lock(); entries.append((addresses, domain, Date())); lock.unlock()
    }
    var all: [(addresses: [String], domain: String, at: Date)] { lock.lock(); defer { lock.unlock() }; return entries }
}

private func freePort() -> UInt16 { UInt16.random(in: 40_000...60_000) }

private func startRelay(upstream: FakeUpstream, log: InstallLog) throws -> WholeDomainDNSRelay {
    var lastError: Error?
    for _ in 0..<5 {
        let relay = WholeDomainDNSRelay(port: freePort(), upstreams: ["127.0.0.1"], authorizedRoots: ["chat.example"], upstreamPort: upstream.port) {
            log.add($0, $1)
        }
        do { try relay.start(); return relay } catch { lastError = error }
    }
    throw lastError!
}

@Test
func relayRoutesAnswerBeforeReplyingOverUDPAndTCP() throws {
    let upstream = try FakeUpstream(addresses: ["192.0.2.61", "192.0.2.62"])
    defer { upstream.close() }
    let log = InstallLog()
    let relay = try startRelay(upstream: upstream, log: log)
    defer { relay.stop() }
    #expect(relay.isRunning)

    let query = dnsQuery("nodea.chat.example", type: DNSWireMessage.typeA, id: 0x4242)
    let udpReply = try #require(WholeDomainDNSRelay.queryUDP(query, server: "127.0.0.1", port: relay.port, timeout: 3))
    let replyAt = Date()
    #expect(DNSWireMessage.id(udpReply) == 0x4242)
    #expect(DNSWireMessage.ipv4Answers(udpReply).map(\.address) == ["192.0.2.61", "192.0.2.62"])
    let entry = try #require(log.all.first)
    #expect(entry.addresses == ["192.0.2.61", "192.0.2.62"])
    #expect(entry.domain == "nodea.chat.example")
    #expect(entry.at <= replyAt)

    let tcpReply = try #require(WholeDomainDNSRelay.queryTCP(
        dnsQuery("api.team.chat.example", type: DNSWireMessage.typeA, id: 7),
        server: "127.0.0.1", port: relay.port, timeout: 3
    ))
    #expect(DNSWireMessage.id(tcpReply) == 7)
    #expect(log.all.last?.domain == "api.team.chat.example")
}

@Test
func relayAnswersAAAAEmptyWithoutAskingUpstream() throws {
    let upstream = try FakeUpstream(addresses: ["192.0.2.61"])
    defer { upstream.close() }
    let log = InstallLog()
    let relay = try startRelay(upstream: upstream, log: log)
    defer { relay.stop() }

    let reply = try #require(WholeDomainDNSRelay.queryUDP(
        dnsQuery("nodea.chat.example", type: DNSWireMessage.typeAAAA), server: "127.0.0.1", port: relay.port, timeout: 3
    ))
    #expect(Array(reply[6..<8]) == [0, 0])
    #expect(reply[3] & 0x0F == 0)
    #expect(upstream.queryCount == 0)
    #expect(log.all.isEmpty)
}

@Test
func relayReturnsServerFailureWhenUpstreamUnreachable() throws {
    let log = InstallLog()
    var started: WholeDomainDNSRelay?
    for _ in 0..<5 where started == nil {
        let candidate = WholeDomainDNSRelay(port: freePort(), upstreams: ["127.0.0.1"], authorizedRoots: ["mail.example"], upstreamPort: 9, upstreamTimeout: 0.3) {
            log.add($0, $1)
        }
        if (try? candidate.start()) != nil { started = candidate }
    }
    let relay = try #require(started)
    defer { relay.stop() }
    let reply = try #require(WholeDomainDNSRelay.queryUDP(
        dnsQuery("a.mail.example", type: DNSWireMessage.typeA), server: "127.0.0.1", port: relay.port, timeout: 3
    ))
    #expect(reply[3] & 0x0F == 2)
    #expect(log.all.isEmpty)
}

@Test
func routableAnswerAddressesDropsLocalAndReservedAddresses() {
    let kept = WholeDomainDNSRelay.routableAnswerAddresses([
        "192.0.2.61", "127.0.0.1", "127.8.8.8", "0.0.0.0", "10.1.2.3", "172.16.5.5", "192.168.44.1",
        "100.64.0.1", "169.254.1.1", "224.0.0.251", "255.255.255.255", "not-an-ip", "192.0.2.62", "100.128.0.1"
    ])
    #expect(kept == ["192.0.2.61", "192.0.2.62", "100.128.0.1"])
}

@Test
func loopbackInLedgerIsPurgedAndNeverReAdded() throws {
    // 12-20：整域中转曾把被解析成 127.0.0.1 的应答记进账本、加成 127.0.0.1 via en0，本机服务全连不上
    let ledger = FileManager.default.temporaryDirectory.appendingPathComponent("\(UUID().uuidString).json")
    let runner = ResolvedRouteStubRunner()
    let stamp = Date()
    let saved = [
        ResolvedRouteRecord(address: "127.0.0.1", gateway: runner.physicalGateway, interfaceName: runner.physicalInterface,
                            domain: "blocked.example.cn", firstSeen: stamp, lastSeen: stamp),
        ResolvedRouteRecord(address: "192.0.2.61", gateway: runner.physicalGateway, interfaceName: runner.physicalInterface,
                            domain: "a.mail.example", firstSeen: stamp, lastSeen: stamp)
    ]
    let encoder = JSONEncoder()
    encoder.dateEncodingStrategy = .iso8601
    try encoder.encode(saved).write(to: ledger)
    let manager = makeManager(runner, ledger: ledger)

    _ = manager.ensureDirect(["127.0.0.1", "0.0.0.0"], domain: "blocked.example.cn")
    #expect(!runner.routes.contains { $0.address == "127.0.0.1" || $0.address == "0.0.0.0" })

    runner.physicalGateway = "192.168.32.1"
    runner.physicalInterface = "en7"
    _ = manager.updateNetwork(gateway: "192.168.32.1", interfaceName: "en7")
    #expect(manager.ownedRecords.map(\.address) == ["192.0.2.61"])
    #expect(!runner.routes.contains { $0.address == "127.0.0.1" })
}

@Test func deletedZoneLosesOnlyExclusiveDynamicRoutesAndRejectsLateRepliesAfterRestart() {
    let runner = ResolvedRouteStubRunner()
    let ledger = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    defer { try? FileManager.default.removeItem(at: ledger) }
    let manager = makeManager(runner, ledger: ledger)
    _ = manager.reconcile(zones: ["old.test", "new.test", "shared.cdn"])
    _ = manager.ensureDirect(["8.8.4.4", "8.8.8.8"], domain: "A.OLD.TEST.")
    _ = manager.ensureDirect(["8.8.8.8"], domain: "b.new.test")
    _ = manager.ensureDirect(["9.9.9.9"], domain: "a.shared.cdn")
    let restart = makeManager(runner, ledger: ledger)
    #expect(restart.reconcile(zones: ["new.test", "shared.cdn"]).isEmpty)
    #expect(Set(restart.ownedRecords.map(\.address)) == ["8.8.8.8", "9.9.9.9"])
    #expect(restart.ensureDirect(["8.8.4.4"], domain: "late.old.test").added.isEmpty)
    #expect(restart.ensureDirect(["8.8.4.4"], domain: "notnew.test").added.isEmpty)
    #expect(runner.interface(for: "8.8.4.4") == "utun5")
}

@Test func orphanDeletionRetriesAndDoesNotDeleteReplacedInterface() {
    let runner = ResolvedRouteStubRunner()
    let manager = makeManager(runner)
    _ = manager.ensureDirect(["8.8.8.8", "9.9.9.9"], domain: "old.test")
    runner.routes.removeAll { $0.address == "9.9.9.9" }
    runner.routes.append(.init(address: "9.9.9.9", gateway: homeGateway, interface: "en7"))
    runner.denyDelete = true
    #expect(!manager.reconcile(zones: []).isEmpty)
    #expect(manager.ownedRecords.map(\.address) == ["8.8.8.8"])
    runner.denyDelete = false
    #expect(manager.sweep().isEmpty)
    #expect(runner.interface(for: "8.8.8.8") == "utun5")
    #expect(runner.interface(for: "9.9.9.9") == "en7")
}

@Test func helperStartupMigratesV69LedgerWithoutAuthorizingCNAMEZones() throws {
    let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    defer { try? FileManager.default.removeItem(at: root) }
    let paths = TailscaleRoutePaths(root: root)
    let store = AtomicStore(paths: paths)
    try store.prepareDirectories()
    try store.saveConfiguration(TailscaleRouteConfiguration(domainNames: ["*.keep.test"], enabled: true))
    var state = PersistedRouteState()
    state.wholeDomainFollowedZones = ["gone.test": ["former.cdn", "shared.cdn"], "keep.test": ["shared.cdn"]]
    _ = try store.saveState(state)
    let runner = ResolvedRouteStubRunner()
    let samples = [("8.8.8.8", "a.gone.test"), ("8.8.4.4", "x.former.cdn"), ("9.9.9.9", "y.shared.cdn"), ("7.7.7.7", "z.keep.test")]
    let records = samples.map { address, name in
        ResolvedRouteRecord(address: address, gateway: homeGateway, interfaceName: "en0", domain: name,
                            firstSeen: Date(), lastSeen: Date())
    }
    try store.write(records, to: root.appendingPathComponent("resolved-domain-routes.json"))
    runner.routes = samples.map { .init(address: $0.0, gateway: homeGateway, interface: "en0") }
    let service = HelperService(paths: paths, runner: runner, routeBackend: InMemoryRouteBackend())
    service.startWholeDomainRelay(port: 0)
    // Only user-entered roots are direct; a CDN alias from an old ledger is not.
    #expect(service.resolvedRoutes.ownedRecords.map(\.address) == ["7.7.7.7"])
    #expect(runner.routes.map(\.address) == ["7.7.7.7"])
}

@Test
func dnsWireIgnoresUnrelatedOwnerEvenInApprovedResponse() {
    let q = dnsQuery("a.chat.example", type: DNSWireMessage.typeA)
    var answer = dnsAnswer(to: q, cname: "edge.example.net", addresses: ["203.0.113.9"])
    answer[7] += 1
    // Foreign A record not reachable from the original question's CNAME chain.
    answer += [3, 98, 97, 100, 3, 110, 101, 116, 0, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 198, 51, 100, 7]
    #expect(DNSWireMessage.ipv4Answers(answer).map(\.address) == ["203.0.113.9"])
}
