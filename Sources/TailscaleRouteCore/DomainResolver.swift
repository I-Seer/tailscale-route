import Foundation

/// Resolves temporary-domain split-route targets. Implementations must only
/// return addresses usable as host-route destinations.
public protocol DomainResolving: Sendable {
    /// A-record answers for the domain, or nil when the domain is unknown.
    func resolveIPv4(_ domain: String) -> [String]?
    /// Real AAAA-record answers (IPv4-mapped and other non-global addresses
    /// must be filtered out), or nil when the domain is unknown.
    func resolveIPv6(_ domain: String) -> [String]?
}

/// Resolves through the system resolver (`getaddrinfo`).
public struct SystemDomainResolver: DomainResolving {
    public init() {}

    public func resolveIPv4(_ domain: String) -> [String]? {
        SystemDomainResolver.resolve(domain: domain, family: AF_INET) { address in
            address.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { pointer in
                var ipv4Address = pointer.pointee.sin_addr
                var buffer = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
                guard inet_ntop(AF_INET, &ipv4Address, &buffer, socklen_t(buffer.count)) != nil else {
                    return nil
                }
                let bytes = buffer.prefix(while: { $0 != 0 }).map { UInt8(bitPattern: $0) }
                return String(decoding: bytes, as: UTF8.self)
            }
        }
    }

    public func resolveIPv6(_ domain: String) -> [String]? {
        Self.resolve(domain: domain, family: AF_INET6) { address in
            address.withMemoryRebound(to: sockaddr_in6.self, capacity: 1) { pointer in
                guard TargetListBuilder.usableDomainIPv6(pointer.pointee.sin6_addr) else { return nil }
                var ipv6Address = pointer.pointee.sin6_addr
                var buffer = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
                guard inet_ntop(AF_INET6, &ipv6Address, &buffer, socklen_t(buffer.count)) != nil else {
                    return nil
                }
                let bytes = buffer.prefix(while: { $0 != 0 }).map { UInt8(bitPattern: $0) }
                return String(decoding: bytes, as: UTF8.self)
            }
        }
    }

    private static func resolve(
        domain: String,
        family: Int32,
        addressString: (UnsafePointer<sockaddr>) -> String?
    ) -> [String]? {
        var hints = addrinfo()
        hints.ai_family = family
        hints.ai_socktype = SOCK_STREAM
        var result: UnsafeMutablePointer<addrinfo>?
        let status = getaddrinfo(domain, nil, &hints, &result)
        guard status == 0 else {
            return nil
        }
        guard let first = result else { return [] }
        defer { freeaddrinfo(first) }
        var addresses: [String] = []
        var current: UnsafeMutablePointer<addrinfo>? = first
        while let node = current {
            if let address = addressString(node.pointee.ai_addr), !addresses.contains(address) {
                addresses.append(address)
            }
            current = node.pointee.ai_next
        }
        return addresses
    }
}

/// The installed service delegates each question to its isolated DNS identity.
/// The injectable command adapter is retained for offline fixtures and tools.
public struct DirectDNSDomainResolver: DomainResolving {
    /// Default domestic resolvers, used until the user configures others
    /// (`TailscaleRouteConfiguration.dnsServers`). The Helper pins the
    /// configured addresses to the physical gateway (`DNSServerRouteProtector`)
    /// before resolving, so the queries never depend on the China list.
    public static let defaultServers = ["223.6.6.6", "180.76.76.76"]

    private let runner: CommandRunning
    private let servers: [String]
    private let exchange: WholeDomainDNSRelay.Exchange?
    private let cancelled: @Sendable () -> Bool

    public init(
        runner: CommandRunning = ProcessCommandRunner(),
        servers: [String] = DirectDNSDomainResolver.defaultServers,
        exchange: WholeDomainDNSRelay.Exchange? = nil,
        cancelled: @escaping @Sendable () -> Bool = { false }
    ) {
        self.runner = runner
        self.servers = servers
        self.exchange = exchange
        self.cancelled = cancelled
    }

    public func resolveIPv4(_ domain: String) -> [String]? {
        resolveBatch([domain], families: ["A"]).lookups[domain]?.ipv4
    }

    public func resolveIPv6(_ domain: String) -> [String]? {
        resolveBatch([domain], families: ["AAAA"]).lookups[domain]?.ipv6
    }

    typealias Lookups = [String: (ipv4: [String]?, ipv6: [String]?)]
    static let maximumConcurrentQueries = 20

    private struct Source: Hashable, Sendable {
        let server: String
        let type: String
    }

    private final class Batch: @unchecked Sendable {
        private let lock = NSLock()
        private var cursor = 0
        private var cancelled = false
        private var lookups: Lookups = [:]

        func next(until count: Int) -> Int? {
            lock.withLock {
                guard !cancelled, cursor < count else { return nil }
                defer { cursor += 1 }
                return cursor
            }
        }

        func cancel() { lock.withLock { cancelled = true } }

        func collect(_ answers: [String], domain: String, type: String) {
            lock.withLock {
                var pair = lookups[domain] ?? (ipv4: nil, ipv6: nil)
                let existing = type == "A" ? pair.ipv4 : pair.ipv6
                let merged = Set((existing ?? []) + answers).sorted { $0.localizedStandardCompare($1) == .orderedAscending }
                if type == "A" { pair.ipv4 = merged } else { pair.ipv6 = merged }
                lookups[domain] = pair
            }
        }

        var result: (lookups: Lookups, cancelled: Bool) {
            lock.withLock { (lookups: cancelled ? [:] : lookups, cancelled: cancelled) }
        }
    }

    /// One bounded queue for names, families and upstreams. Always try every
    /// combination unless the Helper asks us to stop. A transport failure for
    /// one name says nothing about the next name, even on the same server.
    func resolveBatch(_ domains: [String], families: [String] = ["A", "AAAA"])
        -> (lookups: Lookups, cancelled: Bool) {
        let sources = servers.flatMap { server in families.map { Source(server: server, type: $0) } }
        let count = domains.count * sources.count
        let batch = Batch()
        let queue = OperationQueue()
        queue.maxConcurrentOperationCount = Self.maximumConcurrentQueries
        queue.qualityOfService = .userInitiated
        for _ in 0..<min(count, Self.maximumConcurrentQueries) {
            queue.addOperation {
                while let index = batch.next(until: count) {
                    let domain = domains[index / sources.count], source = sources[index % sources.count]
                    if cancelled() { batch.cancel(); return }
                    if let exchange {
                        let type = source.type == "A" ? DNSWireMessage.typeA : DNSWireMessage.typeAAAA
                        let output = exchange(domain, type, source.server)
                        if cancelled() { batch.cancel(); return }
                        guard let output, let id = DNSWireMessage.id(output),
                              let request = SplitDNSQuery.request(host: domain, type: type, id: id),
                              let raw = SplitDNSQuery.addresses(output, for: request) else { continue }
                        let answers = type == DNSWireMessage.typeA
                            ? WholeDomainDNSRelay.routableAnswerAddresses(raw) : raw.filter(Self.isUsableIPv6Literal)
                        batch.collect(answers, domain: domain, type: source.type)
                        continue
                    }
                    guard geteuid() != 0 || !(runner is ProcessCommandRunner) else { batch.cancel(); return }
                    let result = runner.run("/usr/bin/dig", arguments: [
                        "+noall", "+comments", "+answer", "+time=2", "+tries=1",
                        "@\(source.server)", domain, source.type
                    ])
                    // Fixture stop signal. No new work or partial cache.
                    if result.exitCode == 125 { batch.cancel(); return }
                    guard result.succeeded,
                          let answers = Self.answers(result.stdout, domain: domain, type: source.type) else { continue }
                    batch.collect(answers, domain: domain, type: source.type)
                }
            }
        }
        queue.waitUntilAllOperationsAreFinished()
        return batch.result
    }

    /// dig exits with code zero even for SERVFAIL or REFUSED. Only a parsed
    /// negative answer can evict the last good addresses. Ignore unrelated
    /// answer owners and never make a CNAME target an authorized domain.
    private static func answers(_ output: String, domain: String, type: String) -> [String]? {
        let family = type == "A" ? AF_INET : AF_INET6
        let lines = output.split(whereSeparator: \.isNewline)
        guard let header = lines.last(where: { $0.hasPrefix(";; ->>HEADER<<-") }),
              let status = header.range(of: "status: ") else {
            // Support existing short-format providers with literal answers.
            let literals = literalLines(output, family: family)
            guard !literals.isEmpty else { return nil }
            return family == AF_INET ? literals : literals.filter(isUsableIPv6Literal)
        }
        let code = header[status.upperBound...].prefix(while: { $0 != "," })
        if code == "NXDOMAIN" { return [] }
        guard code == "NOERROR" else { return nil }
        var aliases: [String: String] = [:], records: [String: [String]] = [:]
        func name(_ field: Substring) -> String {
            (field.last == "." ? field.dropLast() : field).lowercased()
        }
        for row in lines where !row.hasPrefix(";") {
            let fields = row.split(whereSeparator: \.isWhitespace)
            guard fields.count == 5, fields[2] == "IN" else { return nil }
            let owner = name(fields[0])
            if fields[3] == "CNAME" {
                let target = name(fields[4])
                guard aliases[owner] == nil || aliases[owner] == target else { return nil }
                aliases[owner] = target
            } else if fields[3] == type {
                let literal = String(fields[4])
                guard !literalLines(literal, family: family).isEmpty else { return nil }
                records[owner, default: []].append(literal)
            }
        }
        var owner = domain.lowercased()
        if owner.last == "." { owner.removeLast() }
        var visited = Set<String>()
        while let target = aliases[owner] {
            guard visited.count < 16, visited.insert(owner).inserted, records[owner] == nil else { return nil }
            owner = target
        }
        guard let answers = records[owner] else { return records.isEmpty ? [] : nil }
        return family == AF_INET ? answers : answers.filter(isUsableIPv6Literal)
    }

    /// `dig +short` emits one record per line, mixing CNAME chains with the
    /// final literals; keep only lines that parse as an address of the family
    /// we asked for.
    private static func literalLines(_ output: String, family: Int32) -> [String] {
        output
            .split(separator: "\n")
            .compactMap { line -> String? in
                let literal = line.trimmingCharacters(in: .whitespaces)
                guard !literal.isEmpty else { return nil }
                var address = in6_addr()
                let parsed: Int32
                if family == AF_INET {
                    var v4 = in_addr()
                    parsed = literal.withCString { inet_pton(AF_INET, $0, &v4) }
                } else {
                    parsed = literal.withCString { inet_pton(AF_INET6, $0, &address) }
                }
                return parsed == 1 ? literal : nil
            }
    }

    /// Defensive filter for dig answers (dig does not synthesize mapped
    /// addresses, but a broken upstream could still hand them out).
    private static func isUsableIPv6Literal(_ literal: String) -> Bool {
        var address = in6_addr()
        return literal.withCString { inet_pton(AF_INET6, $0, &address) == 1 }
            && TargetListBuilder.usableDomainIPv6(address)
    }
}
