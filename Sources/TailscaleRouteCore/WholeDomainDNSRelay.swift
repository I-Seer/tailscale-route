import Darwin
import Foundation

/// Local DNS relay for whole-domain (`*.example.cn`) entries.
///
/// `/etc/resolver/<root>` points at this relay instead of the domestic DNS
/// servers. For every query the relay asks the domestic servers (already
/// pinned to the physical gateway), routes every IPv4 address in the answer
/// through the physical gateway, and only then returns the answer. So a
/// client never receives an address whose route still points into the Exit
/// Node tunnel; this replaced the old reliance on the China IP list.
///
/// AAAA, HTTPS and SVCB queries get an empty NOERROR answer: IPv6 and
/// address hints would bypass the IPv4 routes, so clients fall back to A.
public final class WholeDomainDNSRelay: @unchecked Sendable {
    public static let systemPort: UInt16 = 53535
    public static let listenAddress = "127.0.0.1"

    public typealias RouteInstaller = @Sendable (_ addresses: [String], _ domain: String) -> Void
    public typealias PolicySnapshotProvider = @Sendable () -> NetworkPolicyAuthority.Snapshot
    public typealias AuthorizedCommit = @Sendable ([String], String, UUID) -> Bool

    /// Answer addresses that must never get a physical-gateway host route.
    /// A sinkholed or split-horizon answer (127.0.0.1, 0.0.0.0, a LAN address)
    /// would otherwise become e.g. `127.0.0.1 -> 192.168.x.1 via en0`, which
    /// overrides lo0 and breaks every local service (2026-12-20).
    public static let unroutableAnswerCIDRs: [IPv4CIDR] = IPv4CIDR.protectedRouteCIDRs + [
        IPv4CIDR(network: 0x0000_0000, prefixLength: 8),  // 0.0.0.0/8
        IPv4CIDR(network: 0x7F00_0000, prefixLength: 8),  // 127.0.0.0/8 loopback
        IPv4CIDR(network: 0xA9FE_0000, prefixLength: 16), // 169.254.0.0/16 link-local
        IPv4CIDR(network: 0xE000_0000, prefixLength: 4),  // 224.0.0.0/4 multicast
        IPv4CIDR(network: 0xF000_0000, prefixLength: 4)   // 240.0.0.0/4 reserved, broadcast
    ]

    /// Public IPv4 answers only; anything unparsable or in `unroutableAnswerCIDRs` is dropped.
    static func routableAnswerAddresses(_ addresses: [String]) -> [String] {
        addresses.filter { raw in
            guard let value = IPv4CIDR.parseAddress(raw) else { return false }
            let host = IPv4CIDR(network: value, prefixLength: 32)
            return !unroutableAnswerCIDRs.contains { $0.contains(host) }
        }
    }

    public let port: UInt16
    private let upstreamPort: UInt16
    private let upstreamTimeout: TimeInterval
    private let installRoutes: RouteInstaller
    public typealias Exchange = @Sendable (_ host: String, _ type: UInt16, _ server: String) -> [UInt8]?
    private let exchange: Exchange?
    private let policySnapshot: PolicySnapshotProvider?
    private let commitAuthorized: AuthorizedCommit?
    private var fallbackGeneration = UUID()
    private let lock = NSLock()
    private var authorizedRoots: Set<String>
    private var upstreamServers: [String]
    private var udpSocket: Int32 = -1
    private var tcpSocket: Int32 = -1
    private var running = false
    private let workQueue = DispatchQueue(label: "tailscale-route.dns-relay", attributes: .concurrent)

    public init(
        port: UInt16 = WholeDomainDNSRelay.systemPort,
        upstreams: [String],
        authorizedRoots: Set<String> = [],
        upstreamPort: UInt16 = 53,
        upstreamTimeout: TimeInterval = 1.5,
        policySnapshot: PolicySnapshotProvider? = nil,
        exchange: Exchange? = nil,
        commitAuthorized: AuthorizedCommit? = nil,
        installRoutes: @escaping RouteInstaller
    ) {
        self.port = port
        self.authorizedRoots = authorizedRoots
        self.upstreamServers = upstreams
        self.upstreamPort = upstreamPort
        self.upstreamTimeout = upstreamTimeout
        self.installRoutes = installRoutes
        self.exchange = exchange
        self.policySnapshot = policySnapshot
        self.commitAuthorized = commitAuthorized
    }

    public func setPolicy(roots: Set<String>, upstreams: [String]) {
        lock.lock(); defer { lock.unlock() }
        if authorizedRoots != roots || upstreamServers != upstreams { fallbackGeneration = UUID() }
        authorizedRoots = roots
        upstreamServers = upstreams
    }

    private func permits(_ name: String) -> Bool {
        lock.lock(); defer { lock.unlock() }
        let q = name.lowercased()
        return authorizedRoots.contains { q == $0 || q.hasSuffix("." + $0) }
    }

    public var upstreams: [String] {
        get { lock.lock(); defer { lock.unlock() }; return upstreamServers }
        set { lock.lock(); upstreamServers = newValue; lock.unlock() }
    }

    public var isRunning: Bool {
        lock.lock()
        defer { lock.unlock() }
        return running
    }

    public func start() throws {
        lock.lock()
        defer { lock.unlock() }
        guard !running else { return }
        let udp = try Self.bindSocket(type: SOCK_DGRAM, port: port)
        let tcp: Int32
        do {
            tcp = try Self.bindSocket(type: SOCK_STREAM, port: port)
            guard listen(tcp, 32) == 0 else {
                let reason = String(cString: strerror(errno))
                close(tcp)
                throw RelayError.socket("listen 失败：\(reason)")
            }
        } catch {
            close(udp)
            throw error
        }
        udpSocket = udp
        tcpSocket = tcp
        running = true
        Thread.detachNewThread { [weak self] in self?.udpLoop(udp) }
        Thread.detachNewThread { [weak self] in self?.tcpLoop(tcp) }
    }

    public func stop() {
        lock.lock()
        let udp = udpSocket
        let tcp = tcpSocket
        udpSocket = -1
        tcpSocket = -1
        running = false
        lock.unlock()
        if udp >= 0 { shutdown(udp, SHUT_RDWR); close(udp) }
        if tcp >= 0 { shutdown(tcp, SHUT_RDWR); close(tcp) }
    }

    // MARK: - Query handling

    /// Returns the reply for one query, or nil to drop it.
    func respond(to query: [UInt8], overTCP: Bool) -> [UInt8]? {
        guard let question = SplitDNSQuery.relayQuestion(query) else { return nil }
        let authority = policySnapshot?()
        let localGeneration: UUID
        let servers: [String]
        if let authority {
            guard authority.permitsDNS(question.name) else { return DNSWireMessage.serverFailure(forQuery: query) }
            localGeneration = authority.generation
            servers = authority.configuration.effectiveDNSServers
        } else {
            lock.lock()
            let q = question.name.lowercased()
            let allowed = authorizedRoots.contains { q == $0 || q.hasSuffix("." + $0) }
            localGeneration = fallbackGeneration; servers = upstreamServers
            lock.unlock()
            guard allowed else { return DNSWireMessage.serverFailure(forQuery: query) }
        }
        switch question.type {
        case DNSWireMessage.typeAAAA, DNSWireMessage.typeHTTPS, DNSWireMessage.typeSVCB:
            return DNSWireMessage.emptyAnswer(forQuery: query)
        default:
            break
        }
        guard let answer = forward(query, overTCP: overTCP, servers: servers) else {
            return DNSWireMessage.serverFailure(forQuery: query)
        }
        let addresses = Self.routableAnswerAddresses(DNSWireMessage.ipv4Answers(answer).map(\.address))
        if let provider = policySnapshot {
            guard provider().generation == localGeneration,
                  let commit = commitAuthorized,
                  commit(question.type == DNSWireMessage.typeA ? addresses : [], question.name, localGeneration)
            else { return DNSWireMessage.serverFailure(forQuery: query) }
        } else {
            lock.lock()
            let stillCurrent = fallbackGeneration == localGeneration
            lock.unlock()
            guard stillCurrent, permits(question.name) else { return DNSWireMessage.serverFailure(forQuery: query) }
            if !addresses.isEmpty, question.type == DNSWireMessage.typeA { installRoutes(addresses, question.name) }
        }
        return answer
    }

    private func forward(_ query: [UInt8], overTCP: Bool, servers: [String]) -> [UInt8]? {
        guard let q = SplitDNSQuery.relayQuestion(query), q.type == DNSWireMessage.typeA else { return nil }
        for server in servers {
            let answer: [UInt8]?
            if let exchange {
                // Production: only the structured question crosses the process boundary.
                answer = exchange(q.name, q.type, server)
            } else {
                // Local loopback fixture only. No implicit root upstream fallback.
                guard server == "127.0.0.1", upstreamPort != 53,
                      let clean = SplitDNSQuery.request(host: q.name, type: q.type, id: .random(in: 0...65535))
                else { continue }
                if let udp = Self.queryUDP(clean, server: server, port: upstreamPort, timeout: upstreamTimeout),
                   DNSWireMessage.id(udp) == DNSWireMessage.id(clean) {
                    if overTCP, DNSWireMessage.isTruncated(udp) {
                        answer = Self.queryTCP(clean, server: server, port: upstreamPort, timeout: upstreamTimeout)
                    } else { answer = udp }
                } else { answer = nil }
            }
            guard var reply = answer, let id = DNSWireMessage.id(reply),
                  let check = SplitDNSQuery.request(host: q.name, type: q.type, id: id),
                  SplitDNSQuery.addresses(reply, for: check) != nil,
                  let echoed = DNSWireMessage.firstQuestion(reply), echoed == q else { continue }
            // Restore the caller's identifier and question case locally, never
            // forward client-controlled extra data, including EDNS options.
            reply[0] = query[0]
            reply[1] = query[1]
            reply.replaceSubrange(12..<q.end, with: query[12..<q.end])
            if !overTCP && reply.count > 512 {
                guard var truncated = DNSWireMessage.emptyAnswer(forQuery: query) else { return nil }
                truncated[2] |= 2
                return truncated
            }
            return reply
        }
        return nil
    }

    // MARK: - Server loops

    private func udpLoop(_ socket: Int32) {
        var buffer = [UInt8](repeating: 0, count: 4096)
        while true {
            var address = sockaddr_storage()
            var length = socklen_t(MemoryLayout<sockaddr_storage>.size)
            let count = withUnsafeMutablePointer(to: &address) { pointer in
                pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    recvfrom(socket, &buffer, buffer.count, 0, $0, &length)
                }
            }
            if count < 0 {
                if errno == EINTR { continue }
                return  // socket closed by stop()
            }
            let query = Array(buffer[0..<count])
            let client = address
            let clientLength = length
            workQueue.async { [weak self] in
                guard let self, let reply = self.respond(to: query, overTCP: false) else { return }
                var target = client
                _ = withUnsafePointer(to: &target) { pointer in
                    pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                        sendto(socket, reply, reply.count, 0, $0, clientLength)
                    }
                }
            }
        }
    }

    private func tcpLoop(_ socket: Int32) {
        while true {
            let connection = accept(socket, nil, nil)
            if connection < 0 {
                if errno == EINTR || errno == ECONNABORTED { continue }
                return
            }
            Self.setTimeout(connection, seconds: 5)
            Self.disableSigpipe(connection)
            workQueue.async { [weak self] in
                defer { close(connection) }
                while let query = Self.readFramed(connection) {
                    guard let self, let reply = self.respond(to: query, overTCP: true) else { return }
                    guard Self.writeFramed(connection, reply) else { return }
                }
            }
        }
    }

    // MARK: - Sockets

    enum RelayError: LocalizedError {
        case socket(String)
        var errorDescription: String? {
            switch self { case .socket(let message): return message }
        }
    }

    private static func bindSocket(type: Int32, port: UInt16) throws -> Int32 {
        let descriptor = socket(AF_INET, type, 0)
        guard descriptor >= 0 else { throw RelayError.socket("创建 socket 失败：\(String(cString: strerror(errno)))") }
        var yes: Int32 = 1
        setsockopt(descriptor, SOL_SOCKET, SO_REUSEADDR, &yes, socklen_t(MemoryLayout<Int32>.size))
        var address = sockaddr_in()
        address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        address.sin_family = sa_family_t(AF_INET)
        address.sin_port = port.bigEndian
        inet_pton(AF_INET, listenAddress, &address.sin_addr)
        let result = withUnsafePointer(to: &address) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.bind(descriptor, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard result == 0 else {
            let reason = String(cString: strerror(errno))
            close(descriptor)
            throw RelayError.socket("绑定 \(listenAddress):\(port) 失败：\(reason)")
        }
        return descriptor
    }

    private static func socketAddress(_ server: String, port: UInt16) -> sockaddr_in? {
        var address = sockaddr_in()
        address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        address.sin_family = sa_family_t(AF_INET)
        address.sin_port = port.bigEndian
        guard inet_pton(AF_INET, server, &address.sin_addr) == 1 else { return nil }
        return address
    }

    static func queryUDP(_ query: [UInt8], server: String, port: UInt16, timeout: TimeInterval, interfaceIndex: UInt32? = nil) -> [UInt8]? {
        guard var address = socketAddress(server, port: port) else { return nil }
        let descriptor = socket(AF_INET, SOCK_DGRAM, 0)
        guard descriptor >= 0 else { return nil }
        defer { close(descriptor) }
        if var index = interfaceIndex {
            guard index != 0, setsockopt(descriptor, IPPROTO_IP, IP_BOUND_IF, &index,
                                        socklen_t(MemoryLayout<UInt32>.size)) == 0 else { return nil }
        }
        setTimeout(descriptor, seconds: timeout)
        let connected = withUnsafePointer(to: &address) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                connect(descriptor, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard connected == 0, send(descriptor, query, query.count, 0) == query.count else { return nil }
        var buffer = [UInt8](repeating: 0, count: 65535)
        let deadline = Date().addingTimeInterval(timeout)
        while Date() < deadline {
            let count = recv(descriptor, &buffer, buffer.count, 0)
            if count < 0 {
                if errno == EINTR { continue }
                return nil
            }
            let reply = Array(buffer[0..<count])
            if DNSWireMessage.id(reply) == DNSWireMessage.id(query) { return reply }
        }
        return nil
    }

    static func queryTCP(_ query: [UInt8], server: String, port: UInt16, timeout: TimeInterval, interfaceIndex: UInt32? = nil) -> [UInt8]? {
        guard var address = socketAddress(server, port: port) else { return nil }
        let descriptor = socket(AF_INET, SOCK_STREAM, 0)
        guard descriptor >= 0 else { return nil }
        defer { close(descriptor) }
        if var index = interfaceIndex {
            guard index != 0, setsockopt(descriptor, IPPROTO_IP, IP_BOUND_IF, &index,
                                        socklen_t(MemoryLayout<UInt32>.size)) == 0 else { return nil }
        }
        disableSigpipe(descriptor)
        // Non-blocking connect bounded by poll, then blocking I/O with timeouts.
        let flags = fcntl(descriptor, F_GETFL, 0)
        _ = fcntl(descriptor, F_SETFL, flags | O_NONBLOCK)
        let result = withUnsafePointer(to: &address) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                connect(descriptor, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        if result != 0 {
            guard errno == EINPROGRESS else { return nil }
            var poller = pollfd(fd: descriptor, events: Int16(POLLOUT), revents: 0)
            guard poll(&poller, 1, Int32(timeout * 1000)) == 1 else { return nil }
            var error: Int32 = 0
            var length = socklen_t(MemoryLayout<Int32>.size)
            getsockopt(descriptor, SOL_SOCKET, SO_ERROR, &error, &length)
            guard error == 0 else { return nil }
        }
        _ = fcntl(descriptor, F_SETFL, flags)
        setTimeout(descriptor, seconds: timeout)
        guard writeFramed(descriptor, query) else { return nil }
        return readFramed(descriptor)
    }

    static func readFramed(_ descriptor: Int32) -> [UInt8]? {
        guard let header = readExactly(descriptor, count: 2) else { return nil }
        let length = Int(header[0]) << 8 | Int(header[1])
        guard length > 0 else { return nil }
        return readExactly(descriptor, count: length)
    }

    static func writeFramed(_ descriptor: Int32, _ message: [UInt8]) -> Bool {
        guard message.count <= 65535 else { return false }
        let framed = [UInt8(message.count >> 8), UInt8(message.count & 0xFF)] + message
        var sent = 0
        while sent < framed.count {
            let count = framed[sent...].withUnsafeBytes { write(descriptor, $0.baseAddress, $0.count) }
            if count < 0, errno == EINTR { continue }
            guard count > 0 else { return false }
            sent += count
        }
        return true
    }

    private static func readExactly(_ descriptor: Int32, count: Int) -> [UInt8]? {
        var buffer = [UInt8](repeating: 0, count: count)
        var received = 0
        while received < count {
            let chunk = buffer[received...].withUnsafeMutableBytes { read(descriptor, $0.baseAddress, $0.count) }
            if chunk < 0, errno == EINTR { continue }
            guard chunk > 0 else { return nil }
            received += chunk
        }
        return buffer
    }

    private static func setTimeout(_ descriptor: Int32, seconds: TimeInterval) {
        var value = timeval(tv_sec: Int(seconds), tv_usec: Int32((seconds - Double(Int(seconds))) * 1_000_000))
        setsockopt(descriptor, SOL_SOCKET, SO_RCVTIMEO, &value, socklen_t(MemoryLayout<timeval>.size))
        setsockopt(descriptor, SOL_SOCKET, SO_SNDTIMEO, &value, socklen_t(MemoryLayout<timeval>.size))
    }

    private static func disableSigpipe(_ descriptor: Int32) {
        var yes: Int32 = 1
        setsockopt(descriptor, SOL_SOCKET, SO_NOSIGPIPE, &yes, socklen_t(MemoryLayout<Int32>.size))
    }
}
