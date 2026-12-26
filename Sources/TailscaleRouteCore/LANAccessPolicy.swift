import Darwin
import Foundation

/// Binary address matching, including mapped v4. No DNS lookups; scoped IPv6 addresses must
/// be paired with independently resolved interface metadata, not an untrusted suffix.
public struct LANAddress: Equatable, Sendable {
    let bytes: [UInt8]
    init?(rawBytes:[UInt8]) { guard rawBytes.count==4 || rawBytes.count==16 else{return nil};bytes=rawBytes }
    public init?(_ raw: String) {
        let parts = raw.split(separator: "%", omittingEmptySubsequences: false)
        guard (1...2).contains(parts.count), parts.count == 1 || (parts[0].contains(":") && !parts[1].isEmpty) else { return nil }
        let host = String(parts[0])
        var v4 = in_addr(), v6 = in6_addr()
        if inet_pton(AF_INET, host, &v4) == 1 { bytes = withUnsafeBytes(of: &v4) { Array($0) }; return }
        guard inet_pton(AF_INET6, host, &v6) == 1 else { return nil }
        let b = withUnsafeBytes(of: &v6) { Array($0) }
        bytes = b.prefix(12).elementsEqual([0,0,0,0,0,0,0,0,0,0,255,255]) ? Array(b.suffix(4)) : b
    }
    public func belongs(to network: LANAddress, prefix: Int) -> Bool {
        guard bytes.count == network.bytes.count, prefix >= 0, prefix <= bytes.count * 8 else { return false }
        let whole = prefix / 8, rest = prefix % 8
        return bytes.prefix(whole) == network.bytes.prefix(whole)
            && (rest == 0 || bytes[whole] >> (8 - rest) == network.bytes[whole] >> (8 - rest))
    }
    public var isLoopback:Bool {loopback}
    var loopback: Bool { bytes.count == 4 ? bytes[0] == 127 : bytes.dropLast().allSatisfy { $0 == 0 } && bytes.last == 1 }
    var localSpecial: Bool {
        if bytes.count == 4 {
            return bytes[0] & 0xf0 == 0xe0 || (bytes[0] == 169 && bytes[1] == 254) || bytes == [255,255,255,255]
        }
        return bytes[0] == 0xff || (bytes[0] == 0xfe && bytes[1] & 0xc0 == 0x80)
    }
}

public struct LANPolicy: Sendable {
    public enum Path: Sendable { case loopback, physical, verifiedTailnet, unknown }
    public enum Transport: Sendable { case tcp, udp, other }
    public enum Verdict: String, Sendable { case deferToExistingPolicy, allowLocal, deny, insufficientEvidence }
    public struct Identity: Equatable, Sendable {
        public let team: String, signingID: String
        /// Construct only after verifying the original source application's audit token and code signature.
        public init(team: String, signingID: String) { self.team = team; self.signingID = signingID }
    }
    public struct Prefix: Sendable {
        public let base: LANAddress, length: Int
        public init?(address: String, length: Int) {
            guard let base = LANAddress(address), (1...base.bytes.count * 8).contains(length) else { return nil }
            self.base = base; self.length = length
        }
    }
    public struct Flow: Sendable {
        public var path: Path
        public var local: LANAddress?, remote: LANAddress?
        public var localPort: UInt16?, remotePort: UInt16?
        public var outbound: Bool
        public var transport: Transport
        public var identity: Identity?
        public init(path: Path, local: LANAddress?, remote: LANAddress?, localPort: UInt16?, remotePort: UInt16?,
                    outbound: Bool, transport: Transport, identity: Identity?) {
            self.path = path; self.local = local; self.remote = remote; self.localPort = localPort
            self.remotePort = remotePort; self.outbound = outbound; self.transport = transport; self.identity = identity
        }
    }
    /// An identity-scoped, protocol/port/direction rule. Do not synthesize these from GUI permission names.
    public struct Permit: Sendable {
        public let identity: Identity, transport: Transport, outbound: Bool, servicePort: UInt16
        public init(identity: Identity, transport: Transport, outbound: Bool, servicePort: UInt16) {
            self.identity = identity; self.transport = transport; self.outbound = outbound; self.servicePort = servicePort
        }
        func matches(_ f: Flow) -> Bool {
            servicePort != 0 && !identity.team.isEmpty && !identity.signingID.isEmpty && f.identity == identity
            && transport == f.transport && outbound == f.outbound && (outbound ? f.remotePort : f.localPort) == servicePort
        }
    }
    public static let localSend = Identity(team: "3W7H4PYMCV", signingID: "org.localsend.localsendApp")
    public static func localSendRules(localPort: UInt16, verifiedPeerPorts: [UInt16]) -> [Permit] {
        [Transport.tcp, .udp].flatMap { t in
            [Permit(identity: localSend, transport: t, outbound: false, servicePort: localPort)]
            + Set(verifiedPeerPorts).sorted().map { Permit(identity: localSend, transport: t, outbound: true, servicePort: $0) }
        }
    }

    /// 'defer' NEVER implies pass on the physical route; the existing PF, Tailscale ACL and
    /// macOS native permission independently decide. Missing attribution is explicitly observable.
    public static func decide(_ f: Flow, phase: GuardPolicy.Phase, physicalSubnets: [Prefix], grants: [Permit]) -> Verdict {
        guard let remote = f.remote else { return .insufficientEvidence }
        switch f.path {
        case .unknown: return .insufficientEvidence
        case .loopback:
            return remote.loopback && f.local?.loopback == true ? .allowLocal : .insufficientEvidence
        case .verifiedTailnet: return .deferToExistingPolicy
        case .physical:
            if remote.loopback { return .deny }
            guard !physicalSubnets.isEmpty else { return .insufficientEvidence }
            // Restrict based on PEER, never merely because the Mac's local IP is private.
            let lan = remote.localSpecial || physicalSubnets.contains { remote.belongs(to: $0.base, prefix: $0.length) }
                || (!f.outbound && f.local?.localSpecial == true)
            guard lan else { return .deferToExistingPolicy }
            let destinationPort = f.outbound ? f.remotePort : f.localPort
            if destinationPort == 53 || destinationPort == 853 { return .deny }
            guard f.identity != nil, destinationPort != nil else { return .insufficientEvidence }
            return grants.contains { $0.matches(f) } ? .allowLocal : .deny
        }
    }
}
