import Foundation
import CryptoKit
import Darwin

/// Short-lived metadata only, never packet content, audit tokens or credentials.
public struct LANPolicyEnvelope: Codable, Sendable {
    public struct Payload: Codable, Sendable {
        public var generation: UUID
        public var phase: GuardPolicy.Phase
        public var mode: NetworkPolicyAuthority.LANMode
        public var assurance: NetworkPolicyAuthority.Assurance
        public var issuedAt: Date
        public var expiresAt: Date
        /// Observation only until proven and approved independently; initial grants
        /// intentionally empty rather than guessing the user's node/Python identities.
        public var grants: [Grant]
        public var packet: PacketGuardPolicy? = nil
    }
    public struct Grant: Codable, Sendable {
        public let team: String, signingID: String, transport: String
        public let outbound: Bool, port: UInt16
        public var permit: LANPolicy.Permit? {
            guard !team.isEmpty, !signingID.isEmpty, port != 0, ["tcp","udp"].contains(transport) else { return nil }
            return .init(identity: .init(team: team, signingID: signingID), transport: transport == "tcp" ? .tcp : .udp,
                         outbound: outbound, servicePort: port)
        }
    }
    public let payload: Data
    public let signature: Data
    public let publicKey: Data
    public func verified(pinnedKey: Data, now: Date = Date()) -> Payload? {
        guard publicKey == pinnedKey,
              let key = try? P256.Signing.PublicKey(rawRepresentation: pinnedKey),
              let sig = try? P256.Signing.ECDSASignature(derRepresentation: signature),
              key.isValidSignature(sig, for: payload),
              let value = try? JSONDecoder().decode(Payload.self, from: payload),
              value.issuedAt <= now.addingTimeInterval(2), value.expiresAt > now, value.expiresAt > value.issuedAt,
              value.expiresAt.timeIntervalSince(value.issuedAt) <= 15 else { return nil }
        return value
    }
}

/// Only the running root Helper holds this ephemeral key. A Helper restart rotates it,
/// so an existing signed observer fails to UNKNOWN until the owner refreshes pairing.
final class LANPolicyPublisher: @unchecked Sendable {
    private let lock = NSLock()
    private var key: P256.Signing.PrivateKey?
    private var sequence:UInt64=0
    func issue(_ s: NetworkPolicyAuthority.Snapshot, packetEvidence:TrustedExitBoundaryEvidence?=nil, supplemental:Bool=false) throws -> LANPolicyEnvelope {
        lock.lock(); defer { lock.unlock() }
        if key == nil { key = P256.Signing.PrivateKey() }
        guard let key else { throw NetworkPolicyAuthority.Denial.unavailable }
        let grants = s.identityGrants.map {
            LANPolicyEnvelope.Grant(team: $0.identity.team, signingID: $0.identity.signingID,
                transport: $0.transport == .tcp ? "tcp" : "udp", outbound: $0.outbound, port: $0.servicePort)
        }
        let now=Date()
        let clock=PacketGuardPolicy.continuousSeconds()
        guard sequence<UInt64.max else {throw NetworkPolicyAuthority.Denial.unavailable};sequence+=1
        // Only the verified physical path and generation bind the additional
        // packet checks. Idle/relayed peers do not suspend those checks.
        let evidence = packetEvidence.flatMap { proof -> TrustedExitBoundaryEvidence? in
            guard proof.generation == s.generation, let current = s.topology?.fingerprint,
                  let name = current.physicalInterface, proof.physical == [name],
                  proof.fingerprint.physicalInterface == name,
                  proof.fingerprint.physicalIPv4 == current.physicalIPv4,
                  proof.fingerprint.gateway == current.gateway,
                  proof.fingerprint.ipv6Gateway == current.ipv6Gateway else { return nil }
            return proof
        }
        func binding() -> PacketGuardPolicy.Binding? {
            guard let name = s.topology?.physicalInterface, KillSwitchRules.isSafeInterfaceName(name),
                  let prefixes = evidence?.physicalPrefixes[name], !prefixes.isEmpty else { return nil }
            let index = if_nametoindex(name)
            guard index != 0 else { return nil }
            return .init(name: name, index: index, frame: .ethernet, prefixes: prefixes,
                         dhcpServer: evidence?.dhcpServers[name])
        }
        let physical = binding()
        let mayDeny = supplemental && s.assurance == .constraintsVerified && s.phase == .protecting && physical != nil
        let approved = s.authorizedIPv4.map(\.description) + s.authorizedIPv6Strings.sorted()
            + s.dynamicAnswers.values.flatMap { $0 }.sorted()
        let packets:PacketGuardPolicy? = PacketGuardPolicy.bootIdentity().flatMap { boot in
            guard clock.isFinite else{return nil}
            return .init(boot:boot,sequence:sequence,generation:s.generation,phase:s.phase,control:mayDeny ? .supplementalDeny : .observe,
                issuedContinuous:clock,validUntilContinuous:clock+5,physical:physical,
                reconnect:(evidence?.reconnect ?? []).map{.init(ip:$0.ip,port:$0.port,transport:$0.proto.rawValue)},
                direct:approved,
                helperDNS:evidence?.helperDNS ?? [])
        }
        let value = LANPolicyEnvelope.Payload(generation:s.generation,phase:s.phase,mode:s.lanMode,
            assurance:s.assurance,issuedAt:now,expiresAt:now.addingTimeInterval(10),grants:grants,packet:packets)
        let bytes = try JSONEncoder().encode(value)
        return LANPolicyEnvelope(payload: bytes, signature: try key.signature(for: bytes).derRepresentation, publicKey: key.publicKey.rawRepresentation)
    }
}
