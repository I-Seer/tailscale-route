import Foundation
import CryptoKit
import Darwin

/// Operator-approved independent verifier. User-facing requests cannot manufacture this
/// evidence. The installed Helper intentionally has no verifier until live PF/state/recovery
/// acceptance is separately completed. Native mode does not require a signed LAN filter.
public struct TrustedExitBoundaryEvidence: Sendable {
    public let generation: UUID
    public let fingerprint: NetworkFingerprint
    public let nodeID: String?
    public let physical: [String]
    public let physicalPrefixes: [String: [String]]
    public let dhcpServers: [String: String]
    public let unprovedStateCount: Int
    public let tunnel: String?
    public let reconnect: [GuardPFPreview.Endpoint]
    public let helperDNS: [String]
    public let nativeLANCeilingVerified: Bool
    public let recoveryVerified: Bool
    public let parentOrderAndStateVerified: Bool
    public let helperDNSAndReconnectScoped: Bool
    public let signedIdentityVerified: Bool
    var verifiedLocalAddresses: [String] = []
    /// A missing identity is a valid restricted policy with no physical DNS.
    var dnsUID: uid_t? = nil
}

/// Backend receipt must result from independent read-back of *effective* rules and state,
/// not command success, and must bind to the exact generation and text.
public struct TrustedExitReceipt: Sendable {
    public let generation: UUID
    public let digest: String
    public let effectiveBoundaryVerified: Bool // current new-flow rule readback only
    public let onlyNewFlows: Bool
    public let unprovedStateCount: Int
    public static func digest(_ rules: String) -> String {
        SHA256.hash(data: Data(rules.utf8)).map { String(format: "%02x", $0) }.joined()
    }
}
public struct TrustedExitCommitDriver: Sendable {
    let evidence: @Sendable (NetworkPolicyAuthority.Snapshot, NetworkPolicyAuthority.LANMode) throws -> TrustedExitBoundaryEvidence
    /// (rules, generation, clear existing connection states)
    let replaceAndReadBack: @Sendable (DenyOnlyPFProgram, UUID, Bool) throws -> TrustedExitReceipt
    /// Add approved IPv4 hosts to the live tables; no ruleset reload.
    let addDirect: @Sendable ([String]) throws -> Void
    let emergencyRelease: @Sendable () throws -> Void
    var rejectionLogUnit: @Sendable () -> Int? = { nil }

    /// The evidence provider reads the current interface, node and endpoints; rules are
    /// rendered only from that evidence plus the authority's snapshot.
    func commit(_ snapshot: NetworkPolicyAuthority.Snapshot, flush: Bool) throws -> TrustedExitReceipt {
        let proof = try evidence(snapshot, snapshot.lanMode)
        let domainsPresent = snapshot.configuration.enabled && !snapshot.configuration.domainNames.isEmpty
        let reservedDNS = snapshot.configuration.effectiveDNSServers
        let expectedDNS = domainsPresent ? Set(reservedDNS) : []
        guard proof.generation == snapshot.generation, let topology = snapshot.topology,
              proof.fingerprint == topology.fingerprint,
              proof.nodeID == snapshot.selectedNodeID,
              let physical = topology.physicalInterface, proof.physical.contains(physical),
              (proof.tunnel == topology.tailscaleInterface || proof.tunnel == nil
                || proof.tunnel.map { KillSwitchController.tunnelInterfaces(selfAddresses: proof.verifiedLocalAddresses).contains($0) } == true),
              Set(proof.helperDNS) == expectedDNS,
              proof.nativeLANCeilingVerified, proof.recoveryVerified,
              proof.parentOrderAndStateVerified, proof.helperDNSAndReconnectScoped,
              snapshot.lanMode != .signedIdentity || proof.signedIdentityVerified
        else { throw NetworkPolicyAuthority.Denial.notVerified }
        let direct = snapshot.authorizedIPv4.map(\.description)
            + snapshot.authorizedIPv6Strings.sorted()
            + snapshot.dynamicAnswers.values.flatMap { $0 }.sorted()
        let physicalCeilings = proof.physical.compactMap { name -> DenyOnlyPF.Physical? in
            guard let prefixes = proof.physicalPrefixes[name], !prefixes.isEmpty else { return nil }
            return .init(interface: name, prefixes: prefixes, dhcpServer: proof.dhcpServers[name])
        }
        guard physicalCeilings.count == proof.physical.count else { throw NetworkPolicyAuthority.Denial.notVerified }
        let program = try DenyOnlyPF.render(physical: physicalCeilings, tunnel: proof.tunnel,
            reconnect: proof.reconnect, direct: direct, helperDNS: reservedDNS,
            domainsPresent: domainsPresent, dnsUID: proof.dnsUID).withRejectedLogging(unit: rejectionLogUnit())
        let result = try replaceAndReadBack(program, snapshot.generation, flush)
        guard result.generation == snapshot.generation,
              result.digest == TrustedExitReceipt.digest(program.text), result.effectiveBoundaryVerified
        else { throw NetworkPolicyAuthority.Denial.notVerified }
        return result
    }
}
