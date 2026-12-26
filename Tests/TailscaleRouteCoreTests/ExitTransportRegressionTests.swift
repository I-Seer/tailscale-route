import Darwin
import Foundation
import Testing
@testable import TailscaleRouteCore

private func transportNetwork(_ address: String, _ endpoint: String? = nil) -> NetworkSnapshot {
    NetworkSnapshot(physicalIPv4: address, physicalInterface: "en0", physicalPortName: "Wi-Fi",
                    gateway: "192.168.1.1", defaultRouteSignature: "same gateway",
                    tailscaleInterface: "utun2", tailscaleAddress: "100.64.1.2", tailscaleExitNode: "A",
                    tailscaleExitNodeEndpoint: endpoint)
}

@Test func dhcpChangeTriggersReconciliationButRelayFlappingDoesNot() throws {
    let old = transportNetwork("192.168.1.6", "203.0.114.33").fingerprint
    let moved = transportNetwork("192.168.1.4").fingerprint
    #expect(NetworkReconciliationPolicy.requiresRebuild(previous: old, current: moved))
    #expect(!NetworkReconciliationPolicy.requiresRebuild(previous: moved,
        current: transportNetwork("192.168.1.4", "203.0.114.33").fingerprint))
    #expect(!GuardTopologyWatcher.isMutation(UInt8(RTM_GET)))
    #expect(GuardTopologyWatcher.isMutation(UInt8(RTM_CHANGE)))
    #expect(GuardTopologyWatcher.isMutation(UInt8(RTM_NEWADDR)))
    let prior = try JSONDecoder().decode(NetworkFingerprint.self, from: Data(#"{"physicalInterface":"en0"}"#.utf8))
    #expect(prior.physicalIPv4 == nil)
}

@Test func selectedExitDoesNotCreateAUserRuleAndNeverOverridesAnExplicitRule() throws {
    let network = transportNetwork("192.168.1.4", "203.0.114.33")
    let ip = "203.0.114.33"
    let authority = NetworkPolicyAuthority()
    authority.observeNetwork(network, nodeID: "A")
    authority.replaceConfiguration(.init(enabled: true))
    #expect(authority.snapshot().authorizedIPv4.isEmpty)
    #expect(throws: (any Error).self) { try authority.authorize([ip + "/32"], origin: .primary) }
    authority.replaceConfiguration(.init(manualIPs: ["203.0.114.32/29"], domainNames: ["*.site.example"], enabled: true))
    let generation = authority.snapshot().generation
    try authority.authorize([ip + "/32"], origin: .primary)
    try authority.withDNSAnswer(domain: "lemon.site.example", addresses: [ip], generation: generation) {
        #expect($0 == [ip])
    }
    let down = NetworkSnapshot(physicalIPv4: "192.168.1.4", physicalInterface: "en0", physicalPortName: "Wi-Fi",
        gateway: "192.168.1.1", defaultRouteSignature: "default -> en0", tailscaleInterface: nil,
        tailscaleAddress: nil, tailscaleExitNode: nil)
    authority.observeNetwork(down, nodeID: nil)
    #expect(!NetworkReconciliationPolicy.requiresRebuild(previous: network.fingerprint, current: down.fingerprint))
    #expect(authority.snapshot().generation == generation)
    try authority.authorize([ip + "/32"], origin: .primary)
    try authority.authorize([ip], origin: .dnsAnswer(domain: "lemon.site.example"))
    let backend = InMemoryRouteBackend()
    let coordinator = RouteCoordinator(backend: backend)
    let plan = coordinator.preview(targets: [ip], snapshot: down)
    #expect(plan.errors.isEmpty && plan.additions.count == 1)
    let result = coordinator.apply(targets: [ip], snapshot: down)
    #expect(result.success && result.appliedCount == 1)
    let next = coordinator.apply(targets: [], snapshot: down, previouslyManagedRoutes: result.managedRoutes ?? [], allowEmptyTargets: true)
    #expect(next.success && next.removedCount == 1)
}

@Test func cleanupDoesNotTreatUnreadableTableAsAlreadyEmpty() {
    let backend = InMemoryRouteBackend()
    backend.routeTableReadFailureReason = "simulated read error"
    let route = RouteSpec(cidr: "203.0.114.33/32", gateway: "192.168.1.1", interfaceName: "en0")
    let result = RouteCoordinator(backend: backend).pause(routes: [route])
    #expect(!result.success)
}

@Test func crashRestorationIsExplicitAndBoundToOneMenuSession() throws {
    let old = HelperRequest(action: .beginGuardSession)
    let encoded = try JSONEncoder().encode(old)
    #expect(try JSONDecoder().decode(HelperRequest.self, from: encoded).menuExitIntent == .sessionEnded)
    let optedIn = HelperRequest(action: .beginGuardSession, recoverOnMenuExit: true)
    #expect(try JSONDecoder().decode(HelperRequest.self, from: JSONEncoder().encode(optedIn)).menuExitIntent == .emergencyRecovery)
    #expect(HelperRequest(action: .beginGuardSession, recoverOnMenuExit: false).menuExitIntent == .sessionEnded)
    #expect(HelperRequest(action: .status, recoverOnMenuExit: true).menuExitIntent == .sessionEnded)
    #expect(HelperRequest(action: .beginGuardSession).menuExitIntent == .sessionEnded)
}
