import Foundation
import Testing
@testable import TailscaleRouteCore

@Test func lanRulesDoNotMistakePrivateSourceForPrivatePeer() throws {
    let prefix = try #require(LANPolicy.Prefix(address: "192.168.1.6", length: 24))
    let grant = LANPolicy.localSendRules(localPort: 53317, verifiedPeerPorts: [53317, 54221])
    var f = LANPolicy.Flow(path: .physical, local: LANAddress("192.168.1.6"), remote: LANAddress("192.0.2.65"),
                           localPort: 50000, remotePort: 443, outbound: true, transport: .tcp, identity: nil)
    #expect(LANPolicy.decide(f, phase: .protecting, physicalSubnets: [prefix], grants: grant) == .deferToExistingPolicy)
    f.remote = LANAddress("::ffff:192.168.1.70"); f.remotePort = 54221
    #expect(LANPolicy.decide(f, phase: .protecting, physicalSubnets: [prefix], grants: grant) == .insufficientEvidence)
    f.identity = .init(team: "wrong-team", signingID: LANPolicy.localSend.signingID)
    #expect(LANPolicy.decide(f, phase: .protecting, physicalSubnets: [prefix], grants: grant) == .deny)
    f.identity = LANPolicy.localSend
    #expect(LANPolicy.decide(f, phase: .protecting, physicalSubnets: [prefix], grants: grant) == .allowLocal)
    f.path = .loopback; f.local = LANAddress("::1"); f.remote = LANAddress("::1"); f.remotePort = 8765
    #expect(LANPolicy.decide(f, phase: .protecting, physicalSubnets: [], grants: []) == .allowLocal)
}
