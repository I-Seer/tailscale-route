import CryptoKit
import Foundation
import Testing
@testable import TailscaleRouteCore

private func packetFixture(destination: UInt8, port: UInt16, udp: Bool = false) -> [UInt8] {
    var bytes = [UInt8](repeating: 0, count: 54)
    bytes[12] = 8
    bytes[14] = 0x45
    bytes[17] = 40
    bytes[22] = 64
    bytes[23] = udp ? 17 : 6
    bytes[26...29] = [192, 0, 2, 3]
    bytes[30...33] = [203, 0, 113, destination]
    bytes[34] = 0xc3
    bytes[35] = 0x50
    bytes[36] = UInt8(port >> 8)
    bytes[37] = UInt8(truncatingIfNeeded: port)
    if udp { bytes[39] = 20 } else { bytes[46] = 0x50 }
    return bytes
}

private func packetPolicy(phase: GuardPolicy.Phase = .protecting,
                          control: PacketGuardPolicy.Control = .supplementalDeny,
                          interface: String = "en7", end: Double = 105) -> PacketGuardPolicy {
    .init(boot: "fixture-boot", sequence: 7, generation: UUID(), phase: phase, control: control,
          issuedContinuous: 100, validUntilContinuous: end,
          physical: .init(name: interface, index: 7, frame: .ethernet, prefixes: ["192.0.2.0/24"]),
          reconnect: [.init(ip: "203.0.113.10", port: 41641, transport: "udp"),
                      .init(ip: "203.0.113.11", port: 3478, transport: "udp"),
                      .init(ip: "203.0.113.11", port: 443, transport: "tcp")],
          direct: ["203.0.113.9/32"], helperDNS: ["203.0.113.12"])
}

@Test func supplementalPolicyOnlyChecksOutboundPhysicalFrames() throws {
    let engine = try #require(PacketGuardEvaluator(packetPolicy()))
    let frame = packetFixture(destination: 8, port: 443)
    let header = try #require(frame.withUnsafeBytes { PacketGuardParser.parse($0, frame: .ethernet) })
    #expect(engine.decide(header, interface: "en7", index: 7, outbound: true) == .deny)
    #expect(engine.decide(header, interface: "en7", index: 7, outbound: false) == .unknown)
    #expect(engine.decide(header, interface: "en7", index: 8, outbound: true) == .unknown)
    for name in ["utun4", "lo0", "en1"] {
        #expect(engine.decide(header, interface: name, index: 7, outbound: true) == .unknown)
    }
    #expect(PacketGuardEvaluator(packetPolicy(interface: "utun4")) == nil)
    #expect(PacketGuardEvaluator(packetPolicy(phase: .inactive)) == nil)
    #expect(PacketGuardEvaluator(packetPolicy(control: .observe)) == nil)
    #expect(Array(frame.prefix(20)).withUnsafeBytes { PacketGuardParser.parse($0, frame: .ethernet) } == nil)
}

@Test func supplementalPolicyHonorsOnlyActualUDPAndControlEndpoints() throws {
    let engine = try #require(PacketGuardEvaluator(packetPolicy()))
    func decision(_ destination: UInt8, _ port: UInt16, udp: Bool = false) -> PacketGuardDecision {
        let bytes = packetFixture(destination: destination, port: port, udp: udp)
        guard let header = bytes.withUnsafeBytes({ PacketGuardParser.parse($0, frame: .ethernet) }) else { return .unknown }
        return engine.decide(header, interface: "en7", index: 7, outbound: true)
    }
    #expect(decision(9, 443) == .allowNextPolicy)
    #expect(decision(10, 41641, udp: true) == .allowNextPolicy)
    #expect(decision(10, 41642, udp: true) == .deny)
    #expect(decision(10, 41641) == .deny)
    #expect(decision(10, 443) == .deny)
    #expect(decision(11, 3478, udp: true) == .allowNextPolicy)
    #expect(decision(11, 443) == .allowNextPolicy)
    #expect(decision(11, 443, udp: true) == .deny)
    #expect(decision(12, 3478, udp: true) == .deny)
    #expect(decision(12, 41641, udp: true) == .deny)
    #expect(decision(12, 53, udp: true) == .allowNextPolicy)
    #expect(decision(9, 53, udp: true) == .deny)
}

@Test func supplementalPacketMetadataRequiresCurrentBootSequenceAndMonotonicExpiry() {
    let packet = packetPolicy()
    #expect(packet.isCurrent(boot: "fixture-boot", after: 6, now: 100))
    #expect(!packet.isCurrent(boot: "fixture-boot", after: 7, now: 101))
    #expect(!packet.isCurrent(boot: "other-boot", after: 6, now: 101))
    #expect(!packet.isCurrent(boot: nil, after: 6, now: 101))
    #expect(!packet.isCurrent(boot: "fixture-boot", after: 6, now: 99))
    #expect(!packet.isCurrent(boot: "fixture-boot", after: 6, now: 105))
    #expect(!packetPolicy(end: 106).isCurrent(boot: "fixture-boot", after: 6, now: 101))
}

@Test func signedPhysicalPolicyRejectsTamperingAndWallClockExpiry() throws {
    let packet = packetPolicy()
    let now = Date(timeIntervalSince1970: 1_800_000_000)
    let payload = LANPolicyEnvelope.Payload(generation: packet.generation, phase: .protecting,
        mode: .nativePermissions, assurance: .constraintsVerified, issuedAt: now,
        expiresAt: now.addingTimeInterval(10), grants: [], packet: packet)
    let key = P256.Signing.PrivateKey()
    let pub = key.publicKey.rawRepresentation
    let bytes = try JSONEncoder().encode(payload)
    let signature = try key.signature(for: bytes).derRepresentation
    let signed = LANPolicyEnvelope(payload: bytes, signature: signature, publicKey: pub)
    let changed = LANPolicyEnvelope(payload: bytes + Data([32]), signature: signature, publicKey: pub)
    #expect(signed.verified(pinnedKey: pub, now: now)?.packet?.sequence == 7)
    #expect(signed.verified(pinnedKey: Data(), now: now) == nil)
    #expect(signed.verified(pinnedKey: pub, now: now.addingTimeInterval(10)) == nil)
    #expect(changed.verified(pinnedKey: pub, now: now) == nil)
}
