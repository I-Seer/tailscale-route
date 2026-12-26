import Darwin
import Foundation

/// The root service signs a short-lived snapshot of its verified physical
/// egress policy. No node health, provider recovery state or traffic content
/// is part of the signed packet rules.
public struct PacketGuardPolicy: Codable, Sendable {
    public enum Control: String, Codable, Sendable { case observe, supplementalDeny }
    public enum Frame: String, Codable, Sendable { case ethernet }
    public struct Binding: Codable, Sendable, Equatable {
        public let name: String
        public let index: UInt32
        public let frame: Frame
        public let prefixes: [String]
        public let dhcpServer: String?
        public init(name: String, index: UInt32, frame: Frame, prefixes: [String], dhcpServer: String? = nil) {
            self.name = name
            self.index = index
            self.frame = frame
            self.prefixes = prefixes
            self.dhcpServer = dhcpServer
        }
    }
    public struct Endpoint: Codable, Sendable {
        public let ip: String
        public let port: UInt16
        public let transport: String
        public init(ip: String, port: UInt16, transport: String) {
            self.ip = ip
            self.port = port
            self.transport = transport
        }
    }

    public let boot: String
    public let sequence: UInt64
    public let generation: UUID
    public let phase: GuardPolicy.Phase
    public let control: Control
    public let issuedContinuous: Double
    public let validUntilContinuous: Double
    public let physical: Binding?
    public let reconnect: [Endpoint]
    public let direct: [String]
    public let helperDNS: [String]

    private static let continuousScale:Double={
        var t=mach_timebase_info_data_t();guard mach_timebase_info(&t)==KERN_SUCCESS,t.denom != 0 else{return .infinity}
        return Double(t.numer)/Double(t.denom)/1_000_000_000
    }()
    public static func continuousSeconds()->Double {Double(mach_continuous_time())*continuousScale}
    public static func bootIdentity() -> String? {
        var length=0
        guard sysctlbyname("kern.bootsessionuuid",nil,&length,nil,0)==0,(1...128).contains(length) else { return nil }
        var data=[CChar](repeating:0,count:length)
        guard sysctlbyname("kern.bootsessionuuid",&data,&length,nil,0)==0 else { return nil }
        return UUID(uuidString:String(decoding:data.prefix{ $0 != 0 }.map{UInt8(bitPattern:$0)},as:UTF8.self))?.uuidString
    }
    /// Called only after verifying the envelope signature, wall-clock
    /// lifetime, policy generation and the service's PF readback.
    public func isCurrent(boot actual: String?, after lastSequence: UInt64, now: Double) -> Bool {
        guard let actual, !actual.isEmpty, actual == boot, sequence > lastSequence,
              now.isFinite, issuedContinuous.isFinite, validUntilContinuous.isFinite,
              issuedContinuous >= 0, issuedContinuous <= now, now < validUntilContinuous,
              validUntilContinuous - issuedContinuous <= 5 else { return false }
        return true
    }
}

/// Bounded Ethernet header parser. No application payload is copied.
public enum PacketGuardParser {
    public enum Kind: Sendable { case ip, arp }
    public struct Header: Sendable {
        public let kind:Kind, source:[UInt8],destination:[UInt8]
        public let proto:UInt8, sourcePort:UInt16?,destinationPort:UInt16?,icmpType:UInt8?,hop:UInt8?
        public let fragmented:Bool
    }
    public static func parse(_ b:UnsafeRawBufferPointer,frame:PacketGuardPolicy.Frame)->Header? {
        let n=b.count
        func u16(_ i:Int)->UInt16? { guard i>=0,i+1<n else{return nil};return UInt16(b[i])<<8|UInt16(b[i+1]) }
        func bytes(_ i:Int,_ c:Int)->[UInt8]? { guard i>=0,c>=0,i<=n,c<=n-i else{return nil};return Array(b[i..<i+c]) }
        var o=0, version:UInt8=0
        switch frame {
        case .ethernet:
            guard n>=14,var type=u16(12) else{return nil};o=14
            var vlan=0
            while type==0x8100 || type==0x88a8 { guard vlan<2,let inner=u16(o+2) else{return nil};vlan+=1;o+=4;type=inner }
            if type==0x0806 { // Ethernet/IPv4 ARP, fixed layout; not arbitrary layer-2 traffic
                guard n-o>=28,u16(o)==1,u16(o+2)==0x0800,b[o+4]==6,b[o+5]==4,let op=u16(o+6),op==1 || op==2,
                      let src=bytes(o+14,4),let dst=bytes(o+24,4) else{return nil}
                return .init(kind:.arp,source:src,destination:dst,proto:0,sourcePort:nil,destinationPort:nil,icmpType:nil,hop:nil,fragmented:false)
            }
            guard type==0x0800 || type==0x86dd else{return nil};version=type==0x0800 ? 4:6
        }
        guard n>o,b[o]>>4==version else{return nil}
        var src:[UInt8],dst:[UInt8],proto:UInt8,hop:UInt8,end:Int,offset:Int,fragmented=false
        if version==4 {
            guard n-o>=20,let length=u16(o+2),let frag=u16(o+6),let s=bytes(o+12,4),let d=bytes(o+16,4) else{return nil}
            let ihl=Int(b[o]&15)*4;guard ihl>=20,Int(length)>=ihl,Int(length)<=n-o else{return nil}
            src=s;dst=d;proto=b[o+9];hop=b[o+8];end=o+Int(length);offset=o+ihl;fragmented=frag&0x3fff != 0
        } else if version==6 {
            guard n-o>=40,let length=u16(o+4),length>0,Int(length)<=n-o-40,let s=bytes(o+8,16),let d=bytes(o+24,16) else{return nil}
            src=s;dst=d;proto=b[o+6];hop=b[o+7];end=o+40+Int(length);offset=o+40
            var extensions=0
            while [UInt8(0),43,44,51,60].contains(proto) {
                guard extensions<8,offset+2<=end else{return nil};extensions+=1
                let next=b[offset];let size:Int
                if proto==44 { size=8;fragmented=true }
                else if proto==51 { size=(Int(b[offset+1])+2)*4 }
                else { size=(Int(b[offset+1])+1)*8 }
                guard size>=8,size<=end-offset else{return nil};offset+=size;proto=next
                if fragmented { break }
            }
        } else {return nil}
        var sp:UInt16?,dp:UInt16?,icmp:UInt8?
        if !fragmented && (proto==6 || proto==17) {
            let minHeader=proto==6 ? 20:8
            guard end-offset>=minHeader,let s=u16(offset),let d=u16(offset+2) else{return nil};sp=s;dp=d
            if proto==6 { let h=Int(b[offset+12]>>4)*4;guard h>=20,h<=end-offset else{return nil} }
            else { guard let l=u16(offset+4),l>=8,Int(l)<=end-offset else{return nil} }
        } else if !fragmented && (proto==1 || proto==58) { guard end-offset>=4 else{return nil};icmp=b[offset] }
        return .init(kind:.ip,source:src,destination:dst,proto:proto,sourcePort:sp,destinationPort:dp,icmpType:icmp,hop:hop,fragmented:fragmented)
    }
}

public enum PacketGuardDecision: String, Sendable { case allowNextPolicy, deny, unknown }

/// No per-flow grants. Only the selected physical Ethernet or Wi-Fi link's
/// outbound packets are eligible for this additional denial.
public struct PacketGuardEvaluator: Sendable {
    private struct Range: Sendable {
        let base: LANAddress
        let length: Int
        func contains(_ a: LANAddress) -> Bool { a.belongs(to: base, prefix: length) }
    }

    private struct Endpoint: Sendable {
        let address: LANAddress
        let port: UInt16
        let proto: UInt8
    }

    public let policy: PacketGuardPolicy
    private let link: PacketGuardPolicy.Binding
    private let physical: [Range]
    private let direct: [Range]
    private let reconnect: [Endpoint]
    private let dns: [LANAddress]

    public init?(_ p: PacketGuardPolicy) {
        func ranges(_ strings: [String]) -> [Range]? {
            var result: [Range] = []
            for string in strings {
                let parts = string.split(separator: "/", omittingEmptySubsequences: false)
                guard (1...2).contains(parts.count), let addr = LANAddress(String(parts[0])),
                      let bits = parts.count == 2 ? Int(parts[1]) : addr.bytes.count * 8,
                      (1...addr.bytes.count * 8).contains(bits) else { return nil }
                result.append(.init(base: addr, length: bits))
            }
            return result
        }
        guard p.phase == .protecting, p.control == .supplementalDeny,
              let link = p.physical, link.frame == .ethernet, link.index > 0,
              link.name.hasPrefix("en"), (3...15).contains(link.name.utf8.count),
              link.name.dropFirst(2).allSatisfy({ $0.isASCII && $0.isNumber }),
              (1...128).contains(link.prefixes.count), p.direct.count <= 16384,
              (1...4096).contains(p.reconnect.count), p.helperDNS.count <= 128,
              let physical = ranges(link.prefixes), let direct = ranges(p.direct) else { return nil }
        var endpoints: [Endpoint] = []
        for e in p.reconnect {
            guard let ip = LANAddress(e.ip), ![0, 53, 853].contains(e.port),
                  ["tcp", "udp"].contains(e.transport) else { return nil }
            endpoints.append(.init(address: ip, port: e.port, proto: e.transport == "tcp" ? 6 : 17))
        }
        let dns = p.helperDNS.compactMap(LANAddress.init)
        guard dns.count == p.helperDNS.count else { return nil }
        self.policy = p
        self.link = link
        self.physical = physical
        self.direct = direct
        self.reconnect = endpoints
        self.dns = dns
    }

    public func decide(_ h: PacketGuardParser.Header, interface name: String, index: UInt32,
                       outbound: Bool) -> PacketGuardDecision {
        guard outbound, name == link.name, index == link.index, h.kind == .ip,
              !h.fragmented, h.proto == 6 || h.proto == 17,
              let source = LANAddress(rawBytes: h.source), !source.loopback,
              let peer = LANAddress(rawBytes: h.destination), !peer.loopback,
              let local = h.sourcePort, local > 0, let port = h.destinationPort, port > 0 else { return .unknown }
        if h.proto == 17 && ((local == 68 && port == 67) || (local == 546 && port == 547)) { return .unknown }
        // PF independently checks the UID for these configured DNS servers.
        if port == 53 || port == 853 { return port == 53 && dns.contains(peer) ? .allowNextPolicy : .deny }
        if reconnect.contains(where: { $0.address == peer && $0.proto == h.proto && $0.port == port }) {
            return .allowNextPolicy
        }
        if peer.localSpecial || physical.contains(where: { $0.contains(peer) }) ||
            direct.contains(where: { $0.contains(peer) }) { return .allowNextPolicy }
        return .deny
    }
}
