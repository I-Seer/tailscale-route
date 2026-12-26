import Darwin
import Foundation
import RouteSocket
import Testing
@testable import TailscaleRouteCore

@Test func rejectedLoggingRuleAttributeOnly() throws {
    let physical = DenyOnlyPF.Physical(interface:"en7",prefixes:["192.168.10.0/24","fe80::/64"],dhcpServer:"192.168.10.1")
    for tunnel: String? in ["utun2",nil] {
        var base = try DenyOnlyPF.render(physical:[physical],tunnel:tunnel,
            reconnect:[.init("198.51.100.8",41641,.udp),.init("2001:db8::2",443,.tcp)],
            direct:["203.0.113.9"],helperDNS:["8.8.8.8"],domainsPresent:true)
        #expect(base.withRejectedLogging(unit:nil).text == base.text)
        for i in base.tables.indices where base.tables[i].followsDirectIPv4 {
            base.tables[i].members.insert("203.0.113.77")
        }
        let neutral=base.withRejectedLogging(unit:nil)
        let logged=base.withRejectedLogging(unit:15)
        #expect(logged.withRejectedLogging(unit:nil).text == neutral.text)
        #expect(logged.withRejectedLogging(unit:15).text == logged.text)
        #expect(logged.withRejectedLogging(unit:14).withRejectedLogging(unit:nil).text == neutral.text)
        #expect(logged.anchors == neutral.anchors)
        #expect(logged.childNames == neutral.childNames)
        #expect(logged.tables.count == neutral.tables.count)
        for (a,b) in zip(logged.tables,neutral.tables) {
            #expect(a.scope == b.scope && a.name == b.name && a.members == b.members && a.followsDirectIPv4 == b.followsDirectIPv4)
        }
        let original=neutral.scopeRules
        for key in original.keys {
            let old=original[key]!, new=logged.scopeRules[key]!
            #expect(old.count == new.count)
            for (a,b) in zip(old,new) {
                if a.hasPrefix("block drop ") && !a.hasPrefix("block drop in ") {
                    #expect(a != b && b.contains(" log (user, to pflog15) quick "))
                } else { #expect(a == b) }
                #expect(!b.hasPrefix("pass "))
            }
        }
    }
}

private func header(family: UInt8, dir: UInt8=2, action:UInt8=1, uid: UInt32=501, pid:Int32=2345) -> [UInt8] {
    var b=[UInt8](repeating:0,count:64)
    b[0]=61; b[1]=family; b[2]=action; b[60]=dir
    for (i,c) in "en0".utf8.enumerated() { b[4+i]=c }
    withUnsafeBytes(of:uid) { b.replaceSubrange(44..<48,with:$0) }
    withUnsafeBytes(of:pid) { b.replaceSubrange(48..<52,with:$0) }
    return b
}
private func decode(_ bytes:[UInt8]) throws -> [String:Any]? {
    var out=[CChar](repeating:0,count:512)
    let n=bytes.withUnsafeBufferPointer { b in out.withUnsafeMutableBufferPointer { o in
        tr_decode_rejected_metadata(b.baseAddress,b.count,1700000000,100,o.baseAddress,o.count)
    } }
    if n == 0 { return nil }
    let data=Data(out.prefix(Int(n)).map{UInt8(bitPattern:$0)})
    #expect(!String(decoding:data,as:UTF8.self).contains("SECRET"))
    return try #require(JSONSerialization.jsonObject(with:data) as? [String:Any])
}

@Test func rejectedLoggingMetadataOnlyIPv4AndUnknowns() throws {
    var p=[UInt8](repeating:0,count:24); p[0]=0x45; p[2]=0; p[3]=30; p[9]=6
    p.replaceSubrange(16..<20,with:[203,0,113,9])
    p[22]=1; p[23]=187  // remote 443
    let packet=p+Array("SECRET".utf8)
    let decoded=try #require(try decode(header(family:UInt8(AF_INET))+packet))
    #expect(decoded["destination"] as? String == "203.0.113.9")
    #expect(decoded["port"] as? Int == 443)
    #expect(decoded["protocol"] as? Int == 6)
    #expect(decoded["uid"] as? Int == 501 && decoded["pid"] as? Int == 2345)
    #expect(decoded["interface"] as? String == "en0")
    #expect(decoded["direction"] as? String == "out")
    #expect(decoded["verdict"] as? String == "drop")
    #expect(decoded["time_unix"] as? Double == 1700000000.000100)
    #expect(Set(decoded.keys) == ["time_unix","direction","verdict","interface","destination","port","protocol","uid","pid"])
    #expect(try decode(header(family:UInt8(AF_INET),dir:1)+packet) == nil)
    #expect(try decode(header(family:UInt8(AF_INET),action:0)+packet) == nil)
    #expect(try decode(Array(packet.prefix(10))) == nil)
    p[7]=1 // later IPv4 fragment: not a transport header
    // 100000 is the value Darwin really sends for "no PID"; 0 and -1 are defensive.
    for noPID: Int32 in [100_000,100_001,Int32.max,0,-1] {
        let unknown=try #require(try decode(header(family:UInt8(AF_INET),uid:UInt32(UID_MAX),pid:noPID)+p))
        #expect(unknown["port"] is NSNull && unknown["uid"] is NSNull && unknown["pid"] is NSNull)
    }
    let last=try #require(try decode(header(family:UInt8(AF_INET),pid:99_999)+packet))
    #expect(last["pid"] as? Int == 99_999)
}

@Test func rejectedLoggingMetadataIPv6Extension() throws {
    var p=[UInt8](repeating:0,count:52); p[0]=0x60; p[5]=12; p[6]=0
    p[24]=0x20; p[25]=1; p[26]=0x0d; p[27]=0xb8; p[39]=1
    p[40]=17; p[41]=0; p[50]=0; p[51]=53
    let decoded=try #require(try decode(header(family:UInt8(AF_INET6))+p))
    #expect(decoded["destination"] as? String == "2001:db8::1")
    #expect(decoded["protocol"] as? Int == 17 && decoded["port"] as? Int == 53)
    let short=try #require(try decode(header(family:UInt8(AF_INET6))+Array(p.prefix(42))))
    #expect(short["port"] is NSNull)
}

@Test func rejectedLoggingRotationAndNoSymlinkWrites() throws {
    // Pure local temporary directory owned by the test account. Never uses
    // system Helper root, network sockets, PF or libpcap capture.
    let dir=FileManager.default.temporaryDirectory.appendingPathComponent("tr-metadata-test-\(UUID())")
    defer { try? FileManager.default.removeItem(at:dir) }
    let writer=try RejectedMetadataFile(directory:dir,owner:geteuid(),limit:100)
    for i in 0..<20 { try writer.append("{\"fixture\":\(i)}") }
    let a=try Data(contentsOf:writer.current), b=try Data(contentsOf:writer.previous)
    #expect(a.count <= 100 && b.count <= 100)
    #expect(String(decoding:a,as:UTF8.self).contains("19"))
    var st=stat(); #expect(lstat(writer.current.path,&st)==0 && st.st_mode & 0o077 == 0)
    // Pre-existing linked destination must be refused, not followed.
    let other=FileManager.default.temporaryDirectory.appendingPathComponent("tr-metadata-link-\(UUID())")
    defer { try? FileManager.default.removeItem(at:other) }
    try FileManager.default.createDirectory(at:other,withIntermediateDirectories:false,attributes:[.posixPermissions:0o700])
    let target=other.appendingPathComponent("target")
    try "KEEP".write(to:target,atomically:true,encoding:.utf8)
    try FileManager.default.createSymbolicLink(at:other.appendingPathComponent("rejected.jsonl"),withDestinationURL:target)
    #expect(throws: Error.self) { _ = try RejectedMetadataFile(directory:other,owner:geteuid(),limit:100) }
    #expect(try String(contentsOf:target,encoding:.utf8) == "KEEP")
}

@Test func rejectedLoggingHelperRequestsRoundTripAndInactiveRefusal() throws {
    for action:HelperAction in [.enableRejectedConnectionLog,.disableRejectedConnectionLog] {
        let request=HelperRequest(action:action)
        let again=try JSONDecoder().decode(HelperRequest.self,from:JSONEncoder().encode(request))
        #expect(again.action == action)
        #expect(again.configuration == nil)
    }
    let authority=NetworkPolicyAuthority()
    #expect(throws: NetworkPolicyAuthority.Denial.self) {
        try authority.updateRejectedLogging { _ in
            Issue.record("Inactive policy must not invoke a logging transaction")
            throw NetworkPolicyAuthority.Denial.notVerified
        }
    }
}

private final class InterfaceRunner: CommandRunning, @unchecked Sendable {
    var calls: [[String]] = []
    var exitCode: Int32 = 0
    func run(_ executable: String, arguments: [String]) -> CommandResult {
        calls.append([executable]+arguments)
        return CommandResult(executable:executable,arguments:arguments,stdout:"",stderr:"",exitCode:exitCode)
    }
}

@Test func rejectedLoggingRemovesOnlyItsOwnLeftoverInterface() throws {
    let url=FileManager.default.temporaryDirectory.appendingPathComponent("tr-pflog-\(UUID()).json")
    defer { try? FileManager.default.removeItem(at:url) }
    let exists={ FileManager.default.fileExists(atPath:url.path) }
    let runner=InterfaceRunner()
    var store=RejectedLogInterface(url:url,owner:geteuid(),currentIndex:{ $0 == "pflog15" ? 42 : 0 })
    store.removeLeftover(runner:runner)
    #expect(runner.calls.isEmpty)

    // A failed removal keeps the record; the next attempt completes it.
    try store.save(.init(name:"pflog15",index:42))
    runner.exitCode=1; store.removeLeftover(runner:runner)
    #expect(exists())
    runner.exitCode=0; store.removeLeftover(runner:runner)
    #expect(runner.calls == Array(repeating:["/sbin/ifconfig","pflog15","destroy"],count:2))
    #expect(!exists())

    // Same name with another index belongs to somebody else.
    runner.calls=[]
    try store.save(.init(name:"pflog15",index:41)); store.removeLeftover(runner:runner)
    #expect(runner.calls.isEmpty && !exists())
    // Never act on a foreign name, unit 0 or a record owned by another user.
    store.currentIndex={ _ in 42 }
    for name in ["en0","pflog0","pflog16","pflog15 x"] {
        try store.save(.init(name:name,index:42)); store.removeLeftover(runner:runner)
    }
    try store.save(.init(name:"pflog15",index:42))
    RejectedLogInterface(url:url,owner:geteuid()+1,currentIndex:{ _ in 42 }).removeLeftover(runner:runner)
    #expect(runner.calls.isEmpty)
}
