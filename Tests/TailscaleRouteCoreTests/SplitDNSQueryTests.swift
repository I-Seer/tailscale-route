import Foundation
import Testing
@testable import TailscaleRouteCore

private let splitQuestion: [UInt8] = [
    0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0,
    4, 115, 105, 116, 101, 7, 101, 120, 97, 109, 112, 108, 101, 0, 0, 1, 0, 1
]

private func splitName(_ name: String) -> [UInt8] {
    var encoded: [UInt8] = []
    for label in name.split(separator: ".") {
        encoded.append(UInt8(label.utf8.count))
        encoded.append(contentsOf: label.utf8)
    }
    return encoded + [0]
}

private func splitRecord(_ type: UInt8, _ bytes: [UInt8], owner: [UInt8] = [0xc0, 12]) -> [UInt8] {
    owner + [0, type, 0, 1, 0, 0, 0, 60, 0, UInt8(bytes.count)] + bytes
}

private func splitResponse(_ records: [[UInt8]], question: [UInt8] = splitQuestion, code: UInt8 = 0) -> [UInt8] {
    var bytes = question
    bytes[2] = 0x81
    bytes[3] = 0x80 | code
    bytes[7] = UInt8(records.count)
    for record in records { bytes += record }
    return bytes
}

@Test func splitDNSOnlyPermitsConfiguredNamesTypesAndResolvers() {
    let settings = TailscaleRouteConfiguration(domainNames: ["site.example", "*.all.example", "*.tailscale.com",
        "*.bad..example", "*.invalid.example..", "192.0.2.3", "*.ts.net"], enabled: true,
        dnsServers: ["192.0.2.53", "bad", "192.0.2.77", "192.0.2", "192.000.2.33"])
    func permits(_ host: String, type: UInt16 = 1, server: String = "192.0.2.53") -> Bool {
        SplitDNSQuery.allowed(host: host, type: type, server: server, config: settings)
    }
    for name in ["site.example", "WWW.SITE.EXAMPLE.", "all.example", "one.two.all.example"] {
        #expect(permits(name))
        #expect(permits(name, type: 28, server: "192.0.2.77"))
    }
    for name in ["cdn.site.example", "notall.example", "all.example.invalid", "file.invalid.example",
                 "controlplane.tailscale.com", "host.ts.net", "192.0.2.3", "_svc.all.example"] {
        #expect(!permits(name))
    }
    for server in ["192.0.2.99", "bad", "192.0.2", "192.000.2.33", "192.0.2.53\0", "::1"] {
        #expect(!permits("site.example", server: server))
    }
    var off = settings
    off.enabled = false
    #expect(!SplitDNSQuery.allowed(host: "site.example", type: 1, server: "192.0.2.53", config: off))
    for type: UInt16 in [2, 5, 16, 64, 65, 255] {
        #expect(!permits("site.example", type: type))
        #expect(SplitDNSQuery.request(host: "site.example", type: type, id: 42) == nil)
    }
}

@Test func splitDNSBuildsOneCanonicalQuestionAndRejectsAddressLiteralsAndMalformedLabels() {
    #expect(SplitDNSQuery.request(host: "Site.EXAMPLE.", type: 1, id: 0x1234) == splitQuestion)
    let long = String(repeating: "a", count: 63)
    for host in ["", ".", "localhost", "0x7f.0x01", "127.1", "2001:db8::1", "example.com\0.bad",
                 "-a.example", "a-.example", "site..example", "site.example..", "site.example ", "K.example",
                 "*.example", "tailscale.com", "a.ts.net", long + "x.example", [long,long,long,long].joined(separator: ".")] {
        #expect(SplitDNSQuery.request(host: host, type: 1, id: 1) == nil)
    }
    let longest = [long,long,long,String(long.prefix(61))].joined(separator: ".")
    #expect(SplitDNSQuery.request(host: longest, type: 28, id: 65535)?.count == 271)
}

@Test func splitDNSLocalQueryAcceptsOnlyOneINQuestionAndWellFormedOPT() throws {
    var query = splitQuestion
    query[3] = 0x30
    query[11] = 1
    query += [0, 0, 41, 4, 208, 0, 0, 128, 0, 0, 7, 0, 12, 0, 3, 0, 0, 0]
    let question = try #require(SplitDNSQuery.relayQuestion(query))
    #expect(question.name == "site.example" && question.type == 1 && question.end == splitQuestion.count)
    #expect(SplitDNSQuery.request(host: question.name, type: question.type, id: 0x1234) == splitQuestion)
    for type: UInt8 in [1, 28, 64, 65] {
        var local = splitQuestion
        local[local.count - 3] = type
        #expect(SplitDNSQuery.relayQuestion(local)?.type == UInt16(type))
    }
    let end = splitQuestion.count
    let edits: [(Int, UInt8)] = [(2, 0x81), (2, 0x09), (2, 3), (3, 0x80), (3, 1), (5, 2), (7, 1), (9, 1),
        (11, 2), (12, 0xc0), (13, 46), (13, 95), (end-3, 16), (end-1, 3), (end, 1), (end+2, 1),
        (end+5, 1), (end+6, 1), (end+8, 1), (end+10, 9), (end+14, 6)]
    for (index, value) in edits {
        var bad = query
        bad[index] = value
        #expect(SplitDNSQuery.relayQuestion(bad) == nil)
    }
    #expect(SplitDNSQuery.relayQuestion(query + [0]) == nil)
    #expect(SplitDNSQuery.relayQuestion(splitQuestion + splitQuestion) == nil)
    for n in 0..<query.count { #expect(SplitDNSQuery.relayQuestion(Array(query.prefix(n))) == nil) }
}

@Test func splitDNSFollowsOnlyReachableCompressedCNAMEAndIgnoresAdditionalGlue() {
    let target = splitName("edge.cdn.example")
    let alias = splitRecord(5, target)
    let pointer: [UInt8] = [0xc0, UInt8(splitQuestion.count + 12)]
    let selected = splitRecord(1, [203,0,113,7], owner: pointer)
    let other = splitRecord(1, [203,0,113,50], owner: splitName("unrelated.example"))
    var answer = splitResponse([alias, selected, selected, other])
    answer[11] = 1
    answer += splitRecord(1, [203,0,113,99], owner: pointer)
    #expect(SplitDNSQuery.addresses(answer, for: splitQuestion) == ["203.0.113.7"])
    #expect(SplitDNSQuery.addresses(splitResponse([other]), for: splitQuestion) == nil)
    let loop = splitRecord(5, [0xc0, 12], owner: pointer)
    let forged = splitRecord(1, [203,0,113,22], owner: [0xc0, 0])
    for records in [[alias, loop], [alias, splitRecord(1, [203,0,113,1])],
                    [alias, splitRecord(5, splitName("conflict.example"))], [forged],
                    [splitRecord(5, splitName("login.tailscale.com"))], [splitRecord(5, target + [0])]] {
        #expect(SplitDNSQuery.addresses(splitResponse(records), for: splitQuestion) == nil)
    }
}

@Test func splitDNSIPv6AndNegativeResponsesAreDistinctFromFailures() throws {
    let query = try #require(SplitDNSQuery.request(host: "site.example", type: 28, id: 0x1234))
    let ip: [UInt8] = [32,1,13,184,0,0,0,0,0,0,0,0,0,0,0,2]
    let response = splitResponse([splitRecord(28, ip)], question: query)
    #expect(SplitDNSQuery.addresses(response, for: query) == ["2001:db8::2"])
    #expect(SplitDNSQuery.addresses(response, for: splitQuestion) == nil)
    for code: UInt8 in [0, 3] {
        let empty = splitResponse([], question: query, code: code)
        #expect(SplitDNSQuery.addresses(empty, for: query) == [])
    }
    let bad = splitResponse([splitRecord(28, Array(ip.dropLast()))], question: query)
    #expect(SplitDNSQuery.addresses(bad, for: query) == nil)
    let edits: [(Int, UInt8)] = [(0, 7), (2, 1), (2, 0x83), (2, 0x89), (3, 0x82), (3, 0x85),
                                 (3, 0x83), (5, 2), (7, 2), (9, 1), (13, 120), (query.count - 1, 2)]
    for (index, value) in edits {
        var malformed = response
        malformed[index] = value
        #expect(SplitDNSQuery.addresses(malformed, for: query) == nil)
    }
    for n in 0..<response.count {
        #expect(SplitDNSQuery.addresses(Array(response.prefix(n)), for: query) == nil)
    }
    #expect(SplitDNSQuery.addresses(response + [0], for: query) == nil)
}

@Test func upstreamTCPRequiresMatchingTruncatedResponse() {
    var response = splitResponse([])
    #expect(!SplitDNSQuery.requiresTCP(response, for: splitQuestion))
    response[2] |= 2
    #expect(SplitDNSQuery.requiresTCP(response, for: splitQuestion))
    for (offset, value) in [(0, 1), (2, 3), (2, 0x8b), (3, 0x82), (5, 2), (13, 97), (response.count - 3, 28)] {
        var bad = response
        bad[offset] = UInt8(value)
        #expect(!SplitDNSQuery.requiresTCP(bad, for: splitQuestion))
    }
    for n in 0..<response.count {
        #expect(!SplitDNSQuery.requiresTCP(Array(response.prefix(n)), for: splitQuestion))
    }
}
