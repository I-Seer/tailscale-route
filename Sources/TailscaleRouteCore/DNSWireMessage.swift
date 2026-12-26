import Foundation

/// Minimal DNS wire-format helpers for the whole-domain relay. Only what the
/// relay needs: read the first question, collect A records from the answer
/// section (the whole CNAME chain the upstream returned) and build empty or
/// SERVFAIL replies. Anything malformed yields `nil` / an empty list so the
/// relay never crashes on hostile or truncated packets.
public enum DNSWireMessage {
    public static let typeA: UInt16 = 1
    public static let typeAAAA: UInt16 = 28
    public static let typeSVCB: UInt16 = 64
    public static let typeHTTPS: UInt16 = 65
    static let headerLength = 12

    public struct Question: Equatable, Sendable {
        public let name: String
        public let type: UInt16
        /// Index just past the question (QNAME + QTYPE + QCLASS).
        public let end: Int
    }

    public struct AddressAnswer: Equatable, Sendable {
        public let address: String
        public let ttl: UInt32
    }

    public static func id(_ message: [UInt8]) -> UInt16? {
        guard message.count >= headerLength else { return nil }
        return UInt16(message[0]) << 8 | UInt16(message[1])
    }

    public static func isResponse(_ message: [UInt8]) -> Bool {
        message.count >= headerLength && message[2] & 0x80 != 0
    }

    public static func isTruncated(_ message: [UInt8]) -> Bool {
        message.count >= headerLength && message[2] & 0x02 != 0
    }

    public static func firstQuestion(_ message: [UInt8]) -> Question? {
        guard message.count >= headerLength, read16(message, 4) ?? 0 >= 1 else { return nil }
        guard let (name, afterName) = readName(message, headerLength),
              let type = read16(message, afterName),
              afterName + 4 <= message.count
        else { return nil }
        return Question(name: name, type: type, end: afterName + 4)
    }

    /// Every A record in the answer section, in order. CNAME records are
    /// skipped; their targets' A records are part of the same answer section.
    public static func ipv4Answers(_ message: [UInt8]) -> [AddressAnswer] {
        guard message.count >= headerLength,
              let questionCount = read16(message, 4),
              let answerCount = read16(message, 6)
        else { return [] }
        var index = headerLength
        for _ in 0..<questionCount {
            guard let afterName = skipName(message, index), afterName + 4 <= message.count else { return [] }
            index = afterName + 4
        }
        guard questionCount == 1, let question = firstQuestion(message),
              question.type == typeA, read16(message, question.end - 2) == 1,
              isResponse(message), !isTruncated(message), message[3] & 0x0f == 0
        else { return [] }
        var byOwner: [String: [AddressAnswer]] = [:]
        var alias: [String: String] = [:]
        for _ in 0..<answerCount {
            guard let (owner, afterName) = readName(message, index),
                  let type = read16(message, afterName), let rrClass = read16(message, afterName + 2),
                  let ttlHigh = read16(message, afterName + 4), let ttlLow = read16(message, afterName + 6),
                  let length = read16(message, afterName + 8) else { return [] }
            let dataStart = afterName + 10
            let dataEnd = dataStart + Int(length)
            guard dataEnd <= message.count else { return [] }
            if rrClass == 1, type == typeA, length == 4 {
                let address = message[dataStart..<dataEnd].map(String.init).joined(separator: ".")
                byOwner[owner, default: []].append(AddressAnswer(address: address, ttl: UInt32(ttlHigh) << 16 | UInt32(ttlLow)))
            } else if rrClass == 1, type == 5 {
                guard let (target, end) = readName(message, dataStart), end == dataEnd,
                      alias[owner] == nil || alias[owner] == target else { return [] }
                alias[owner] = target
            }
            index = dataEnd
        }
        var owner = question.name
        var seen: Set<String> = []
        while let next = alias[owner] {
            guard seen.count < 16, seen.insert(owner).inserted, byOwner[owner] == nil else { return [] }
            owner = next
        }
        return byOwner[owner] ?? []
    }

    /// A NOERROR reply with the original question and no records. Used for
    /// AAAA/HTTPS/SVCB lookups so clients fall back to IPv4 A records, which
    /// are the only answers the relay routes directly.
    public static func emptyAnswer(forQuery query: [UInt8]) -> [UInt8]? {
        reply(forQuery: query, rcode: 0)
    }

    public static func serverFailure(forQuery query: [UInt8]) -> [UInt8]? {
        reply(forQuery: query, rcode: 2)
    }

    private static func reply(forQuery query: [UInt8], rcode: UInt8) -> [UInt8]? {
        guard !isResponse(query), let question = firstQuestion(query) else { return nil }
        var reply = Array(query[0..<2])
        // QR=1, keep OPCODE and RD; AA/TC cleared. RA=1, Z=0, RCODE.
        reply.append(0x80 | (query[2] & 0x79))
        reply.append(0x80 | (rcode & 0x0F))
        reply.append(contentsOf: [0, 1, 0, 0, 0, 0, 0, 0])
        reply.append(contentsOf: query[headerLength..<question.end])
        return reply
    }

    static func read16(_ message: [UInt8], _ index: Int) -> UInt16? {
        guard index >= 0, index + 2 <= message.count else { return nil }
        return UInt16(message[index]) << 8 | UInt16(message[index + 1])
    }

    /// Index just past a (possibly compressed) name.
    static func skipName(_ message: [UInt8], _ start: Int) -> Int? {
        var index = start
        var labels = 0
        while index < message.count {
            let length = message[index]
            if length == 0 { return index + 1 }
            if length & 0xC0 == 0xC0 { return index + 2 <= message.count ? index + 2 : nil }
            guard length & 0xC0 == 0 else { return nil }
            index += 1 + Int(length)
            labels += 1
            if labels > 127 { return nil }
        }
        return nil
    }

    /// Decodes a name following compression pointers. Returns the lowercased
    /// dotted name and the index just past the name at `start`.
    static func readName(_ message: [UInt8], _ start: Int) -> (String, Int)? {
        var labels: [String] = []
        var index = start
        var end: Int?
        var jumps = 0
        while index < message.count {
            let length = message[index]
            if length == 0 {
                return (labels.joined(separator: ".").lowercased(), end ?? index + 1)
            }
            if length & 0xC0 == 0xC0 {
                guard index + 1 < message.count, jumps < 16 else { return nil }
                if end == nil { end = index + 2 }
                index = Int(length & 0x3F) << 8 | Int(message[index + 1])
                jumps += 1
                continue
            }
            guard length & 0xC0 == 0, index + 1 + Int(length) <= message.count else { return nil }
            let bytes = message[(index + 1)..<(index + 1 + Int(length))]
            guard bytes.allSatisfy({ b in (65...90).contains(b) || (97...122).contains(b) || (48...57).contains(b) || b == 45 || b == 95 }) else { return nil }
            labels.append(String(decoding: bytes, as: UTF8.self))
            index += 1 + Int(length)
            if labels.count > 127 { return nil }
        }
        return nil
    }
}
