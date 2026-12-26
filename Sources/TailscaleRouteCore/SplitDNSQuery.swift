import Darwin
import Foundation

/// Shared by the local relay and its unprivileged upstream client.
/// Authorization belongs to the question. A CNAME in a reply does not
/// authorize a second lookup, nor any other host in the alias's zone.
public enum SplitDNSQuery {
    private static func hostName(_ input: String) -> String? {
        guard input.utf8.count <= 254, input.utf8.allSatisfy({ $0 < 128 }) else { return nil }
        let host = (input.hasSuffix(".") ? String(input.dropLast()) : input).lowercased()
        let labels = host.split(separator: ".", omittingEmptySubsequences: false)
        guard host.utf8.count <= 253, labels.count >= 2,
              labels.allSatisfy({ label in
                  (1...63).contains(label.utf8.count) && label.first != "-" && label.last != "-" &&
                      label.allSatisfy { $0.isLetter || $0.isNumber || $0 == "-" }
              }),
              labels.last?.contains(where: \.isLetter) == true,
              !HostsPinManager.isTailscaleOwnedDomain(host) else { return nil }
        // Also reject noncanonical numeric forms accepted by BSD resolvers.
        var literal = in_addr()
        guard host.withCString({ inet_aton($0, &literal) }) == 0 else { return nil }
        return host
    }

    private static func addressType(_ type: UInt16) -> Bool {
        type == DNSWireMessage.typeA || type == DNSWireMessage.typeAAAA
    }

    public static func allowed(host: String, type: UInt16, server: String,
                               config: TailscaleRouteConfiguration) -> Bool {
        guard config.enabled, addressType(type), let host = hostName(host),
              server.utf8.count <= 15, let ip = IPv4CIDR.parseAddress(server),
              IPv4CIDR.string(from: ip) == server, (1...223).contains(ip >> 24),
              config.effectiveDNSServers.contains(server) else { return false }
        return config.domainNames.contains { entry in
            let raw = entry.trimmingCharacters(in: .whitespacesAndNewlines)
            guard raw.utf8.allSatisfy({ $0 < 128 }), !raw.hasSuffix(".."),
                  let root = hostName(WholeDomainRule.rootDomain(of: raw)) else { return false }
            return host == root || host == "www." + root ||
                (WholeDomainRule.isWildcard(raw) && host.hasSuffix("." + root))
        }
    }

    /// Fresh recursive IN question. Never echo a client's options, flags,
    /// additional sections or arbitrary trailing bytes to a remote resolver.
    public static func request(host: String, type: UInt16, id: UInt16) -> [UInt8]? {
        guard addressType(type), let name = hostName(host) else { return nil }
        var bytes: [UInt8] = [UInt8(id >> 8), UInt8(truncatingIfNeeded: id), 1, 0, 0, 1, 0, 0, 0, 0, 0, 0]
        for label in name.split(separator: ".") {
            bytes.append(UInt8(label.utf8.count))
            bytes.append(contentsOf: label.utf8)
        }
        bytes.append(contentsOf: [0, 0, UInt8(type), 0, 1])
        return bytes
    }

    private static func question(_ bytes: [UInt8]) -> DNSWireMessage.Question? {
        guard DNSWireMessage.read16(bytes, 4) == 1,
              let q = DNSWireMessage.firstQuestion(bytes), hostName(q.name) == q.name,
              DNSWireMessage.read16(bytes, q.end - 2) == 1 else { return nil }
        // The first question cannot refer to a previous DNS name. Reject
        // compressed labels, including pointers into the fixed header.
        var offset = DNSWireMessage.headerLength
        for label in q.name.split(separator: ".") {
            guard offset < q.end - 4, bytes[offset] == label.utf8.count else { return nil }
            offset += 1 + label.utf8.count
        }
        guard offset + 5 == q.end, bytes[offset] == 0 else { return nil }
        return q
    }

    /// Accept one root-owned EDNS(0) pseudo-record with a well-framed TLV
    /// list. The DO bit is allowed. Option values are not copied or forwarded.
    private static func optEnd(_ bytes: [UInt8], at offset: Int) -> Int? {
        guard offset + 11 <= bytes.count, bytes[offset] == 0,
              DNSWireMessage.read16(bytes, offset + 1) == 41,
              bytes[offset + 5] == 0, bytes[offset + 6] == 0,
              bytes[offset + 7] & 0x7f == 0, bytes[offset + 8] == 0,
              let length = DNSWireMessage.read16(bytes, offset + 9) else { return nil }
        var cursor = offset + 11
        let end = cursor + Int(length)
        guard end <= bytes.count else { return nil }
        while cursor < end {
            guard cursor + 4 <= end, let size = DNSWireMessage.read16(bytes, cursor + 2) else { return nil }
            cursor += 4 + Int(size)
        }
        return cursor == end ? cursor : nil
    }

    /// SVCB and HTTPS are admitted for local empty responses only.
    public static func relayQuestion(_ data: [UInt8]) -> DNSWireMessage.Question? {
        guard (DNSWireMessage.headerLength...4096).contains(data.count),
              data[2] & 0xfe == 0, data[3] & 0xcf == 0, // RD, AD and CD only
              DNSWireMessage.read16(data, 6) == 0, DNSWireMessage.read16(data, 8) == 0,
              let additional = DNSWireMessage.read16(data, 10), additional <= 1,
              let q = question(data),
              addressType(q.type) || q.type == DNSWireMessage.typeSVCB || q.type == DNSWireMessage.typeHTTPS
        else { return nil }
        if additional == 0 { return q.end == data.count ? q : nil }
        return optEnd(data, at: q.end) == data.count ? q : nil
    }

    /// Compression pointers may reference only previously parsed label
    /// boundaries, never header fields, address bytes, or future records.
    private struct Reader {
        let bytes: [UInt8]
        var offset = DNSWireMessage.headerLength
        var boundaries = Set<Int>()

        mutating func name() -> String? {
            let start = offset
            while offset < bytes.count {
                let size = Int(bytes[offset])
                if size & 0xc0 == 0xc0 {
                    guard offset + 1 < bytes.count else { return nil }
                    let target = ((size & 0x3f) << 8) | Int(bytes[offset + 1])
                    guard target < start, boundaries.contains(target) else { return nil }
                    boundaries.insert(offset)
                    offset += 2
                    break
                }
                guard size <= 63, offset + size < bytes.count, offset - start <= 254 else { return nil }
                boundaries.insert(offset)
                offset += size + 1
                if size == 0 { break }
            }
            guard let (result, end) = DNSWireMessage.readName(bytes, start),
                  end == offset, result.utf8.count <= 253 else { return nil }
            return result
        }

        mutating func address(_ type: UInt16, length: Int) -> String? {
            guard length == (type == DNSWireMessage.typeA ? 4 : 16) else { return nil }
            var text = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
            let family = type == DNSWireMessage.typeA ? AF_INET : AF_INET6
            let converted = bytes.withUnsafeBytes { buffer in
                inet_ntop(family, buffer.baseAddress?.advanced(by: offset), &text, socklen_t(text.count)) != nil
            }
            guard converted else { return nil }
            offset += length
            return String(decoding: text.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self)
        }
    }

    static func requiresTCP(_ response: [UInt8], for query: [UInt8]) -> Bool {
        guard let q = relayQuestion(query), addressType(q.type), DNSWireMessage.isResponse(response),
              DNSWireMessage.isTruncated(response), response[2] & 0x78 == 0, response[3] & 0x4f == 0,
              DNSWireMessage.id(response) == DNSWireMessage.id(query) else { return false }
        return question(response) == q
    }

    /// nil indicates failure. A matching NXDOMAIN or NOERROR with no
    /// requested records is a negative answer, distinct from a timeout.
    public static func addresses(_ response: [UInt8], for query: [UInt8]) -> [String]? {
        guard let q = relayQuestion(query), addressType(q.type), response.count <= 65535,
              DNSWireMessage.isResponse(response), !DNSWireMessage.isTruncated(response),
              response[2] & 0x78 == 0, response[3] & 0x40 == 0,
              DNSWireMessage.id(response) == DNSWireMessage.id(query), question(response) == q,
              let answers = DNSWireMessage.read16(response, 6),
              let authority = DNSWireMessage.read16(response, 8),
              let additional = DNSWireMessage.read16(response, 10) else { return nil }
        let code = response[3] & 0x0f
        guard code == 0 || code == 3 else { return nil }
        let records = Int(answers) + Int(authority) + Int(additional)
        guard records <= (response.count - q.end) / 11 else { return nil }
        var reader = Reader(bytes: response)
        guard reader.name() == q.name else { return nil }
        reader.offset = q.end
        var aliases: [String: String] = [:]
        var addresses: [String: [String]] = [:]
        var hasOPT = false
        for index in 0..<records {
            let recordStart = reader.offset
            guard let owner = reader.name(),
                  let type = DNSWireMessage.read16(response, reader.offset),
                  let rrClass = DNSWireMessage.read16(response, reader.offset + 2),
                  let length = DNSWireMessage.read16(response, reader.offset + 8) else { return nil }
            let answer = index < Int(answers)
            if type == 41 {
                guard !hasOPT, index >= Int(answers) + Int(authority),
                      let end = optEnd(response, at: recordStart) else { return nil }
                reader.offset = end
                hasOPT = true
                continue
            }
            reader.offset += 10
            let end = reader.offset + Int(length)
            guard rrClass == 1, end <= response.count else { return nil }
            switch type {
            case DNSWireMessage.typeA, DNSWireMessage.typeAAAA:
                guard let address = reader.address(type, length: Int(length)) else { return nil }
                if answer {
                    guard type == q.type, hostName(owner) == owner, aliases[owner] == nil else { return nil }
                    addresses[owner, default: []].append(address)
                }
            case 5: // CNAME
                guard let target = reader.name() else { return nil }
                if answer {
                    guard hostName(owner) == owner, hostName(target) == target, addresses[owner] == nil,
                          aliases[owner] == nil || aliases[owner] == target else { return nil }
                    aliases[owner] = target
                }
            case 2: // NS; allow subsequent glue to refer to its name
                guard !answer, reader.name() != nil else { return nil }
            case 6: // SOA on negative answers
                guard !answer, reader.name() != nil, reader.name() != nil else { return nil }
                reader.offset += 20
            default:
                guard !answer else { return nil }
                reader.offset = end
            }
            guard reader.offset == end else { return nil }
        }
        guard reader.offset == response.count else { return nil }
        var owner = q.name
        var seen = Set<String>()
        while let next = aliases[owner] {
            guard seen.count < 16, seen.insert(owner).inserted else { return nil }
            owner = next
        }
        if let result = addresses[owner] {
            guard code == 0 else { return nil }
            var unique = Set<String>()
            return result.filter { unique.insert($0).inserted }
        }
        // A response containing only unrelated records cannot erase a
        // previously verified address by posing as a negative answer.
        return addresses.isEmpty && aliases.count == seen.count ? [] : nil
    }
}
