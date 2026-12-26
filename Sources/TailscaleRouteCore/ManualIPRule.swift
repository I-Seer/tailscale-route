import Foundation

/// Validation for single IPs (or IPv4 CIDRs) added in the temporary-split
/// card. They are stored in `TailscaleRouteConfiguration.manualIPs` and routed
/// through the physical gateway together with the China list.
public enum ManualIPRule {
    public struct ValidationError: Error, Equatable {
        public let message: String
    }

    /// True when the input is meant as an address rather than a domain:
    /// dotted digits (optionally with `/prefix`) or anything containing `:`.
    public static func looksLikeIP(_ raw: String) -> Bool {
        let value = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !value.isEmpty else { return false }
        if value.contains(":") { return true }
        return value.allSatisfy { $0.isASCII && ($0.isNumber || $0 == "." || $0 == "/") }
    }

    /// Canonical stored form: `1.2.3.4` for a host, `1.2.3.0/24` for a
    /// network. Returns nil for anything that is not a full IPv4 address.
    public static func canonical(_ raw: String) -> String? {
        let value = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        let parts = value.split(separator: "/", maxSplits: 1, omittingEmptySubsequences: false)
        // Require all four octets: the parser also accepts shorthand such as
        // "1.2.3", which would silently mean a different address.
        guard parts[0].split(separator: ".", omittingEmptySubsequences: false).count == 4,
              parts.count == 1 || (parts[1].allSatisfy(\.isNumber) && !parts[1].isEmpty),
              let cidr = IPv4CIDR.parse(value)
        else { return nil }
        return cidr.prefixLength == 32 ? String(cidr.description.dropLast(3)) : cidr.description
    }

    public static func validate(_ raw: String) -> Result<String, ValidationError> {
        let value = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        if value.contains(":") {
            return .failure(ValidationError(message: "暂不支持 IPv6 地址；IPv6 由系统与 Tailscale 处理"))
        }
        guard let entry = canonical(value), let cidr = IPv4CIDR.parse(entry) else {
            return .failure(ValidationError(message: "请输入有效的 IPv4 地址，例如 1.2.3.4 或 1.2.3.0/24"))
        }
        if cidr.prefixLength < 8 {
            return .failure(ValidationError(message: "网段过大（/\(cidr.prefixLength)），请输入 /8 或更小的网段"))
        }
        if IPv4CIDR.protectedRouteCIDRs.contains(where: { $0.contains(cidr) }) {
            return .failure(ValidationError(message: "\(entry) 是私网或 Tailscale 地址，本来就不经过 Exit Node，无需添加"))
        }
        return .success(entry)
    }
}
