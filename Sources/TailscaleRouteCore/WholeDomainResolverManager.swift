import Foundation

/// Temporary-domain entries written as `*.example.cn` ask for whole-domain
/// direct access: every subdomain, not only `example.cn` and `www.example.cn`.
///
/// Routes are per IP, so subdomains cannot be enumerated. Instead the Helper
/// writes a macOS per-domain resolver file (`/etc/resolver/example.cn`, see
/// resolver(5)) pointing at the configured domestic DNS servers. Those servers
/// are already pinned to the physical gateway, so every `*.example.cn` lookup
/// leaves locally and returns domestic edges, which the China-list routes then
/// send through the physical gateway as well.
public enum WholeDomainRule {
    public static let wildcardPrefix = "*."

    public static func isWildcard(_ entry: String) -> Bool {
        normalizedEntry(entry).hasPrefix(wildcardPrefix)
    }

    /// The root domain an entry resolves (`*.www.a.cn`, `www.a.cn` → `a.cn`).
    public static func rootDomain(of entry: String) -> String {
        var domain = normalizedEntry(entry)
        if domain.hasPrefix(wildcardPrefix) { domain.removeFirst(wildcardPrefix.count) }
        if domain.hasPrefix("www.") { domain.removeFirst(4) }
        return domain
    }

    /// Root domains of all wildcard entries, de-duplicated and sorted.
    /// Tailscale's own domains are never redirected to another resolver.
    public static func wildcardRoots(in entries: [String]) -> [String] {
        Array(Set(entries.filter(isWildcard).map(rootDomain).filter {
            !$0.isEmpty && !HostsPinManager.isTailscaleOwnedDomain($0)
        })).sorted()
    }

    private static func normalizedEntry(_ entry: String) -> String {
        var domain = entry.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if domain.hasSuffix(".") { domain.removeLast() }
        return domain
    }
}

public struct WholeDomainResolverResult: Equatable, Sendable {
    public var activeDomains: [String]
    public var warnings: [String]
}

/// Owns the marked files in `/etc/resolver`. A file is ours only when its
/// first line is `marker`; unmarked files (created by the user, VPN clients
/// or MDM) are never overwritten or removed.
public enum WholeDomainResolverManager {
    public static let marker = "# tailscale-route managed (自动生成，请勿手动编辑)"

    /// With `relayPort` the file points at the local whole-domain DNS relay,
    /// which routes every answered address directly before replying; without
    /// it the domestic servers are used directly (relay unavailable).
    public static func fileContents(servers: [String], relayPort: UInt16? = nil) -> String {
        if let relayPort {
            return [marker, "nameserver \(WholeDomainDNSRelay.listenAddress)", "port \(relayPort)"]
                .joined(separator: "\n") + "\n"
        }
        return ([marker] + servers.map { "nameserver \($0)" }).joined(separator: "\n") + "\n"
    }

    /// Makes the marked resolver files exactly match `domains`. Pass an empty
    /// list to remove every file this app created.
    @discardableResult
    public static func apply(
        domains: [String],
        servers: [String],
        directory: String = "/etc/resolver",
        relayPort: UInt16? = nil,
        fileManager: FileManager = .default
    ) -> WholeDomainResolverResult {
        var warnings: [String] = []
        var active: [String] = []
        var changed = false
        let desired = Set(domains)
        let directoryURL = URL(fileURLWithPath: directory, isDirectory: true)

        // Remove stale files first.
        let existing: [String]
        do {
            existing = try fileManager.contentsOfDirectory(atPath: directory)
        } catch CocoaError.fileReadNoSuchFile, CocoaError.fileNoSuchFile {
            existing = []
        } catch {
            // A failed listing cannot prove that no marked relay files
            // remain. They would point at a dead listener after logout.
            return WholeDomainResolverResult(activeDomains: [],
                warnings: ["无法核对整域解析目录 \(directory)：\(error.localizedDescription)"])
        }
        for name in existing where !desired.contains(name) {
            let url = directoryURL.appendingPathComponent(name)
            guard isManaged(url) else { continue }
            do {
                try fileManager.removeItem(at: url)
                changed = true
            } catch {
                warnings.append("删除整域解析文件 \(url.path) 失败：\(error.localizedDescription)")
            }
        }

        if !desired.isEmpty {
            guard !servers.isEmpty else {
                warnings.append("没有可用的 DNS 服务器，未写入整域解析文件")
                if changed, directory == "/etc/resolver" { HostsPinManager.flushSystemDNSCache() }
                return WholeDomainResolverResult(activeDomains: [], warnings: warnings)
            }
            do {
                try fileManager.createDirectory(
                    at: directoryURL,
                    withIntermediateDirectories: true,
                    attributes: [.posixPermissions: 0o755]
                )
            } catch {
                warnings.append("创建 \(directory) 失败：\(error.localizedDescription)")
                return WholeDomainResolverResult(activeDomains: [], warnings: warnings)
            }

            let contents = fileContents(servers: servers, relayPort: relayPort)
            for domain in desired.sorted() {
                guard isSafeFileName(domain) else {
                    warnings.append("忽略无效整域域名：\(domain)")
                    continue
                }
                let url = directoryURL.appendingPathComponent(domain)
                if fileManager.fileExists(atPath: url.path) {
                    guard isManaged(url) else {
                        warnings.append("\(url.path) 已存在且不是本 App 创建的，未覆盖；*.\(domain) 按该文件解析")
                        continue
                    }
                    if (try? String(contentsOf: url, encoding: .utf8)) == contents {
                        active.append(domain)
                        continue
                    }
                }
                do {
                    try contents.write(to: url, atomically: true, encoding: .utf8)
                    try? fileManager.setAttributes([.posixPermissions: 0o644], ofItemAtPath: url.path)
                    active.append(domain)
                    changed = true
                } catch {
                    warnings.append("写入整域解析文件 \(url.path) 失败：\(error.localizedDescription)")
                }
            }
        }

        if changed, directory == "/etc/resolver" {
            HostsPinManager.flushSystemDNSCache()
        }
        return WholeDomainResolverResult(activeDomains: active, warnings: warnings)
    }

    static func isManaged(_ url: URL) -> Bool {
        guard let text = try? String(contentsOf: url, encoding: .utf8) else { return false }
        return text.split(separator: "\n", maxSplits: 1, omittingEmptySubsequences: false).first
            .map { $0.trimmingCharacters(in: .whitespaces) == marker } ?? false
    }

    private static func isSafeFileName(_ domain: String) -> Bool {
        !domain.isEmpty
            && !domain.hasPrefix(".")
            && domain.contains(".")
            && domain.allSatisfy { $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "-" || $0 == ".") }
    }
}

/// Finds the CDN zones that a whole-domain root CNAMEs into.
///
/// macOS applies `/etc/resolver/<root>` only to names under `<root>`. When
/// `quote.example.cn` is a CNAME to `quote.example.cn.eo.edge-a.example`, the
/// target is looked up with the default resolver again: with an Exit Node
/// active that is the tunnel DNS, which hands out overseas edges. Probing
/// common subdomains through the domestic servers reveals those CNAME target
/// zones so they can get resolver files too.
public struct CNAMEZoneDiscoverer: Sendable {
    /// Subdomain labels probed under each root ("" is the root itself).
    public static let probeLabels = [
        "", "www", "m", "api", "static", "img", "image", "cdn", "res", "news", "data",
        "quote", "push2", "finance", "fund", "search", "so", "login", "passport", "i", "video"
    ]

    /// Second-level public suffixes under which a registrable zone has three labels.
    static let multiLabelSuffixes: Set<String> = [
        "com.cn", "net.cn", "org.cn", "gov.cn", "edu.cn", "ac.cn",
        "com.hk", "com.tw", "co.jp", "ne.jp", "co.uk", "com.au", "com.sg"
    ]

    private let runner: any CommandRunning
    private let servers: [String]

    public init(runner: any CommandRunning = ProcessCommandRunner(), servers: [String]) {
        self.runner = runner
        self.servers = servers
    }

    /// CNAME target zones per root. A root whose every query failed is absent,
    /// so the caller can keep its last known zones instead of dropping them.
    public func discover(roots: [String]) -> [String: [String]] {
        let resultLock = NSLock()
        var result: [String: [String]] = [:]
        DispatchQueue.concurrentPerform(iterations: roots.count) { rootIndex in
            let root = roots[rootIndex]
            // Probe the root first: when the domestic servers are unreachable,
            // skip the other labels instead of waiting out every timeout.
            let first = probe(name: root, root: root)
            guard first.succeeded else { return }
            var zones = first.zones
            let lock = NSLock()
            let labels = Self.probeLabels.filter { !$0.isEmpty }
            DispatchQueue.concurrentPerform(iterations: labels.count) { index in
                let found = probe(name: "\(labels[index]).\(root)", root: root).zones
                lock.lock()
                zones.formUnion(found)
                lock.unlock()
            }
            resultLock.lock()
            result[root] = zones.sorted()
            resultLock.unlock()
        }
        return result
    }

    private func probe(name: String, root: String) -> (succeeded: Bool, zones: Set<String>) {
        let lock = NSLock()
        var succeeded = false
        var zones: Set<String> = []
        let servers = self.servers
        DispatchQueue.concurrentPerform(iterations: servers.count) { index in
            let output = runner.run(
                "/usr/bin/dig",
                arguments: ["+short", "+time=2", "+tries=1", "@\(servers[index])", name, "A"]
            )
            guard output.succeeded else { return }
            var found: Set<String> = []
            for target in Self.cnameTargets(in: output.stdout) {
                if let zone = Self.registrableZone(of: target), Self.shouldFollow(zone, root: root) {
                    found.insert(zone)
                }
            }
            lock.lock()
            succeeded = true
            zones.formUnion(found)
            lock.unlock()
        }
        return (succeeded, zones)
    }

    /// Non-address lines of `dig +short`, i.e. the CNAME chain.
    static func cnameTargets(in output: String) -> [String] {
        output.split(separator: "\n").compactMap { line in
            let value = line.trimmingCharacters(in: .whitespaces)
            guard value.hasSuffix("."), value.count > 1 else { return nil }
            return String(value.dropLast()).lowercased()
        }
    }

    static func registrableZone(of name: String) -> String? {
        let labels = name.lowercased().split(separator: ".").map(String.init)
        // A real TLD always has a letter; this rejects sinkhole CNAMEs such
        // as `0.0.0.1.` that some resolvers hand out.
        guard labels.count >= 2,
              labels.allSatisfy({ !$0.isEmpty }),
              labels.last?.contains(where: \.isLetter) == true
        else { return nil }
        let lastTwo = labels.suffix(2).joined(separator: ".")
        if multiLabelSuffixes.contains(lastTwo) {
            guard labels.count >= 3 else { return nil }
            return labels.suffix(3).joined(separator: ".")
        }
        return lastTwo
    }

    static func shouldFollow(_ zone: String, root: String) -> Bool {
        zone != root
            && !root.hasSuffix("." + zone)
            && !zone.hasSuffix("." + root)
            && !HostsPinManager.isTailscaleOwnedDomain(zone)
    }
}
