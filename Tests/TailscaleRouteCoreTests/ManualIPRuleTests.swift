import Foundation
import Testing
@testable import TailscaleRouteCore

@Test
func manualIPRuleDetectsAddressInput() {
    #expect(ManualIPRule.looksLikeIP("1.2.3.4"))
    #expect(ManualIPRule.looksLikeIP(" 1.2.3.0/24 "))
    #expect(ManualIPRule.looksLikeIP("2001:db8::2"))
    #expect(!ManualIPRule.looksLikeIP("site.example"))
    #expect(!ManualIPRule.looksLikeIP("*.site.example"))
    #expect(!ManualIPRule.looksLikeIP("123.cn"))
}

@Test
func manualIPRuleCanonicalizesAndValidates() throws {
    #expect(try ManualIPRule.validate(" 198.51.100.42 ").get() == "198.51.100.42")
    #expect(try ManualIPRule.validate("198.51.100.42/32").get() == "198.51.100.42")
    #expect(try ManualIPRule.validate("198.51.100.9/24").get() == "198.51.100.0/24")
    #expect(ManualIPRule.canonical("1.2.3") == nil)
    #expect(ManualIPRule.canonical("1.2.3.4/") == nil)
    #expect(ManualIPRule.canonical("1.2.3.256") == nil)

    func failure(_ raw: String) -> String? {
        if case let .failure(error) = ManualIPRule.validate(raw) { return error.message }
        return nil
    }
    #expect(failure("2001:db8::2")?.contains("IPv6") == true)
    #expect(failure("192.168.44.10")?.contains("私网") == true)
    #expect(failure("100.100.100.100")?.contains("Tailscale") == true)
    #expect(failure("1.0.0.0/4")?.contains("网段过大") == true)
    #expect(failure("1.2.3") != nil)
}

@Test
func manualIPEntriesReachTargetList() throws {
    let root = FileManager.default.temporaryDirectory
        .appendingPathComponent("tailscale-route-manual-ip-\(UUID().uuidString)", isDirectory: true)
    defer { try? FileManager.default.removeItem(at: root) }
    try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
    let result = try TargetListBuilder(paths: TailscaleRoutePaths(root: root)).build(
        configuration: TailscaleRouteConfiguration(manualIPs: ["198.51.100.42", "203.0.113.0/24"])
    )
    #expect(result.list.cidrs.contains("198.51.100.42/32"))
    #expect(result.list.cidrs.contains("203.0.113.0/24"))
}
