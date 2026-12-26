import Foundation

/// One generation switch. Only the slot named by the previous pointer and the
/// new candidate belong to this transaction. Darwin can keep hundreds of empty
/// siblings listed until reboot, so never enumerate the project's parent.
struct PFSlotCleanup {
    let previous: String?
    let candidate: String

    static func pointerName(_ rules: [String]) -> String? {
        guard rules.count == 1, let rule = rules.first,
              let match = rule.range(of: #"^(@[0-9]+ )?anchor "g75_[0-9a-f]{12}"( all)?$"#, options: .regularExpression),
              let start = rule[match].range(of: "g75_") else { return nil }
        return String(rule[start.lowerBound...].prefix(16))
    }

    static func matches(_ rules: [String], expected: String?) -> Bool {
        guard let expected else { return rules.isEmpty }
        return pointerName(rules) == expected
    }

    init(parentRules: [String], active: String?) throws {
        let old = Self.pointerName(parentRules)
        guard parentRules.isEmpty || old != nil else {
            throw NativeTrustedExitBackend.Refusal(reason: "无法确认防直连保护的当前规则位置，保留原规则")
        }
        let used = Set([active, old].compactMap { $0 })
        guard let free = (1...4).map({ "g75_00000000000\($0)" }).first(where: { !used.contains($0) }) else {
            throw NativeTrustedExitBackend.Refusal(reason: "没有空闲的规则位置")
        }
        previous = old
        candidate = free
    }

    /// A failed read, an unknown parent or a competing publication is never
    /// proof that a slot is detached. Garbage collection is best effort only.
    static func clear(_ slot: String?, whileParentIs expected: String?,
                      readParent: () throws -> [String], run: ([String]) throws -> String) {
        guard let slot, slot != expected,
              slot.range(of: #"^g75_[0-9a-f]{12}$"#, options: .regularExpression) == slot.startIndex..<slot.endIndex,
              let rules = try? readParent(), matches(rules, expected: expected) else { return }

        let root = PFCoexistenceEvidence.own + "/" + slot
        // Only scopes emitted by DenyOnlyPF. A reused slot can have children
        // from both the tunnel and no-tunnel layouts. Unknown scopes are inert
        // once their parent pointer is gone and are deliberately left alone.
        let allowed = Set(["n", "n/p", "n/o", "n/o/p", "n/t"].map { root + "/" + $0 })
        func visit(_ scope: String) throws {
            let children = try PFCoexistenceEvidence.children(scope, read: run)
            for child in children where allowed.contains(child) { try visit(child) }
            for what in ["rules", "Tables", "rules"] {
                _ = try run(["-a", scope, "-F", what])
            }
        }
        // Do not stack command timeouts on exit for an unreachable generation.
        try? visit(root)
    }
}
