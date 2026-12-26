import Foundation
import Testing
@testable import TailscaleRouteCore

private let oldSlot = "g75_000000000001"
private let newSlot = "g75_000000000002"
private func pointerRules(_ name: String) -> [String] { ["anchor \"\(name)\" all"] }

@Test func pfSwitchReservesBothKernelAndInMemorySlots() throws {
    let first = try PFSlotCleanup(parentRules: [], active: nil)
    #expect(first.previous == nil && first.candidate == oldSlot)
    let restarted = try PFSlotCleanup(parentRules: ["@0 anchor \"\(oldSlot)\""], active: nil)
    #expect(restarted.previous == oldSlot && restarted.candidate == newSlot)
    let diverged = try PFSlotCleanup(parentRules: pointerRules(oldSlot), active: newSlot)
    #expect(diverged.previous == oldSlot && diverged.candidate == "g75_000000000003")
    for unknown in [pointerRules("../other"), pointerRules("g75_123"), ["block drop quick all"],
                    pointerRules(oldSlot) + pointerRules(newSlot)] {
        #expect(throws: Error.self) { try PFSlotCleanup(parentRules: unknown, active: nil) }
        #expect(!PFSlotCleanup.matches(unknown, expected: nil))
    }
}

@Test func pfCleanupVisitsOnlyTheRetiredGenerationAndItsKnownScopes() {
    let parent = PFCoexistenceEvidence.own
    let retired = "g75_deadbeef1234" // legacy random generation after a Helper restart
    let root = parent + "/" + retired
    var calls: [[String]] = []
    PFSlotCleanup.clear(retired, whileParentIs: newSlot, readParent: { pointerRules(newSlot) }) { args in
        calls.append(args)
        guard args.count == 4, args[2] == "-s" else { return "" }
        switch args[1] {
        case parent:
            Issue.record("The switch walked the entire legacy slot inventory")
            return (1...900).map { String(format: "g75_%012x", $0) }.joined(separator: "\n")
        case root: return "n\nunexpected"
        case root + "/n": return "\(root)/n/o\np\nt"
        case root + "/n/o": return "p"
        default: return ""
        }
    }
    let expected = Set(["", "/n", "/n/o", "/n/o/p", "/n/p", "/n/t"].map { root + $0 })
    #expect(calls.count == expected.count * 4)
    #expect(Set(calls.map { $0[1] }) == expected)
    #expect(calls.last == ["-a", root, "-F", "rules"])
    for scope in expected {
        #expect(calls.filter { $0[1] == scope && $0[2] == "-F" }.map { $0[3] } == ["rules", "Tables", "rules"])
    }
}

@Test func pfCleanupOnFailedPublicationOrExitRequiresExactReadback() {
    enum Unreadable: Error { case parent }
    func operations(_ slot: String?, _ expected: String?, _ actual: [String]?) -> [[String]] {
        var commands: [[String]] = []
        PFSlotCleanup.clear(slot, whileParentIs: expected, readParent: {
            guard let actual else { throw Unreadable.parent }
            return actual
        }, run: { commands.append($0); return "" })
        return commands
    }
    // Failed publication can discard its candidate only with the original pointer.
    #expect(operations(newSlot, oldSlot, pointerRules(oldSlot)).count == 4)
    let ambiguous: [[String]?] = [nil, [], pointerRules(newSlot), ["anchor \"other\" all"],
                                  pointerRules(oldSlot) + pointerRules(newSlot)]
    for current in ambiguous {
        #expect(operations(newSlot, oldSlot, current).isEmpty)
    }
    // Explicit release must see an empty parent. A failed read is never empty.
    #expect(operations(oldSlot, nil, []).count == 4)
    #expect(operations(oldSlot, nil, nil).isEmpty)
    #expect(operations(oldSlot, nil, pointerRules(newSlot)).isEmpty)
    #expect(operations(oldSlot, nil, ["block drop quick all"]).isEmpty)
    #expect(operations(newSlot, newSlot, pointerRules(newSlot)).isEmpty)
    let invalidNames: [String?] = [nil, "g75_123", "../other", oldSlot + "/n", oldSlot + "\n"]
    for invalid in invalidNames {
        #expect(operations(invalid, nil, []).isEmpty)
    }
    var attempts = 0
    PFSlotCleanup.clear(oldSlot, whileParentIs: nil, readParent: { [] }) { _ in
        attempts += 1
        throw Unreadable.parent
    }
    #expect(attempts == 1)
}
