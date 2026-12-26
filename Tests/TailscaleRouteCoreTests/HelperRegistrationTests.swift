import Foundation
import Testing
@testable import TailscaleRouteCore

/// Behaves like macOS: a registration right after an unregistration is refused.
private final class FakeService: @unchecked Sendable {
    struct Refused: Error {}
    var registered: Bool
    var refusals: Int
    var calls: [String] = []
    init(registered: Bool, refusals: Int) { self.registered = registered; self.refusals = refusals }
    var sequence: HelperRegistration {
        HelperRegistration(isRegistered: { self.registered }, register: {
            self.calls.append("register")
            if self.refusals > 0 { self.refusals -= 1; throw Refused() }
            self.registered = true
        }, unregister: { self.calls.append("unregister"); self.registered = false }, pause: { _ in self.calls.append("pause") })
    }
}

@Test func helperReloadRetriesARefusedRegistration() throws {
    let service = FakeService(registered: true, refusals: 2)
    try service.sequence.reload()
    #expect(service.registered)
    #expect(service.calls == ["unregister", "register", "pause", "register", "pause", "register"])
}

@Test func helperRegistrationNeverStopsARunningHelper() throws {
    let service = FakeService(registered: true, refusals: 0)
    try service.sequence.ensureRegistered()
    #expect(service.calls.isEmpty && service.registered)
}

@Test func helperRegistrationReportsAPermanentRefusal() {
    let service = FakeService(registered: false, refusals: .max)
    #expect(throws: HelperRegistration.Failure.self) { try service.sequence.ensureRegistered(attempts: 3) }
    #expect(service.calls.filter { $0 == "register" }.count == 3)
}
