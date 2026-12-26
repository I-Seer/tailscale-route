import Foundation

/// A strict-mode gate syncs the PF snapshot against authoritative menu / DNS policy, NOT against
/// the mere fact that a route was requested. It executes synchronously *before* insertion.
/// It is separate from removal, which is always allowed for recovery. Production deliberately
/// retains the current mode until all route owners and the signed flow filter are accepted.
public struct GuardRouteAdmission: Sendable {
    public enum Origin: Sendable { case primary, exactIPv6, dnsAnswer(domain: String) }
    public let prepare: @Sendable ([String], Origin) throws -> Void
    public let verifyLocation: @Sendable (String, String, Origin) throws -> Void
    public init(verifyLocation: @escaping @Sendable (String, String, Origin) throws -> Void = { _, _, _ in },
                prepare: @escaping @Sendable ([String], Origin) throws -> Void) {
        self.prepare = prepare; self.verifyLocation = verifyLocation
    }
    func rejection(_ destinations: [String], _ origin: Origin, gateway: String, interface: String) -> CommandResult? {
        do { try verifyLocation(gateway, interface, origin) }
        catch { return CommandResult(executable: "guard-policy", arguments: [], stdout: "", stderr: error.localizedDescription, exitCode: 1) }
        return rejection(destinations, origin)
    }
    func rejection(_ destinations: [String], _ origin: Origin) -> CommandResult? {
        do { try prepare(destinations, origin); return nil }
        catch { return CommandResult(executable: "guard-policy", arguments: [], stdout: "",
                                     stderr: "PF 未确认本次路由，不添加：\(error.localizedDescription)", exitCode: 1) }
    }
}
