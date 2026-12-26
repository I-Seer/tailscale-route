import Foundation

/// Order of the system calls that (re)start the Helper, separate from ServiceManagement so
/// it can be tested. A Helper that disappears here leaves its loaded rules unmanaged, so
/// a refused registration is always retried, never just reported.
public struct HelperRegistration: Sendable {
    public enum Failure: LocalizedError {
        case notRegistered(String)
        public var errorDescription: String? {
            switch self { case .notRegistered(let reason): return "系统没有接受权限助手的注册：\(reason)" }
        }
    }
    let isRegistered: @Sendable () -> Bool
    let register: @Sendable () throws -> Void
    /// Must return only after the system has finished removing the old job.
    let unregister: @Sendable () throws -> Void
    let pause: @Sendable (TimeInterval) -> Void

    public init(isRegistered: @escaping @Sendable () -> Bool, register: @escaping @Sendable () throws -> Void,
                unregister: @escaping @Sendable () throws -> Void,
                pause: @escaping @Sendable (TimeInterval) -> Void = { Thread.sleep(forTimeInterval: $0) }) {
        self.isRegistered = isRegistered; self.register = register
        self.unregister = unregister; self.pause = pause
    }

    /// macOS refuses a registration for a moment after an unregistration
    /// ("Operation not permitted"), so keep trying for about half a minute.
    public func ensureRegistered(attempts: Int = 30) throws {
        var reason = "未知原因"
        for attempt in 0..<attempts {
            if isRegistered() { return }
            do { try register() } catch { reason = error.localizedDescription }
            if isRegistered() { return }
            if attempt + 1 < attempts { pause(1) }
        }
        throw Failure.notRegistered(reason)
    }
    /// Replaces a running Helper, for example after an App update.
    public func reload(attempts: Int = 30) throws {
        if isRegistered() { try unregister() }
        try ensureRegistered(attempts: attempts)
    }
}
