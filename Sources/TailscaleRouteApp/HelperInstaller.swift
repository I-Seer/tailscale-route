import Foundation
import ServiceManagement
import TailscaleRouteCore

struct HelperInstaller {
    private let serviceName = "com.tailscale-route.helper.plist"

    func unregister() throws {
        if #available(macOS 13.0, *) {
            let service = SMAppService.daemon(plistName: serviceName)
            switch service.status {
            case .enabled, .requiresApproval:
                try service.unregister()
                try waitUntilUnregistered(service)
            case .notRegistered, .notFound:
                break
            @unknown default:
                break
            }
        } else {
            throw InstallerError.unsupported
        }
    }

    /// These poll SMAppService for many seconds. Run them off the main actor so the
    /// menu bar UI never freezes while launchd catches up.
    func reloadInBackground() async throws {
        let sequence = try registration()
        try await Task.detached(priority: .userInitiated) { try sequence.reload() }.value
    }
    /// Never touches a Helper that is already registered.
    func ensureRegisteredInBackground(attempts: Int = 30) async throws {
        let sequence = try registration()
        try await Task.detached(priority: .userInitiated) { try sequence.ensureRegistered(attempts: attempts) }.value
    }
    var isRegistered: Bool {
        guard #available(macOS 13.0, *) else { return false }
        return [.enabled, .requiresApproval].contains(SMAppService.daemon(plistName: serviceName).status)
    }
    /// Only the user can lift this, in System Settings; restarting the Helper cannot.
    var needsApproval: Bool {
        guard #available(macOS 13.0, *) else { return false }
        return SMAppService.daemon(plistName: serviceName).status == .requiresApproval
    }

    private func registration() throws -> HelperRegistration {
        guard #available(macOS 13.0, *) else { throw InstallerError.unsupported }
        let name = serviceName
        @Sendable func service() -> SMAppService { SMAppService.daemon(plistName: name) }
        return HelperRegistration(
            isRegistered: { [.enabled, .requiresApproval].contains(service().status) },
            register: { try service().register() },
            unregister: {
                // The variant with a completion handler reports when the old job is really
                // gone; registering before that is refused by the system.
                let done = DispatchSemaphore(value: 0)
                let result = UnregisterResult()
                service().unregister { error in result.set(error); done.signal() }
                guard done.wait(timeout: .now() + 20) == .success else { throw InstallerError.unregisterTimedOut }
                if let error = result.get() { throw error }
            }
        )
    }

    @available(macOS 13.0, *)
    private func waitUntilUnregistered(_ service: SMAppService) throws {
        for _ in 0..<50 {
            switch service.status {
            case .notRegistered, .notFound:
                return
            default:
                Thread.sleep(forTimeInterval: 0.1)
            }
        }
        throw InstallerError.unregisterTimedOut
    }
}

private final class UnregisterResult: @unchecked Sendable {
    private let lock = NSLock()
    private var error: Error?
    func set(_ value: Error?) { lock.lock(); error = value; lock.unlock() }
    func get() -> Error? { lock.lock(); defer { lock.unlock() }; return error }
}

enum InstallerError: LocalizedError {
    case unsupported
    case unregisterTimedOut
    case needsApproval

    var errorDescription: String? {
        switch self {
        case .unsupported:
            return "当前 macOS 版本不支持 SMAppService"
        case .unregisterTimedOut:
            return "旧 Helper 注销超时，拒绝复用旧进程"
        case .needsApproval:
            return "请在“系统设置 → 通用 → 登录项与扩展”中允许 tailscale-route 后台运行"
        }
    }
}
