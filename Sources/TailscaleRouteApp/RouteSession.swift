import AppKit
import Foundation
import TailscaleRouteCore

@main @MainActor
enum MenuLaunch {
    static func main() {
        if CommandLine.arguments.dropFirst().first == "--check-package" {
            let contents = Bundle.main.bundleURL.appendingPathComponent("Contents")
            guard Bundle.main.bundleIdentifier == "com.tailscale-route.app",
                  FileManager.default.isExecutableFile(atPath: contents.appendingPathComponent("MacOS/tailscale-route-helper").path),
                  FileManager.default.fileExists(atPath: contents.appendingPathComponent("Library/LaunchDaemons/com.tailscale-route.helper.plist").path)
            else { exit(1) }
            print("已核对普通用户菜单栏程序和随包服务")
            return
        }
        guard geteuid() != 0 else { fputs("请用普通账户打开菜单栏程序。\n", stderr); exit(1) }
        let app = NSApplication.shared
        app.setActivationPolicy(.accessory)
        let delegate = AppDelegate()
        app.delegate = delegate
        withExtendedLifetime(delegate) { app.run() }
    }
}

/// Neither socket I/O nor ServiceManagement calls run on the UI actor.
/// A deadline only ends the UI wait. It never kills the service mid-write.
private final class SessionReply: @unchecked Sendable {
    private let lock = NSLock()
    private var continuation: CheckedContinuation<HelperResponse, Never>?
    init(_ continuation: CheckedContinuation<HelperResponse, Never>) { self.continuation = continuation }
    func resolve(_ reply: HelperResponse) {
        let pending = lock.withLock {
            defer { continuation = nil }
            return continuation
        }
        pending?.resume(returning: reply)
    }
}

final class RouteSession: Sendable {
    private let client = UnixHelperClient(socketPath: "/var/run/tailscale-route-helper.sock")
    private let installer = HelperInstaller()
    private let worker = DispatchQueue(label: "route.session", qos: .userInitiated, attributes: .concurrent)
    private let stop = DispatchQueue(label: "route.quit", qos: .userInteractive)
    private let registration = DispatchQueue(label: "route.registration", qos: .userInitiated)

    func send(_ request: HelperRequest, timeout: Double? = nil,
              progress: (@Sendable (RouteProgress) -> Void)? = nil) async -> HelperResponse {
        let quitting = request.action == .shutdown
        let wait = timeout ?? (quitting ? 15 : request.action == .status ? 6 : request.action == .killSwitchStatus ? 4 : 90)
        return await withCheckedContinuation { continuation in
            let result = SessionReply(continuation)
            let id = request.requestID
            (quitting ? stop : worker).async { [client] in
                do {
                    let reply = try client.send(request, expectedPeerUID: 0, onProgress: progress)
                    guard HelperProtocolCompatibility.accepts(reply.helperProtocolVersion) else {
                        result.resolve(HelperResponse(requestID: id, success: false, message: "后台版本不匹配", helperProtocolVersion: nil))
                        return
                    }
                    result.resolve(reply)
                } catch {
                    result.resolve(HelperResponse(requestID: id, success: false,
                        message: "后台连接失败。\(error.localizedDescription)", helperProtocolVersion: nil))
                }
            }
            DispatchQueue.global(qos: .userInitiated).asyncAfter(deadline: .now() + wait) {
                result.resolve(HelperResponse(requestID: id, success: false,
                    message: "后台响应超时，操作可能仍在进行。", helperProtocolVersion: nil))
            }
        }
    }

    func isRegistered() async -> Bool {
        await Task.detached { [installer] in installer.isRegistered }.value
    }

    func connect() async throws {
        let probe = HelperRequest(action: .killSwitchStatus)
        let initial = await send(probe, timeout: 2)
        if initial.success { return }
        let alreadyRegistered = await Task.detached { [installer] in installer.isRegistered }.value
        if !alreadyRegistered { try await installer.ensureRegisteredInBackground(attempts: 5) }
        if await Task.detached(operation: { [installer] in installer.needsApproval }).value {
            throw InstallerError.needsApproval
        }
        let deadline = ProcessInfo.processInfo.systemUptime + 8
        repeat {
            try Task.checkCancellation()
            let reply = await send(probe, timeout: 2)
            if reply.success { return }
            if reply.message == "后台版本不匹配" { throw Failure(reply.message) }
            try await Task.sleep(for: .milliseconds(150))
        } while ProcessInfo.processInfo.systemUptime < deadline
        // A completed emergency shutdown leaves a registered, stopped job.
        // Only replace when there is no socket and no active policy receipt.
        let fm = FileManager.default
        if alreadyRegistered && !fm.fileExists(atPath: client.socketPath)
            && !fm.fileExists(atPath: "/var/run/tailscale-route-trusted-pf.json") {
            try Task.checkCancellation()
            try await installer.reloadInBackground()
            for _ in 0..<25 {
                try Task.checkCancellation()
                if await send(probe, timeout: 1).success { return }
                try await Task.sleep(for: .milliseconds(180))
            }
        }
        throw Failure("网络服务暂时不可用。请检查系统设置中的后台运行权限。")
    }

    func unregister() async {
        // The service returns its final cleanup response and exits normally.
        // Give ServiceManagement a short grace period without blocking the UI.
        _ = await withCheckedContinuation { continuation in
            let completion = SessionReply(continuation)
            let reply = HelperResponse(requestID: UUID(), success: true, message: "")
            registration.async { [installer] in
                do { try installer.unregister() }
                catch { TailscaleRouteLogger(paths: .user).warning("注销服务未确认。\(error.localizedDescription)") }
                completion.resolve(reply)
            }
            DispatchQueue.global().asyncAfter(deadline: .now() + 2) { completion.resolve(reply) }
        } as HelperResponse
    }

    struct Failure: LocalizedError {
        let message: String
        init(_ message: String) { self.message = message }
        var errorDescription: String? { message }
    }
}
