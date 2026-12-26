import Darwin
import Dispatch
import Foundation
import Security
import TailscaleRouteCore

enum Installation {
    static let socket = "/var/run/tailscale-route-helper.sock"
    static let contents = "/Applications/tailscale-route.app/Contents"
}

/// Route batches report progress once per route. Forward at most ~12 updates
/// per second (plus every percent step and the first/last update) so a
/// several-thousand-route apply does not produce thousands of JSON lines and
/// UI refreshes.
final class ProgressThrottle: @unchecked Sendable {
    private let lock = NSLock()
    private var lastEmit = Date.distantPast
    private var lastCompleted = Int.min
    private var lastMessagePrefix = ""

    func shouldEmit(_ progress: RouteProgress) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        let now = Date()
        // Stage messages ("检查网络…", "开始增量更新路由") differ before any digit.
        let prefix = String(progress.message.prefix(while: { !$0.isNumber }))
        let emit = progress.completed <= 0
            || progress.completed >= progress.total
            || prefix != lastMessagePrefix
            || (progress.total <= 100 && progress.completed != lastCompleted)
            || now.timeIntervalSince(lastEmit) >= 0.08
        if emit {
            lastEmit = now
            lastCompleted = progress.completed
            lastMessagePrefix = prefix
        }
        return emit
    }
}

/// launchd starts a BundleProgram with a relative argv[0] ("Contents/MacOS/…"), so the
/// bundle must be located from the kernel's absolute path of this process.
func executablePath() -> String {
    var buffer = [CChar](repeating: 0, count: 4 * Int(MAXPATHLEN))
    let length = proc_pidpath(getpid(), &buffer, UInt32(buffer.count))
    return length > 0 ? String(cString: buffer) : CommandLine.arguments[0]
}
struct FileIdentity: Equatable, Sendable {
    let device: dev_t
    let inode: ino_t

    init?(_ path: String, installed: Bool = false) {
        var item = stat()
        guard lstat(path, &item) == 0, (item.st_mode & 0o170000) != 0o120000 else { return nil }
        if installed && (item.st_uid != 0 || item.st_mode & 0o022 != 0) { return nil }
        device = item.st_dev
        inode = item.st_ino
    }
}

struct HelperPackage: Sendable {
    let contents: String
    let gui: FileIdentity
    let helper: FileIdentity
    var guiPath: String { contents + "/MacOS/tailscale-route" }
    var recovery: URL { URL(fileURLWithPath: contents + "/Resources/Recovery", isDirectory: true) }

    init?(checkingOnly: Bool) {
        let executable = executablePath()
        let root = URL(fileURLWithPath: executable).standardizedFileURL
            .deletingLastPathComponent().deletingLastPathComponent()
        contents = root.path
        let paths = [root.deletingLastPathComponent().path, root.path, root.path + "/MacOS",
                     root.path + "/Resources", root.path + "/Resources/Recovery"]
        guard checkingOnly || root.path == Installation.contents,
              executable == root.path + "/MacOS/tailscale-route-helper",
              paths.allSatisfy({ FileIdentity($0, installed: !checkingOnly) != nil }),
              let gui = FileIdentity(root.path + "/MacOS/tailscale-route", installed: !checkingOnly),
              let helper = FileIdentity(executable, installed: !checkingOnly) else { return nil }
        self.gui = gui
        self.helper = helper
        let required = [guiPath, executable] + ["recover-network.sh", "recover-owned-pf.sh", "resume-after-recovery.sh"]
            .map { recovery.appendingPathComponent($0).path }
        guard required.allSatisfy({ FileIdentity($0, installed: !checkingOnly) != nil &&
            FileManager.default.isExecutableFile(atPath: $0) }) else { return nil }
    }

    var stillInstalled: Bool {
        FileIdentity(guiPath, installed: true) == gui &&
            FileIdentity(contents + "/MacOS/tailscale-route-helper", installed: true) == helper
    }
}

/// Accept a GUI lifetime signal only from the actual installed executable.
/// The kernel supplies the PID and audit token, including the PID generation.
/// Path and protected installation identity matter for ad-hoc builds where a
/// signing identifier alone would be insufficient.
struct GUIIdentity: Sendable, Equatable {
    let pid: pid_t
    let audit: Data

    init?(client: Int32, package: HelperPackage) {
        var uid: uid_t = 0, gid: gid_t = 0
        var console = stat()
        var process: pid_t = 0
        var pidSize = socklen_t(MemoryLayout<pid_t>.size)
        var token = audit_token_t()
        var tokenSize = socklen_t(MemoryLayout<audit_token_t>.size)
        guard getpeereid(client, &uid, &gid) == 0, uid != 0,
              stat("/dev/console", &console) == 0, console.st_uid == uid,
              getsockopt(client, SOL_LOCAL, LOCAL_PEERPID, &process, &pidSize) == 0, process > 1,
              getsockopt(client, SOL_LOCAL, LOCAL_PEERTOKEN, &token, &tokenSize) == 0,
              tokenSize == MemoryLayout<audit_token_t>.size else { return nil }
        pid = process
        audit = withUnsafeBytes(of: token) { Data($0) }
        guard package.stillInstalled, isAlive(in: package) else { return nil }
        let flags = SecCSFlags(rawValue: 0)
        var guest: SecCode?
        var requirement: SecRequirement?
        guard SecCodeCopyGuestWithAttributes(nil, [kSecGuestAttributeAudit as String: audit] as CFDictionary,
                                             flags, &guest) == errSecSuccess, let guest,
              SecRequirementCreateWithString(#"identifier "com.tailscale-route.app""# as CFString, flags,
                                             &requirement) == errSecSuccess, let requirement,
              SecCodeCheckValidity(guest, flags, requirement) == errSecSuccess else { return nil }
    }

    func isAlive(in package: HelperPackage) -> Bool {
        var token = audit.withUnsafeBytes { $0.loadUnaligned(as: audit_token_t.self) }
        var buffer = [CChar](repeating: 0, count: 4 * Int(MAXPATHLEN))
        return proc_pidpath_audittoken(&token, &buffer, UInt32(buffer.count)) > 0 &&
            String(cString: buffer) == package.guiPath
    }
}

final class HelperSession: @unchecked Sendable {
    private let service: HelperService
    private let package: HelperPackage
    private let lifecycle = DispatchQueue(label: "tailscale-route.helper.session", qos: .userInitiated)
    private let gate = NSLock()
    private var epoch = UUID()
    private var closing = false
    // Accessed only on lifecycle. Recovery and regular quit supersede the
    // process event. A new handshake invalidates an older queued notification.
    private var owner: GUIIdentity?
    private var exitIntent: HelperShutdownIntent = .sessionEnded
    private var watch: DispatchSourceProcess?
    private var watchID: UUID?
    private var listener: FileIdentity?

    init(service: HelperService, package: HelperPackage) {
        self.service = service
        self.package = package
    }

    func listening() {
        // The transport invokes this once, before it dispatches any request.
        listener = FileIdentity(Installation.socket)
        lifecycle.async { [weak self] in self?.finishEarlyBootOwnership() }
        service.startNetworkGuard()
        service.startWholeDomainRelayInBackground()
    }

    /// RunAtLoad may precede login. In that case the new 0600 socket is
    /// initially root-owned. Hand it to the first console user only once.
    private func finishEarlyBootOwnership() {
        var socketInfo = stat(), console = stat()
        guard let listener, FileIdentity(Installation.socket) == listener,
              lstat(Installation.socket, &socketInfo) == 0, socketInfo.st_uid == 0,
              socketInfo.st_mode & 0o170000 == 0o140000 else { return }
        if stat("/dev/console", &console) == 0, console.st_uid != 0,
           Darwin.lchown(Installation.socket, console.st_uid, console.st_gid) == 0 { return }
        lifecycle.asyncAfter(deadline: .now() + 2) { [weak self] in self?.finishEarlyBootOwnership() }
    }

    private func invalidateWatch() {
        watchID = nil
        watch?.cancel()
        watch = nil
        owner = nil
        exitIntent = .sessionEnded
    }

    private func bind(_ gui: GUIIdentity, onExit intent: HelperShutdownIntent) {
        if owner == gui { exitIntent = intent; return }
        invalidateWatch()
        exitIntent = intent
        let id = UUID()
        owner = gui
        watchID = id
        let source = DispatchSource.makeProcessSource(identifier: gui.pid, eventMask: .exit, queue: lifecycle)
        let schedule: @Sendable () -> Void = { [weak self] in
            self?.lifecycle.asyncAfter(deadline: .now() + 1) { [weak self] in
                guard let self, self.watchID == id, self.owner == gui,
                      self.package.stillInstalled, !gui.isAlive(in: self.package) else { return }
                let intent = self.exitIntent
                self.invalidateWatch()
                self.beginStop()
                defer { self.endStop() }
                let result = self.service.handle(HelperRequest(action: .shutdown, shutdownIntent: intent))
                let logger = TailscaleRouteLogger(paths: .system)
                if result.success {
                    logger.info(intent == .emergencyRecovery
                        ? "菜单程序意外结束，已按本次授权恢复网络"
                        : "菜单程序意外结束，分流已停止，保留防直连保护")
                } else { logger.warning("菜单程序结束后清理不完整：\(result.message)") }
            }
        }
        source.setRegistrationHandler { [weak self] in
            // Close the race where the app exits before kqueue registration.
            if let self, !gui.isAlive(in: self.package) { schedule() }
        }
        source.setEventHandler(handler: schedule)
        watch = source
        source.resume()
    }

    private func beginStop() {
        gate.withLock { epoch = UUID(); closing = true }
    }

    private func endStop() {
        gate.withLock { closing = false }
    }

    private func current(_ ticket: UUID) -> Bool {
        gate.withLock { !closing && ticket == epoch }
    }

    private static func encode(_ response: HelperResponse) -> String? {
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        return (try? encoder.encode(response)).map { String(decoding: $0, as: UTF8.self) }
    }

    func answer(_ line: String, client: Int32, emit: @Sendable @escaping (String) -> Void) -> UnixSocketTransport.Reply {
        typealias Reply = UnixSocketTransport.Reply
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        let request = try? decoder.decode(HelperRequest.self, from: Data(line.utf8))
        func failure(_ message: String) -> Reply {
            let error = HelperResponse(requestID: request?.requestID ?? UUID(), success: false, message: message)
            return Reply(Self.encode(error) ?? "{}")
        }
        guard let request else { return failure("无效的后台请求") }
        let id = request.requestID
        let busy = "后台正在停止，稍后重试"
        guard let ticket = gate.withLock({ closing ? nil : epoch }) else { return failure(busy) }
        let throttle = ProgressThrottle()
        let progress: @Sendable (RouteProgress) -> Void = { update in
            guard throttle.shouldEmit(update) else { return }
            let frame = HelperResponse(requestID: id, success: true, message: update.message,
                                       isFinal: false, progress: update)
            if let line = Self.encode(frame) { emit(line) }
        }
        if [.enable, .reapply, .domainRefresh, .preview].contains(request.action),
           let settings = request.configuration {
            // Other clients may reapply the already saved settings but cannot
            // grant network access to new questions or choose another DNS.
            let existing = AtomicStore(paths: .system).loadConfiguration()
            if Set(settings.domainNames) != Set(existing.domainNames)
                || settings.effectiveDNSServers != existing.effectiveDNSServers {
                guard let gui = GUIIdentity(client: client, package: package),
                      lifecycle.sync(execute: { owner == gui && current(ticket) }) else {
                    return failure("只有已连接的菜单程序可以更改 DNS 和分流域名")
                }
            }
        }
        if request.action == .beginGuardSession {
            return lifecycle.sync {
                guard current(ticket) else { return failure(busy) }
                guard let gui = GUIIdentity(client: client, package: package),
                      owner == nil || owner == gui || owner?.isAlive(in: package) == false else {
                    return failure("未能核实当前菜单程序，未启动新会话")
                }
                let response = service.handle(request)
                if response.success { bind(gui, onExit: request.menuExitIntent) }
                return Reply(Self.encode(response) ?? "{}")
            }
        }
        if request.action == .shutdown {
            return lifecycle.sync {
                guard current(ticket) else { return failure(busy) }
                if request.shutdownIntent == .userMenu || request.shutdownIntent == .sessionEnded {
                    guard let gui = GUIIdentity(client: client, package: package),
                          owner == nil || owner == gui else { return failure("退出请求与当前菜单程序不符") }
                }
                beginStop()
                let response = service.handle(request, progress: progress)
                let preferencesOnly = response.layeredStatus?.route == .ok &&
                    response.layeredStatus?.externalProtection == .ok &&
                    response.state?.tailscalePreferenceLease != nil
                let cleaned = response.success || preferencesOnly
                let explicit = request.shutdownIntent.map { [.userMenu, .emergencyRecovery, .uninstall].contains($0) } ?? false
                guard let final = Self.encode(response) else { endStop(); return failure("后台响应编码失败") }
                if cleaned { invalidateWatch() }
                guard cleaned && explicit else {
                    endStop()
                    return Reply(final)
                }
                return Reply(final) { [self] written in
                    guard written else { endStop(); return }
                    if let listener, FileIdentity(Installation.socket) == listener { _ = Darwin.unlink(Installation.socket) }
                    exit(EXIT_SUCCESS)
                }
            }
        }
        let response = service.handle(request, isCurrent: { [self] in current(ticket) }, progress: progress)
        return Reply(Self.encode(response) ?? "{}")
    }
}

if CommandLine.arguments.dropFirst().elementsEqual(["--check-dns-identity"]) {
    guard geteuid() == 0, HelperPackage(checkingOnly: true) != nil,
          SplitDNSWorker.checkIdentity() else { exit(77) }
    print("已验证 DNS 子进程降权和配置读取，UID \(getuid())。")
    exit(0)
}
if CommandLine.arguments.dropFirst().elementsEqual([SplitDNSWorker.mode]) {
    guard geteuid() == 0, HelperPackage(checkingOnly: false) != nil else { exit(77) }
    exit(SplitDNSWorker.runChild())
}

let checkingOnly = CommandLine.arguments.dropFirst().elementsEqual(["--check-package"])
guard (checkingOnly || (CommandLine.arguments.count == 1 && geteuid() == 0)),
      let package = HelperPackage(checkingOnly: checkingOnly) else {
    fputs("后台服务需要完整的正式安装包和系统启动权限。\n", stderr)
    exit(EXIT_FAILURE)
}
if checkingOnly {
    print("后台与菜单程序和恢复工具路径核对通过。未启动网络服务。")
    exit(EXIT_SUCCESS)
}
let service = HelperService(paths: .system, recoveryDirectory: package.recovery)
let session = HelperSession(service: service, package: package)
do {
    // Do not arm system rules unless the recovery socket can accept requests.
    // The service also checks the emergency hold and persisted guard choice.
    try UnixSocketTransport.serveWithPeer(path: Installation.socket, onListening: {
        session.listening()
    }) { line, client, emit in
        session.answer(line, client: client, emit: emit)
    }
} catch {
    fputs("tailscale-route-helper 启动失败：\(error.localizedDescription)\n", stderr)
    exit(1)
}
