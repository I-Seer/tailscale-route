import AppKit
import Combine
import TailscaleRouteCore
import Network
import SwiftUI

/// Owns the model so every termination path (menu, ⌘Q, Dock, logout,
/// restart) goes through the same cleanup instead of bypassing it.
@MainActor
final class AppDelegate: NSObject, NSApplicationDelegate {
    let model = AppModel()
    private var powerOffObserver: NSObjectProtocol?
    private var terminateSource: DispatchSourceSignal?
    private var item: NSStatusItem?
    private let panel = NSPopover()
    private var changes: AnyCancellable?

    @objc private func quitAndRestore() { model.quitApp() }

    private func makeQuitItem() -> NSMenuItem {
        let quit = NSMenuItem(title: "退出并恢复网络", action: #selector(quitAndRestore), keyEquivalent: "q")
        quit.target = self
        quit.isEnabled = !model.isQuitting
        return quit
    }

    private func installShortcuts() {
        let menu = NSMenu()
        let app = NSMenu(title: "tailscale-route")
        app.addItem(makeQuitItem())
        let item = NSMenuItem(); item.submenu = app; menu.addItem(item)
        let edit = NSMenu(title: "编辑")
        for (title, action, key) in [("剪切", #selector(NSText.cut(_:)), "x"),
                                     ("复制", #selector(NSText.copy(_:)), "c"),
                                     ("粘贴", #selector(NSText.paste(_:)), "v"),
                                     ("全选", #selector(NSText.selectAll(_:)), "a")] {
            edit.addItem(withTitle: title, action: action, keyEquivalent: key)
        }
        let editItem = NSMenuItem(); editItem.submenu = edit; menu.addItem(editItem)
        NSApp.mainMenu = menu
    }

    @objc private func togglePanel() {
        guard let button = item?.button else { return }
        if NSApp.currentEvent?.type == .rightMouseUp || NSApp.currentEvent?.modifierFlags.contains(.control) == true {
            let menu = NSMenu()
            menu.autoenablesItems = false
            let show = NSMenuItem(title: "打开分流面板", action: #selector(showPanel), keyEquivalent: "")
            show.target = self
            menu.addItem(show)
            menu.addItem(.separator())
            menu.addItem(makeQuitItem())
            menu.popUp(positioning: nil, at: NSPoint(x: 0, y: button.bounds.minY), in: button)
            return
        }
        if panel.isShown { panel.performClose(nil); return }
        showPanel()
    }

    @objc private func showPanel() {
        guard let button = item?.button else { return }
        if panel.contentViewController == nil {
            panel.contentViewController = NSHostingController(rootView: MenuBarView(model: model))
        }
        NSApp.activate(ignoringOtherApps: true)
        panel.show(relativeTo: button.bounds, of: button, preferredEdge: .minY)
        panel.contentViewController?.view.window?.makeKey()
    }

    func applicationDidFinishLaunching(_ notification: Notification) {
        // Do not enable PF until AppKit has actually created a usable status item.
        let status = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
        guard let button = status.button else { exit(1) }
        item = status
        button.target = self
        button.action = #selector(togglePanel)
        button.sendAction(on: [.leftMouseUp, .rightMouseUp])
        installShortcuts()
        button.toolTip = "tailscale-route"
        panel.behavior = .transient
        panel.animates = false
        let image = NSImage(systemSymbolName: "arrow.triangle.branch", accessibilityDescription: "tailscale-route")
        image?.isTemplate = true
        button.image = image
        button.title = image == nil ? "TR" : ""
        changes = model.$quitFailureMessage.removeDuplicates().sink { [weak self] message in
            guard message != nil else { return }
            Task { @MainActor in
                guard let self, self.model.quitFailureMessage != nil, !self.panel.isShown else { return }
                self.showPanel()
            }
        }

        signal(SIGTERM, SIG_IGN)
        let source = DispatchSource.makeSignalSource(signal: SIGTERM, queue: .main)
        source.setEventHandler { [weak self] in
            Task { @MainActor in self?.model.quitApp() }
        }
        source.resume()
        terminateSource = source
        powerOffObserver = NSWorkspace.shared.notificationCenter.addObserver(
            forName: NSWorkspace.willPowerOffNotification,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            MainActor.assumeIsolated { self?.model.systemWillPowerOff() }
        }
        model.start()
    }

    func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
        model.terminationReply()
    }
}

enum AppOperation: Equatable {
    case route(HelperAction)
    case externalProtectionReconcile
    case listUpdate
    case preview
    case domainRefresh

    var isRouteMutation: Bool {
        switch self {
        case .route(let action):
            return [.enable, .reapply, .pause, .shutdown, .restoreDefault].contains(action)
        case .domainRefresh:
            return OperationStatePolicy.domainRefresh.isRouteMutation
        case .externalProtectionReconcile:
            return true
        case .listUpdate, .preview:
            return false
        }
    }
}

struct DomainRefreshState: Equatable {
    var lastAttemptAt: Date?
    var lastSuccessAt: Date?
    var nextRefreshAt: Date?
    var failureCount = 0
    var resolvedIPv4Count = 0
    var resolvedIPv6Count = 0
    var lastError: String?
    var pending = false
}

struct ChinaListRefreshState: Equatable {
    var isRefreshing = false
    var lastSuccessAt: Date?
    var lastError: String?
    var warning: String?
    var manualUpdateRequired = false
}

@MainActor
final class AppModel: ObservableObject {
    @Published private(set) var report: DiagnosticReport? {
        didSet { detectedDirectRouteCount = Self.directRouteCount(in: report) }
    }
    /// Recomputed only when a new report arrives instead of on every
    /// SwiftUI body evaluation (the route table can hold thousands of rows).
    private(set) var detectedDirectRouteCount = 0
    @Published private(set) var routeState = PersistedRouteState()
    @Published private(set) var configuration: TailscaleRouteConfiguration
    @Published private(set) var isRefreshing = false
    @Published private(set) var isOperating = false
    @Published private(set) var activeOperation: AppOperation?
    @Published private(set) var lastMessage: String?
    @Published private(set) var routeProgress: RouteProgress?
    @Published private(set) var listProgress: RouteProgress?
    @Published private(set) var targetList: DesiredRouteList?
    @Published private(set) var layeredStatus: LayeredOperationStatus?
    @Published private(set) var domainRefreshState = DomainRefreshState()
    @Published private(set) var chinaListRefreshState = ChinaListRefreshState()
    @Published private(set) var routePlanPreview: RoutePlanPreview?
    @Published private(set) var connectivityReport: ConnectivityDiagnosticReport?
    @Published private(set) var routeExplanation: RouteExplanation?
    @Published private(set) var isCheckingConnectivity = false
    /// True from the moment the user asks to quit until the App terminates or
    /// the user cancels. Blocks new background operations.
    @Published private(set) var isQuitting = false
    /// Set when quit cleanup did not complete; drives the "quit anyway?" dialog.
    @Published var quitFailureMessage: String?
    /// Once true, applicationShouldTerminate lets the App exit immediately.
    private var terminationApproved = false
    private var systemPoweringOff = false
    /// 防直连保护 status from the route engine; nil until the first successful read.
    @Published private(set) var killSwitchStatus: KillSwitchStatus?
    @Published private(set) var killSwitchRequestInFlight = false

    private let paths = TailscaleRoutePaths.user
    private let store: AtomicStore
    private let engine = RouteSession()
    private var connectionTask: Task<Void, Never>?
    @Published private(set) var connected = false
    @Published private(set) var startupError: String?
    private let networkMonitor: NetworkChangeMonitor
    private var networkChangeGeneration = 0
    private var sessionGeneration = 0
    private var running = false
    private var quitAttempt = UUID()
    @Published private(set) var canForceQuit = false
    private var networkReconcileTask: Task<Void, Never>?
    private var periodicReconcileTask: Task<Void, Never>?
    private var killSwitchPollTask: Task<Void, Never>?
    @Published private(set) var recoverOnMenuExit = false
    @Published private(set) var updatingExitChoice = false
    private var needsGuardSessionHandshake = true
    private var serviceInode: ino_t?

    private var currentSocket: ino_t? {
        var attributes = stat()
        return lstat("/var/run/tailscale-route-helper.sock", &attributes) == 0 ? attributes.st_ino : nil
    }

    /// Never undo an explicit recovery just because a poll loses its peer.
    private func lostConnection(_ message: String) {
        connected = false
        killSwitchStatus = nil
        needsGuardSessionHandshake = true
        let file = TailscaleRoutePaths.system.root.appendingPathComponent("kill-switch.json")
        if let data = try? Data(contentsOf: file),
           let state = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
           state["suspendedAfterUserQuit"] as? Bool == true {
            startupError = "网络保护已主动停止。需要重新启动时，请点「重新连接」。"
        } else if startupError == nil {
            lastMessage = message
            connect()
        }
    }
    private var killSwitchPollInFlight = false
    private var networkRetryAttempt = 0
    private var networkRetryPaused = false
    private var automaticNetworkReconcileInFlight = false
    private var externalProtectionReapplyInFlight = false
    private var externalProtectionRetryAttempt = 0
    private var domainRefreshTask: Task<Void, Never>?
    private var externalProtectionReconcileTask: Task<Void, Never>?
    private var pendingDomainRefresh = false
    private var pendingStatusRefresh = false
    private var pendingExternalProtectionReconcile = false
    private var pendingExternalProtectionRequiresAutoFollow = false
    private var networkReapplyPending = false
    private var pendingNetworkChangeReason: NetworkChangeReason?
    private var suppressRouteEventsUntil: Date?
    private var lastTrustedRouteState = PersistedRouteState()
    private var lastTrustedReport: DiagnosticReport?
    private var lastTrustedTargetList: DesiredRouteList?
    private var lastExternalSnapshotKey: ExternalNetworkSnapshotKey?

    var isBusy: Bool {
        isRefreshing || activeOperation != nil
    }

    init() {
        // UI drafts and the service's committed policy have distinct files.
        // A manual edit must not race a transaction writing its enabled bit.
        let system = AtomicStore(paths: .system)
        let drafts = AtomicStore(paths: .user)
        self.store = drafts
        var saved = FileManager.default.fileExists(atPath: drafts.paths.config.path)
            ? drafts.loadConfiguration() : system.loadConfiguration()
        saved.domainNames = Array(Set(saved.domainNames.map(Self.canonicalRoutingDomain))).sorted()
        self.configuration = saved
        self.lastTrustedRouteState = system.loadState()
        self.networkMonitor = NetworkChangeMonitor()
        self.lastTrustedTargetList = try? system.read(DesiredRouteList.self, from: system.paths.desiredMetadata)
        self.targetList = self.lastTrustedTargetList
    }

    func start() {
        guard !running, !isQuitting else { return }
        running = true
        networkMonitor.onChange = { [weak self] reason in
            self?.networkDidStabilize(reason: reason)
        }
        // Startup recovery is an explicit protection task. The status request
        // itself remains read-only; only this follow-up may reconcile routes
        // or temporary Tailscale preferences.
        networkMonitor.start()
        connect()
    }

    func connect() {
        guard !isQuitting, connectionTask == nil else { return }
        startupError = nil
        let session = sessionGeneration
        connectionTask = Task { @MainActor [weak self] in
            guard let self else { return }
            defer { connectionTask = nil }
            do {
                try await engine.connect()
                guard !isQuitting, sessionGeneration == session else { return }
                let reply = await engine.send(HelperRequest(action: .beginGuardSession, recoverOnMenuExit: recoverOnMenuExit), timeout: 6)
                guard !isQuitting, sessionGeneration == session else { return }
                guard reply.success else { throw RouteSession.Failure(reply.message) }
                connected = true
                serviceInode = currentSocket
                needsGuardSessionHandshake = false
                killSwitchStatus = reply.killSwitch
                refresh(reconcileExternalProtection: true)
                startDomainRefreshLoop()
                startPeriodicReconciliationLoop()
                startKillSwitchPollLoop()
            } catch {
                guard !isQuitting, sessionGeneration == session else { return }
                startupError = error.localizedDescription
                connected = false
                lastMessage = error.localizedDescription
            }
        }
    }

    var state: AppState {
        if isOperating { return .applying }
        if routeState.lifecycle == .networkChanging { return .networkChanging }
        if routeState.lifecycle == .error || !(report?.errors.isEmpty ?? true) { return .error }
        switch routeState.lifecycle {
        case .enabled: return .enabled
        case .partial: return .partial
        case .paused: return .paused
        case .applying: return .applying
        case .networkChanging: return .networkChanging
        case .error: return .error
        case .unavailable: return .unavailable
        case .disabled: return .disabled
        }
    }

    func showLog() {
        let serviceLog = TailscaleRouteLogger(paths: .system).logURL
        NSWorkspace.shared.open(FileManager.default.isReadableFile(atPath: serviceLog.path) ? serviceLog : logger.logURL)
    }

    private static func directRouteCount(in report: DiagnosticReport?) -> Int {
        guard let report,
              let gateway = report.snapshot.gateway,
              let physicalInterface = report.snapshot.physicalInterface
        else { return 0 }
        return Set(report.actualRoutes.compactMap { route -> String? in
            guard route.destination != "default",
                  route.interfaceName == physicalInterface,
                  route.gateway == gateway,
                  let canonical = IPv4CIDR.canonical(route.destination)
            else { return nil }
            return canonical
        }).count
    }

    /// Read the current Helper snapshot. Automatic route writes are opt-in and
    /// are reserved for an explicit network-change reconciliation path; timer
    /// and route-monitor refreshes must remain read-only.
    func refresh(
        reconcileExternalProtection: Bool = false,
        allowAutomaticReconcile: Bool = false
    ) {
        guard !isQuitting, connected else { return }
        guard !isRefreshing else {
            pendingStatusRefresh = true
            return
        }
        guard activeOperation == nil else {
            pendingStatusRefresh = true
            return
        }
        isRefreshing = true
        let session = sessionGeneration
        Task { [weak self] in
            guard let self, session == sessionGeneration else { return }
            let request = HelperRequest(action: .status, configuration: configuration)
            do {
                let response = await engine.send(request)
                guard session == sessionGeneration else { return }
                guard response.helperProtocolVersion != nil else {
                    isRefreshing = false
                    lostConnection(response.message)
                    return
                }
                apply(response: response, for: .status)
                rememberTrustedSnapshot()
                lastMessage = response.message
                let externalDetectionIsReliable = !(response.report?.warnings.contains {
                    $0.hasPrefix("外接网段检测失败：")
                } ?? true)
                let currentExternalSnapshotKey: ExternalNetworkSnapshotKey?
                if externalDetectionIsReliable,
                   let externalNetworks = response.report?.externalDirectNetworks
                {
                    currentExternalSnapshotKey = ExternalNetworkSnapshotKey(networks: externalNetworks)
                } else {
                    currentExternalSnapshotKey = nil
                }
                let externalNetworksChanged = currentExternalSnapshotKey != nil
                    && lastExternalSnapshotKey != nil
                    && currentExternalSnapshotKey != lastExternalSnapshotKey
                if let currentExternalSnapshotKey {
                    lastExternalSnapshotKey = currentExternalSnapshotKey
                }
                let routesAreActive = routeState.lifecycle == .enabled
                    || routeState.lifecycle == .partial
                    || routeState.lifecycle == .networkChanging
                    || (!routeState.managedRoutes.isEmpty && routeState.lifecycle != .paused && routeState.lifecycle != .disabled)
                let automaticExternalReconcile = allowAutomaticReconcile
                    && configuration.autoFollowNetwork
                    && externalNetworksChanged
                    && routesAreActive
                if (reconcileExternalProtection || automaticExternalReconcile),
                   currentExternalSnapshotKey != nil
                {
                    if automaticExternalReconcile { externalProtectionRetryAttempt = 0 }
                    scheduleExternalProtectionReapply(
                        requireAutoFollow: automaticExternalReconcile
                    )
                }
                // A missing/failed snapshot isn't evidence that all routes
                // vanished. Only compare a fresh physical-network reading.
                let current = response.report
                let canCompare = response.state != nil && current?.errors.isEmpty == true
                    && current?.snapshot.physicalInterface != nil && current?.snapshot.gateway != nil
                let scheduledNetworkReconcile = canCompare && allowAutomaticReconcile
                    && scheduleReapplyIfNetworkChanged()
                if !scheduledNetworkReconcile, canCompare, let current {
                    // Legacy endpoint pins are retained only for cleanup.
                    // They are no longer part of the desired route set.
                    var owned = routeState
                    owned.managedExitNodeEndpointRoutes = []
                    let missingRoutes = RouteDriftDetector.missingOwnedRoutes(
                        state: owned,
                        actualRoutes: current.actualRoutes,
                        actualIPv6Routes: current.actualIPv6Routes
                    )
                    if allowAutomaticReconcile,
                       !missingRoutes.isEmpty,
                       configuration.autoFollowNetwork,
                       !networkRetryPaused
                    {
                        routeState.lifecycle = .networkChanging
                        lastMessage = "检测到受管路由漂移，准备对账：\(missingRoutes.prefix(3).joined(separator: "、"))"
                        scheduleNetworkReconcile(
                            reason: "检测到受管路由缺失或网关/接口不匹配",
                            delay: .seconds(2),
                            resetRetryCount: true
                        )
                    } else {
                        if !missingRoutes.isEmpty, networkRetryPaused {
                            lastMessage = "自动路由写入已暂停；发现路由漂移，等待新的网络变化后再试"
                        } else if !missingRoutes.isEmpty, !allowAutomaticReconcile {
                            lastMessage = "检测到受管路由漂移；本次仅做只读核对，未写入路由"
                        } else if !missingRoutes.isEmpty {
                            lastMessage = "检测到受管路由漂移；自动跟随已关闭，未写入路由"
                        } else {
                            // No route drift and no external-key change: the
                            // network event remains a read-only observation.
                        }
                    }
                }
            }
            isRefreshing = false
            if networkReapplyPending, activeOperation == nil {
                networkReapplyPending = false
                let reason = pendingNetworkChangeReason ?? .systemConfigurationChanged
                pendingNetworkChangeReason = nil
                networkDidStabilize(reason: reason)
            }
            if pendingExternalProtectionReconcile, activeOperation == nil {
                let requireAutoFollow = pendingExternalProtectionRequiresAutoFollow
                pendingExternalProtectionReconcile = false
                pendingExternalProtectionRequiresAutoFollow = false
                scheduleExternalProtectionReapply(requireAutoFollow: requireAutoFollow)
            } else if pendingDomainRefresh, activeOperation == nil {
                pendingDomainRefresh = false
                requestDomainRefresh(force: true)
            } else if pendingStatusRefresh, activeOperation == nil {
                pendingStatusRefresh = false
                refresh()
            }
        }
    }

    func enable() { perform(.enable) }
    func reapply() { perform(.reapply) }
    func preview() { perform(.preview) }
    func pause() { perform(.pause) }

    // MARK: - 防直连保护

    func setMenuExitRecovery(_ enabled: Bool) {
        guard connected, !isQuitting, !updatingExitChoice else { return }
        updatingExitChoice = true
        let session = sessionGeneration
        Task {
            defer { updatingExitChoice = false }
            let result = await engine.send(HelperRequest(action: .beginGuardSession, recoverOnMenuExit: enabled), timeout: 6)
            guard sessionGeneration == session else { return }
            guard result.success else { lastMessage = "未确认强制退出设置。\(result.message)"; return }
            recoverOnMenuExit = enabled
        }
    }

    func setKillSwitchEnabled(_ enabled: Bool) {
        sendKillSwitchRequest(enabled ? .enableKillSwitch : .disableKillSwitch)
    }



    func setRejectedConnectionLogging(_ enabled: Bool) {
        sendKillSwitchRequest(enabled ? .enableRejectedConnectionLog : .disableRejectedConnectionLog)
    }

    /// Kill-switch requests bypass the route-operation queue: they are fast,
    /// independent of route state, and must work while the network is blocked.
    private func sendKillSwitchRequest(_ action: HelperAction) {
        guard !isQuitting, connected else { return }
        let isPoll = action == .killSwitchStatus || action == .beginGuardSession
        if isPoll {
            guard !killSwitchPollInFlight, !killSwitchRequestInFlight else { return }
            killSwitchPollInFlight = true
        } else {
            guard !killSwitchRequestInFlight else { return }
            killSwitchRequestInFlight = true
        }
        let session = sessionGeneration
        Task { @MainActor [weak self] in
            guard let self else { return }
            defer {
                if isPoll { self.killSwitchPollInFlight = false } else { self.killSwitchRequestInFlight = false }
            }
            guard session == sessionGeneration else { return }
            do {
                let response = await self.engine.send(HelperRequest(action: action, recoverOnMenuExit: action == .beginGuardSession ? recoverOnMenuExit : nil))
                guard session == sessionGeneration else { return }
                if response.helperProtocolVersion == nil, isPoll {
                    lostConnection(response.message)
                    return
                }
                if let status = response.killSwitch, self.killSwitchStatus != status {
                    self.killSwitchStatus = status
                }
                if action == .beginGuardSession && response.success {
                    self.serviceInode = self.currentSocket
                    self.needsGuardSessionHandshake = false
                }
                if !isPoll { self.lastMessage = response.message }
            }
        }
    }

    private func startKillSwitchPollLoop() {
        guard killSwitchPollTask == nil else { return }
        killSwitchPollTask = Task { @MainActor [weak self] in
            while !Task.isCancelled {
                if let self, self.connected {
                    if self.currentSocket != self.serviceInode { self.lostConnection("网络服务已重启，正在核对状态…") }
                    else { self.sendKillSwitchRequest(self.needsGuardSessionHandshake ? .beginGuardSession : .killSwitchStatus) }
                }
                do {
                    try await Task.sleep(for: .seconds(3))
                } catch {
                    return
                }
            }
        }
    }
    func restoreDefault() { perform(.restoreDefault) }

    /// One-click test: refresh the route status and run the layered
    /// connectivity check against the targets configured in settings.
    func runOneClickTest() {
        refresh()
        let settings = configuration.connectivityTest
        let urlText = settings.url.trimmingCharacters(in: .whitespacesAndNewlines)
        checkConnectivity(
            target: settings.address,
            tcpPort: (1...65535).contains(settings.port) ? settings.port : nil,
            httpURL: urlText.isEmpty ? nil : URL(string: urlText)
        )
    }

    /// Saves the resolver list for temporary domains. Returns an error
    /// message for invalid input; empty input restores the defaults.
    func saveDNSServers(_ text: String) -> String? {
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        let parsed = TailscaleRouteConfiguration.normalizedDNSServers([trimmed])
        if !trimmed.isEmpty, parsed.isEmpty {
            return "请输入有效的 IPv4 地址，多个用逗号分隔（最多 4 个）"
        }
        configuration.dnsServers = parsed.isEmpty ? DirectDNSDomainResolver.defaultServers : parsed
        try? store.saveConfiguration(configuration)
        lastMessage = "域名解析 DNS 已设为 \(configuration.effectiveDNSServers.joined(separator: ", "))；正在重新解析临时域名"
        requestDomainRefresh(force: true)
        return nil
    }

    /// Saves the one-click test targets. Returns an error message for invalid input.
    func saveConnectivityTest(address: String, port: String, url: String) -> String? {
        let address = address.trimmingCharacters(in: .whitespacesAndNewlines)
        let url = url.trimmingCharacters(in: .whitespacesAndNewlines)
        // The layered check works on an IPv4 address (route get / ARP / TCP).
        guard address.split(separator: ".", omittingEmptySubsequences: false).count == 4,
              IPv4CIDR.parseAddress(address) != nil
        else { return "测试地址需为 IPv4 地址，例如 1.1.1.1" }
        guard let portValue = Int(port.trimmingCharacters(in: .whitespaces)), (1...65535).contains(portValue) else {
            return "端口需为 1–65535"
        }
        if !url.isEmpty {
            guard let parsed = URL(string: url), let scheme = parsed.scheme?.lowercased(),
                  scheme == "http" || scheme == "https", parsed.host != nil
            else { return "URL 需以 http:// 或 https:// 开头" }
        }
        configuration.connectivityTest = ConnectivityTestSettings(address: address, port: portValue, url: url)
        try? store.saveConfiguration(configuration)
        lastMessage = "测试目标已保存"
        return nil
    }

    func checkConnectivity(target: String, tcpPort: Int?, httpURL: URL?) {
        guard !isCheckingConnectivity else { return }
        isCheckingConnectivity = true
        let actualRoutes = report?.actualRoutes ?? []
        let desiredTargets = report?.managedTargets ?? []
        let savedState = routeState
        Task { @MainActor [weak self] in
            let service = ConnectivityDiagnosticService()
            let results = await Task.detached(priority: .utility) {
                let connectivity = service.run(target: target, tcpPort: tcpPort, httpURL: httpURL)
                let kernelSelection: RouteEntry?
                if IPv4CIDR.parseAddress(target) != nil {
                    let lookup = ProcessCommandRunner().run("/sbin/route", arguments: ["-n", "get", target])
                    kernelSelection = lookup.succeeded ? RouteOutputParser.parseRouteGetEntry(lookup.stdout) : nil
                } else {
                    kernelSelection = nil
                }
                let explanation = RouteExplanationService.explain(
                    address: target,
                    actualRoutes: actualRoutes,
                    desiredTargets: desiredTargets,
                    state: savedState,
                    kernelSelection: kernelSelection
                )
                return (connectivity, explanation)
            }.value
            guard let self else { return }
            self.connectivityReport = results.0
            self.routeExplanation = results.1
            self.isCheckingConnectivity = false
        }
    }

    // MARK: - 退出

    /// Explicit menu quit (including its keyboard shortcut) preempts background work.
    func quitApp() {
        guard !isQuitting else { return }
        guard running else { terminate(); return }
        beginQuitting()
        Task { @MainActor [weak self] in
            await self?.runQuitCleanup(interactive: true)
        }
    }

    func retryQuit() {
        guard isQuitting else { return quitApp() }
        quitFailureMessage = nil
        Task { @MainActor [weak self] in
            await self?.runQuitCleanup(interactive: true)
        }
    }

    /// Explicit last resort. The standalone recovery mode does not need a live UI.
    func forceQuit() {
        quitAttempt = UUID()
        quitFailureMessage = nil
        logger.warning("用户选择在清理未完成时退出 App")
        terminate()
    }

    func cancelQuit() {
        quitFailureMessage = nil
        isQuitting = false
        canForceQuit = false
        routeProgress = nil
        isOperating = false
        if activeOperation == .route(.shutdown) { activeOperation = nil }
        lastMessage = "已取消退出"
        needsGuardSessionHandshake = true // the attempted quit may already have ended protection
        if !connected { connect(); return }
        startDomainRefreshLoop()
        startPeriodicReconciliationLoop()
        startKillSwitchPollLoop()
        refresh()
    }

    func systemWillPowerOff() {
        systemPoweringOff = true
    }

    /// Called from applicationShouldTerminate.
    func terminationReply() -> NSApplication.TerminateReply {
        if terminationApproved || !running { return .terminateNow }
        if isQuitting { return systemPoweringOff ? .terminateNow : .terminateCancel }
        if !systemPoweringOff {
            quitApp()
            return .terminateCancel  // terminate() requests again after verified cleanup
        }
        beginQuitting()
        Task { @MainActor [weak self] in
            await self?.runQuitCleanup(interactive: false)
            NSApplication.shared.reply(toApplicationShouldTerminate: true)
        }
        return .terminateLater
    }

    private var logger: TailscaleRouteLogger { TailscaleRouteLogger(paths: paths) }

    private func beginQuitting() {
        isQuitting = true
        connectionTask?.cancel()
        sessionGeneration &+= 1
        networkChangeGeneration &+= 1
        isRefreshing = false
        domainRefreshState.pending = false
        chinaListRefreshState.isRefreshing = false
        listProgress = nil
        automaticNetworkReconcileInFlight = false
        externalProtectionReapplyInFlight = false
        quitFailureMessage = nil
        // Stop timers so no new network operation starts while quitting. The
        // network monitor keeps running (NWPathMonitor cannot restart after
        // cancel); its events are ignored while isQuitting.
        domainRefreshTask?.cancel()
        domainRefreshTask = nil
        externalProtectionReconcileTask?.cancel()
        externalProtectionReconcileTask = nil
        periodicReconcileTask?.cancel()
        periodicReconcileTask = nil
        killSwitchPollTask?.cancel()
        killSwitchPollTask = nil
        networkReconcileTask?.cancel()
        networkReconcileTask = nil
        networkReapplyPending = false
        pendingDomainRefresh = false
        pendingStatusRefresh = false
        pendingExternalProtectionReconcile = false
        lastMessage = "正在退出…"
    }

    private func runQuitCleanup(interactive: Bool) async {
        // Submit immediately. The route engine cancels stale mutations and
        // drains an active transaction without racing its ownership ledger.
        let started = ProcessInfo.processInfo.systemUptime
        let attempt = UUID()
        quitAttempt = attempt
        canForceQuit = false
        Task { @MainActor [weak self] in
            try? await Task.sleep(for: .seconds(8))
            guard let self, self.quitAttempt == attempt, self.isQuitting else { return }
            self.canForceQuit = true
        }
        activeOperation = .route(.shutdown)
        isOperating = true
        routeProgress = nil
        lastMessage = "正在请求恢复网络…"
        let outcome = await requestShutdown(intent: interactive ? .userMenu : .sessionEnded, attempt: attempt)
        guard quitAttempt == attempt else { return }
        quitAttempt = UUID()
        canForceQuit = false
        logger.info(String(format: "退出清理响应耗时 %.2f 秒", ProcessInfo.processInfo.systemUptime - started))
        routeProgress = nil
        isOperating = false
        activeOperation = nil

        switch outcome {
        case .cleaned(let notice):
            if let notice { logger.warning("退出：\(notice)") }
            if interactive {
                if await engine.isRegistered() { await engine.unregister() }
                terminate()
            } else {
                prepareForTermination()
            }
        case .failed(let reason):
            logger.error("退出清理未完成：\(reason)")
            if interactive {
                lastMessage = "退出清理未完成：\(reason)"
                quitFailureMessage = reason
            } else {
                prepareForTermination()
            }
        }
    }

    private enum ShutdownOutcome {
        /// Managed routes and hosts pins were removed. `notice` carries a
        /// non-blocking issue (for example Tailscale preferences that will be
        /// restored on the next launch).
        case cleaned(notice: String?)
        case failed(String)
    }

    private static var hasCleanupRecords: Bool {
        let root = TailscaleRoutePaths.system
        let store = AtomicStore(paths: root)
        if FileManager.default.fileExists(atPath: root.lastSuccess.path),
           (try? store.read(PersistedRouteState.self, from: root.lastSuccess)) == nil { return true }
        let state = store.loadState()
        if let data = try? Data(contentsOf: root.root.appendingPathComponent("resolved-domain-routes.json")),
           (try? JSONSerialization.jsonObject(with: data) as? [Any])?.isEmpty != true { return true }
        return FileManager.default.fileExists(atPath: "/var/run/tailscale-route-trusted-pf.json")
            || FileManager.default.fileExists(atPath: root.root.appendingPathComponent("trusted-exit-intent.json").path)
            || !state.managedRoutes.isEmpty || !state.managedIPv6Routes.isEmpty || !state.managedDNSServerRoutes.isEmpty
            || !state.managedExitNodeEndpointRoutes.isEmpty || !state.managedExternalGatewayRoutes.isEmpty
            || !state.pendingExternalRouteRestorations.isEmpty || state.tailscalePreferenceLease != nil
            || !state.managedDomainIPv4Routes.isEmpty || !state.managedDomainIPv6Routes.isEmpty
    }

    private func requestShutdown(intent: HelperShutdownIntent, attempt token: UUID) async -> ShutdownOutcome {
        if intent == .userMenu && (!connected || currentSocket == nil) {
            // Do not arm a new guard session just to quit. Contact the
            // service without the startup handshake if cleanup is required.
            let registered = await engine.isRegistered()
            if !Self.hasCleanupRecords && (!registered || (currentSocket == nil && startupError != nil)) {
                return .cleaned(notice: nil)
            }
            try? await engine.connect()
        }
        let response = await engine.send(
            HelperRequest(action: .shutdown, configuration: configuration, shutdownIntent: intent),
            timeout: intent == .userMenu ? 15 : 8
        ) { [weak self] progress in
            Task { @MainActor in
                guard let self, self.quitAttempt == token else { return }
                self.routeProgress = progress
                self.lastMessage = progress.message
            }
        }
        apply(response: response, for: .pause)
        rememberTrustedSnapshot()
        if response.success { return .cleaned(notice: nil) }
        if response.layeredStatus?.route == .ok && response.layeredStatus?.externalProtection == .ok
            && response.state?.tailscalePreferenceLease != nil { return .cleaned(notice: response.message) }
        return .failed(response.message)
    }

    private func prepareForTermination() {
        terminationApproved = true
        networkMonitor.stop()
    }

    private func terminate() {
        prepareForTermination()
        NSApplication.shared.terminate(nil)
    }

    private var shouldRefreshConfiguredDomains: Bool {
        let routesAreActive = routeState.lifecycle == .enabled
            || routeState.lifecycle == .partial
            || routeState.lifecycle == .networkChanging
        return routesAreActive && !configuration.domainNames.isEmpty && !networkRetryPaused
    }

    /// On-demand domain refresh. Resolved answers are pinned in /etc/hosts,
    /// so apps keep using the pinned addresses; re-resolving every 30 s only
    /// churned routes (and could cut connections to rotated-out CDN IPs).
    /// A refresh now runs when it is due: at startup, when the domain list
    /// changes (forced), as part of a physical route rebuild, and as a
    /// slow safety net every 30 minutes. Failures retry with
    /// backoff from 30 s up to 10 minutes.
    private static let domainRefreshInterval: Double = 30 * 60

    private func startDomainRefreshLoop() {
        guard domainRefreshTask == nil else { return }
        domainRefreshTask = Task { @MainActor [weak self] in
            while !Task.isCancelled {
                guard let self else { return }
                if let due = self.domainRefreshState.nextRefreshAt, Date() < due {
                    // Not due yet.
                } else {
                    self.requestDomainRefresh()
                }
                do {
                    try await Task.sleep(for: .seconds(15))
                } catch {
                    return
                }
            }
        }
    }

    private var domainRefreshDelay: Double {
        guard domainRefreshState.failureCount > 0 else { return Self.domainRefreshInterval }
        return min(600, 30 * pow(2, Double(min(domainRefreshState.failureCount - 1, 5))))
    }

    /// Edits may arrive while status is temporarily unavailable / applying. A forced
    /// refresh must not drop a queued deletion simply because this is the last domain.
    private var canApplyDomainEdits: Bool {
        guard routeState.lifecycle != .disabled, routeState.lifecycle != .paused else { return false }
        return [.enabled, .partial, .networkChanging, .applying].contains(routeState.lifecycle)
            || !routeState.managedRoutes.isEmpty || !routeState.managedIPv6Routes.isEmpty
            || !routeState.managedExitNodeEndpointRoutes.isEmpty || !routeState.managedDNSServerRoutes.isEmpty
    }

    private func requestDomainRefresh(force: Bool = false) {
        guard shouldRefreshConfiguredDomains || (force && canApplyDomainEdits) else {
            domainRefreshState.pending = false
            return
        }
        domainRefreshState.nextRefreshAt = Date().addingTimeInterval(domainRefreshDelay)
        guard activeOperation == nil, !isRefreshing else {
            pendingDomainRefresh = true
            domainRefreshState.pending = true
            return
        }
        pendingDomainRefresh = false
        domainRefreshState.pending = false
        domainRefreshState.lastAttemptAt = Date()
        perform(.domainRefresh, operation: .domainRefresh)
    }

    private func startPeriodicReconciliationLoop() {
        guard periodicReconcileTask == nil else { return }
        periodicReconcileTask = Task { @MainActor [weak self] in
            while !Task.isCancelled {
                do {
                    try await Task.sleep(for: .seconds(60))
                } catch {
                    return
                }
                guard let self,
                      !self.isBusy
                else { continue }
                // This loop is a read-only health snapshot. It must not turn a
                // stale/partial diagnostic or a self-generated route event into
                // a complete China-list reapply.
                self.refresh()
            }
        }
    }

    private func scheduleExternalProtectionReapply(
        delay: Duration = .seconds(2),
        requireAutoFollow: Bool = false
    ) {
        if requireAutoFollow, !configuration.autoFollowNetwork { return }
        guard externalProtectionReconcileTask == nil else {
            pendingExternalProtectionReconcile = true
            pendingExternalProtectionRequiresAutoFollow = pendingExternalProtectionRequiresAutoFollow || requireAutoFollow
            return
        }
        guard !isRefreshing, activeOperation == nil else {
            pendingExternalProtectionReconcile = true
            pendingExternalProtectionRequiresAutoFollow = pendingExternalProtectionRequiresAutoFollow || requireAutoFollow
            return
        }
        externalProtectionReconcileTask = Task { @MainActor [weak self] in
            do {
                try await Task.sleep(for: delay)
            } catch {
                return
            }
            guard let self else { return }
            self.externalProtectionReconcileTask = nil
            guard !requireAutoFollow || self.configuration.autoFollowNetwork else { return }
            guard !self.isBusy else {
                self.pendingExternalProtectionReconcile = true
                self.pendingExternalProtectionRequiresAutoFollow = self.pendingExternalProtectionRequiresAutoFollow || requireAutoFollow
                return
            }
            self.externalProtectionReapplyInFlight = true
            self.perform(.reconcileExternalProtection, operation: .externalProtectionReconcile)
        }
    }

    func addDomain(_ rawDomain: String) -> String? {
        let trimmed = rawDomain.trimmingCharacters(in: .whitespacesAndNewlines)
        if ManualIPRule.looksLikeIP(trimmed) {
            return addManualIP(trimmed)
        }
        let domain = Self.canonicalRoutingDomain(rawDomain)
        let root = WholeDomainRule.rootDomain(of: domain)
        let isWildcard = WholeDomainRule.isWildcard(domain)
        guard Self.isValidDomainName(root) else {
            return "请输入有效域名，例如 example.cn 或 *.example.cn"
        }
        let existing = configuration.domainNames.filter { WholeDomainRule.rootDomain(of: $0) == root }
        if existing.contains(where: WholeDomainRule.isWildcard) {
            return "*.\(root) 已在列表中，已覆盖它的所有子域名"
        }
        if !isWildcard, !existing.isEmpty {
            return "这个域名已经在列表中（包含对应的 www 子域名）"
        }

        // Adding `*.root` upgrades an existing plain `root` entry in place.
        let previousDomains = configuration.domainNames
        configuration.domainNames.removeAll { WholeDomainRule.rootDomain(of: $0) == root }
        configuration.domainNames.append(domain)
        configuration.domainNames.sort { WholeDomainRule.rootDomain(of: $0) < WholeDomainRule.rootDomain(of: $1) }
        do {
            try store.saveConfiguration(configuration)
        } catch {
            configuration.domainNames = previousDomains
            return "保存域名失败：\(error.localizedDescription)"
        }

        if canApplyDomainEdits {
            lastMessage = "正在把 \(domain) 加入本地网关分流…"
            requestDomainRefresh(force: true)
        } else {
            lastMessage = "已缓存 \(domain)；恢复分流时会一并应用"
            refresh()
        }
        return nil
    }

    func removeDomain(_ domain: String) {
        var next = configuration
        let canonicalDomain = Self.canonicalRoutingDomain(domain)
        next.domainNames.removeAll { Self.canonicalRoutingDomain($0) == canonicalDomain }
        guard next.domainNames != configuration.domainNames else { return }

        do {
            try store.saveConfiguration(next)
        } catch {
            lastMessage = "移除域名失败：\(error.localizedDescription)"
            return
        }
        configuration = next

        lastMessage = "已移除 \(domain)，正在更新分流…"
        if canApplyDomainEdits {
            requestDomainRefresh(force: true)
        } else {
            lastMessage = "已移除 \(domain)；当前未启用分流，旧路由清理将在恢复分流时执行"
            refresh()
        }
    }

    /// Single IPv4 addresses (or IPv4 CIDRs) entered in the temporary-split
    /// card. They live in `configuration.manualIPs` and are part of the full
    /// target list, so changes go through an incremental reapply.
    func addManualIP(_ rawValue: String) -> String? {
        let entry: String
        switch ManualIPRule.validate(rawValue) {
        case let .success(value): entry = value
        case let .failure(error): return error.message
        }
        guard !configuration.manualIPs.contains(where: { ManualIPRule.canonical($0) == entry }) else {
            return "\(entry) 已经在列表中"
        }
        let previous = configuration.manualIPs
        configuration.manualIPs.append(entry)
        do {
            try store.saveConfiguration(configuration)
        } catch {
            configuration.manualIPs = previous
            return "保存 IP 失败：\(error.localizedDescription)"
        }
        applyManualIPChange(message: "正在把 \(entry) 加入本地网关分流…", cachedMessage: "已缓存 \(entry)；恢复分流时会一并应用")
        return nil
    }

    func removeManualIP(_ value: String) {
        let previous = configuration.manualIPs
        let target = ManualIPRule.canonical(value) ?? value
        configuration.manualIPs.removeAll { (ManualIPRule.canonical($0) ?? $0) == target }
        guard configuration.manualIPs != previous else { return }
        do {
            try store.saveConfiguration(configuration)
        } catch {
            configuration.manualIPs = previous
            lastMessage = "移除 IP 失败：\(error.localizedDescription)"
            return
        }
        applyManualIPChange(
            message: "已移除 \(value)，正在更新分流…",
            cachedMessage: "已移除 \(value)；当前未启用分流，旧路由清理将在恢复分流时执行"
        )
    }

    private func applyManualIPChange(message: String, cachedMessage: String) {
        let hasManagedSplitRoutes = !routeState.managedRoutes.isEmpty
            || !routeState.managedIPv6Routes.isEmpty
            || !routeState.managedExitNodeEndpointRoutes.isEmpty
            || !routeState.managedDNSServerRoutes.isEmpty
        let routingNeedsApply = routeState.lifecycle == .enabled
            || routeState.lifecycle == .partial
            || routeState.lifecycle == .networkChanging
            || (hasManagedSplitRoutes && routeState.lifecycle != .paused && routeState.lifecycle != .disabled)
        if routingNeedsApply {
            lastMessage = message
            perform(.reapply)
        } else {
            lastMessage = cachedMessage
            refresh()
        }
    }

    private static func isValidDomainName(_ domain: String) -> Bool {
        guard !domain.isEmpty,
              domain.utf8.count <= 253,
              !domain.contains("..")
        else { return false }

        let labels = domain.split(separator: ".", omittingEmptySubsequences: false)
        guard labels.count >= 2 else { return false }
        return labels.allSatisfy { label in
            let bytes = Array(label.utf8)
            guard (1...63).contains(bytes.count),
                  isASCIIAlphaNumeric(bytes[0]),
                  isASCIIAlphaNumeric(bytes[bytes.count - 1])
            else { return false }
            return bytes.allSatisfy { isASCIIAlphaNumeric($0) || $0 == 45 }
        }
    }

    private static func canonicalRoutingDomain(_ rawDomain: String) -> String {
        // `*.example.cn` (whole domain) and `example.cn` / `www.example.cn`
        // (root plus www) are distinct entries for the same root.
        let root = WholeDomainRule.rootDomain(of: rawDomain)
        return WholeDomainRule.isWildcard(rawDomain) ? WholeDomainRule.wildcardPrefix + root : root
    }

    private static func isASCIIAlphaNumeric(_ byte: UInt8) -> Bool {
        (48...57).contains(byte) || (97...122).contains(byte) || (65...90).contains(byte)
    }

    func setAutoFollow(_ enabled: Bool) {
        configuration.autoFollowNetwork = enabled
        try? store.saveConfiguration(configuration)
        if !enabled {
            networkReconcileTask?.cancel()
            networkReconcileTask = nil
            networkReapplyPending = false
            pendingNetworkChangeReason = nil
            if pendingExternalProtectionRequiresAutoFollow {
                pendingExternalProtectionReconcile = false
                pendingExternalProtectionRequiresAutoFollow = false
            }
        }
        lastMessage = enabled ? "将自动跟随网络变化" : "已暂停自动跟随网络变化"
    }

    private func perform(_ action: HelperAction, operation requestedOperation: AppOperation? = nil) {
        guard !isQuitting, connected else { return }
        guard activeOperation == nil, !isRefreshing else {
            if requestedOperation == .domainRefresh {
                pendingDomainRefresh = true
                domainRefreshState.pending = true
            } else if requestedOperation == .externalProtectionReconcile {
                pendingExternalProtectionReconcile = true
                pendingExternalProtectionRequiresAutoFollow = pendingExternalProtectionRequiresAutoFollow || configuration.autoFollowNetwork
            }
            return
        }
        if action == .preview { routePlanPreview = nil }
        let operation = requestedOperation ?? {
            switch action {
            case .preview: return AppOperation.preview
            case .reconcileExternalProtection: return AppOperation.externalProtectionReconcile
            case .domainRefresh: return AppOperation.domainRefresh
            default: return AppOperation.route(action)
            }
        }()
        let isAutomaticNetworkAttempt = automaticNetworkReconcileInFlight && action == .reapply
        let isExternalProtectionAttempt = externalProtectionReapplyInFlight
            && action == .reconcileExternalProtection
        automaticNetworkReconcileInFlight = false
        externalProtectionReapplyInFlight = false
        activeOperation = operation
        isOperating = operation.isRouteMutation
        let initialProgress = RouteProgress(completed: 0, total: 100, message: actionMessage(action))
        if operation == .listUpdate {
            listProgress = initialProgress
        } else if operation.isRouteMutation {
            routeProgress = initialProgress
        }
        if operation == .listUpdate {
            chinaListRefreshState.isRefreshing = true
            chinaListRefreshState.lastError = nil
            chinaListRefreshState.warning = nil
        } else if operation != .domainRefresh {
            lastMessage = nil
        }
        let session = sessionGeneration
        Task { [weak self] in
            guard let self, session == sessionGeneration else { return }
            do {
                let response = await engine.send(HelperRequest(action: action, configuration: configuration)) { [weak self] progress in
                    Task { @MainActor in
                        guard let self, self.sessionGeneration == session else { return }
                        if operation == .listUpdate {
                            self.listProgress = progress
                        } else if operation.isRouteMutation {
                            self.routeProgress = progress
                        }
                    }
                }
                guard session == sessionGeneration else { return }
                apply(response: response, for: action)
                rememberTrustedSnapshot()
                if operation == .listUpdate {
                    chinaListRefreshState.isRefreshing = false
                    chinaListRefreshState.lastSuccessAt = Date()
                    chinaListRefreshState.lastError = nil
                    chinaListRefreshState.warning = response.operation?.warnings.first
                    chinaListRefreshState.manualUpdateRequired = false
                } else if operation != .domainRefresh {
                    lastMessage = response.message
                }
                if [.enable, .reapply, .pause, .shutdown, .restoreDefault, .reconcileExternalProtection].contains(action) {
                    suppressRouteEventsUntil = Date().addingTimeInterval(5)
                }
                if operation == .domainRefresh {
                    let domainResolutionSucceeded = response.layeredStatus?.domainResolution == .ok
                        || (response.layeredStatus == nil && response.success)
                    if domainResolutionSucceeded {
                        domainRefreshState.failureCount = 0
                        domainRefreshState.lastSuccessAt = Date()
                        domainRefreshState.lastError = nil
                    } else {
                        domainRefreshState.failureCount += 1
                        domainRefreshState.lastError = response.message
                    }
                    domainRefreshState.nextRefreshAt = Date().addingTimeInterval(domainRefreshDelay)
                    if let domainIPv6Count = response.domainIPv6Count {
                        domainRefreshState.resolvedIPv6Count = domainIPv6Count
                    }
                }
                if isAutomaticNetworkAttempt {
                    if !response.success && response.message.contains("网络仍在变化") {
                        scheduleNetworkRetry(reason: response.message)
                    } else {
                        networkRetryAttempt = 0
                    }
                }
                if isExternalProtectionAttempt {
                    let externalProtectionSucceeded = response.layeredStatus?.externalProtection == .ok
                        || (response.layeredStatus == nil && response.success)
                    if externalProtectionSucceeded {
                        externalProtectionRetryAttempt = 0
                    } else {
                        scheduleExternalProtectionRetry(reason: response.message)
                    }
                }
            }
            routeProgress = nil
            listProgress = nil
            isOperating = false
            activeOperation = nil
            if networkReapplyPending {
                networkReapplyPending = false
                // A stop request is explicit. Its route changes must not be
                // mistaken for a network change that schedules an auto-reapply.
                if action != .pause {
                    let reason = pendingNetworkChangeReason ?? .systemConfigurationChanged
                    pendingNetworkChangeReason = nil
                    networkDidStabilize(reason: reason)
                }
            }
            if pendingExternalProtectionReconcile {
                pendingExternalProtectionReconcile = false
                let requireAutoFollow = pendingExternalProtectionRequiresAutoFollow
                pendingExternalProtectionRequiresAutoFollow = false
                scheduleExternalProtectionReapply(requireAutoFollow: requireAutoFollow)
            } else if pendingDomainRefresh {
                pendingDomainRefresh = false
                requestDomainRefresh(force: true)
            } else if pendingStatusRefresh {
                pendingStatusRefresh = false
                refresh()
            }
        }
    }

    private func apply(response: HelperResponse, for action: HelperAction) {
        // Domain refresh owns only its domain counters and retry state in the
        // App. Its Helper response also contains a compatibility-shaped route
        // state/report, but applying those fields would overwrite the main
        // route, external-protection, and top-level status modules.
        if action != .domainRefresh {
            if let report = response.report {
                self.report = report
            } else if action == .pause {
                report = nil
            }
            if let state = response.state { routeState = state }
            if let targetList = response.targetList { self.targetList = targetList }
            if let layeredStatus = response.layeredStatus { self.layeredStatus = layeredStatus }
        }
        if let domainIPv4Count = response.domainIPv4Count {
            domainRefreshState.resolvedIPv4Count = domainIPv4Count
        }
        if let domainIPv6Count = response.domainIPv6Count {
            domainRefreshState.resolvedIPv6Count = domainIPv6Count
        }
        if action == .preview {
            routePlanPreview = response.planPreview
        }
        if let progress = response.progress {
            if [.enable, .reapply, .pause, .shutdown, .restoreDefault, .reconcileExternalProtection].contains(action) {
                routeProgress = progress
            }
        }
        if !response.success,
           let operation = response.operation,
           action != .domainRefresh
        {
            routeState.lifecycle = operation.state
            routeState.lastError = operation.lastError
        }
    }

    @discardableResult
    private func scheduleReapplyIfNetworkChanged() -> Bool {
        guard configuration.autoFollowNetwork,
              routeState.lifecycle == .enabled
                || routeState.lifecycle == .partial
                || routeState.lifecycle == .networkChanging
                || networkRetryPaused,
              let currentFingerprint = report?.snapshot.fingerprint,
              let lastFingerprint = routeState.lastSuccessFingerprint,
              NetworkReconciliationPolicy.requiresRebuild(previous: lastFingerprint, current: currentFingerprint)
        else { return false }
        routeState.lifecycle = .networkChanging
        scheduleNetworkReconcile(
            reason: "物理接口、网关或地址已变化",
            delay: .seconds(2),
            resetRetryCount: true
        )
        return true
    }

    private func rememberTrustedSnapshot() {
        lastTrustedRouteState = routeState
        if let report { lastTrustedReport = report }
        if let targetList { lastTrustedTargetList = targetList }
    }


    private func networkDidStabilize(reason: NetworkChangeReason) {
        guard !isQuitting, connected else { return }
        let action = NetworkReconciliationPolicy.action(
            for: reason,
            isOperating: isBusy,
            autoFollowNetwork: configuration.autoFollowNetwork,
            lifecycle: routeState.lifecycle,
            retryPaused: networkRetryPaused,
            suppressRouteEventsUntil: suppressRouteEventsUntil
        )
        if action == .ignore { return }
        if action == .deferUntilOperationFinishes {
            networkReapplyPending = true
            pendingNetworkChangeReason = reason
            return
        }
        if action == .refreshOnly {
            // A route-table notification is not proof that the physical network
            // changed; it is commonly emitted by our own route transaction.
            // Keep it read-only and do not start an external-protection write.
            refresh(reconcileExternalProtection: false)
            return
        }
        // A broad network event is only a candidate. First take a debounced
        // read-only status snapshot; refresh() compares the external key and
        // the physical-route fingerprint before scheduling any write. A
        // verified rebuild already resolves configured domains.
        scheduleNetworkObservation(delay: .seconds(2))
    }

    private func scheduleNetworkObservation(delay: Duration) {
        networkChangeGeneration += 1
        let generation = networkChangeGeneration
        networkReconcileTask?.cancel()
        networkReconcileTask = Task { @MainActor [weak self] in
            do {
                try await Task.sleep(for: delay)
            } catch {
                return
            }
            guard let self,
                  self.networkChangeGeneration == generation,
                  self.configuration.autoFollowNetwork,
                  self.connected, !self.isQuitting
            else { return }
            if self.isBusy {
                self.networkReapplyPending = true
                self.pendingNetworkChangeReason = .systemConfigurationChanged
                return
            }
            self.refresh(
                reconcileExternalProtection: false,
                allowAutomaticReconcile: true
            )
        }
    }

    private func scheduleNetworkReconcile(
        reason: String,
        delay: Duration,
        resetRetryCount: Bool
    ) {
        if resetRetryCount {
            networkRetryAttempt = 0
            networkRetryPaused = false
        }
        networkChangeGeneration += 1
        let generation = networkChangeGeneration
        networkReconcileTask?.cancel()
        lastMessage = "\(reason)，等待网络稳定…"
        networkReconcileTask = Task { @MainActor [weak self] in
            do {
                try await Task.sleep(for: delay)
            } catch {
                return
            }
            guard let self,
                  self.networkChangeGeneration == generation,
                  self.configuration.autoFollowNetwork,
                  self.connected, !self.isQuitting,
                  self.routeState.lifecycle != .paused, self.routeState.lifecycle != .disabled
            else { return }
            if self.isBusy {
                self.networkReapplyPending = true
                self.pendingNetworkChangeReason = .systemConfigurationChanged
                return
            }
            self.routeState.lifecycle = .networkChanging
            self.automaticNetworkReconcileInFlight = true
            self.reapply()
        }
    }

    private func scheduleExternalProtectionRetry(reason: String) {
        guard configuration.autoFollowNetwork else {
            externalProtectionRetryAttempt = 0
            return
        }
        guard let delaySeconds = NetworkReconciliationPolicy.retryDelaySeconds(after: externalProtectionRetryAttempt) else {
            lastMessage = "外接网段动态排除连续更新失败；等待新的外接网卡或路由变化后重试：\(reason)"
            return
        }
        externalProtectionRetryAttempt += 1
        lastMessage = "外接网段保护更新失败；将在 \(delaySeconds) 秒后第 \(externalProtectionRetryAttempt)/\(NetworkReconciliationPolicy.maximumRetryAttempts) 次重试：\(reason)"
        scheduleExternalProtectionReapply(
            delay: .seconds(delaySeconds),
            requireAutoFollow: true
        )
    }

    private func scheduleNetworkRetry(reason: String) {
        guard configuration.autoFollowNetwork else { return }
        guard let delaySeconds = NetworkReconciliationPolicy.retryDelaySeconds(after: networkRetryAttempt) else {
            networkRetryPaused = true
            routeState.lifecycle = .error
            routeState.lastError = "网络持续抖动，已暂停自动写入；等待网络稳定后会再次检查"
            lastMessage = routeState.lastError
            return
        }
        networkRetryAttempt += 1
        routeState.lifecycle = .networkChanging
        lastMessage = "\(reason)；将在 \(delaySeconds) 秒后重试"
        scheduleNetworkReconcile(
            reason: "网络稳定性重试（\(networkRetryAttempt)/\(NetworkReconciliationPolicy.maximumRetryAttempts)）",
            delay: .seconds(delaySeconds),
            resetRetryCount: false
        )
    }

    private func actionMessage(_ action: HelperAction) -> String {
        switch action {
        case .status: return "读取状态"
        case .reconcileExternalProtection: return "对账外接网卡保护"
        case .preview: return "生成只读路由计划"
        case .enable: return "准备开始分流"
        case .reapply: return "准备更新分流"
        case .pause: return "准备停止分流"
        case .shutdown: return "退出并恢复 Tailscale 原设置"
        case .restoreDefault: return "正在恢复系统默认"
        case .domainRefresh: return "刷新临时域名"
        case .activateTrustedExitPolicy: return "启用防直连保护"
        case .lanObservationEnvelope, .supplementalEnvelope: return "读取签名过滤策略"
        case .enableRejectedConnectionLog: return "开启拒绝日志"
        case .disableRejectedConnectionLog: return "关闭拒绝日志"
        case .beginGuardSession: return "确认防直连保护会话"
        case .killSwitchStatus: return "读取防直连保护状态"
        case .enableKillSwitch: return "启用防直连保护"
        case .disableKillSwitch: return "关闭防直连保护"
        case .releaseKillSwitch: return "解除防直连保护"
        }
    }
}

enum AppState: Equatable {
    case disabled
    case partial
    case enabled
    case networkChanging
    case applying
    case error
    case paused
    case unavailable

    var title: String {
        switch self {
        case .disabled: return "未启用"
        case .partial: return "部分生效"
        case .enabled: return "已启用"
        case .networkChanging: return "网络变化"
        case .applying: return "应用中"
        case .error: return "异常"
        case .paused: return "已暂停"
        case .unavailable: return "状态不可用"
        }
    }

    var color: Color {
        switch self {
        case .disabled, .paused, .unavailable: return .secondary
        case .partial: return .orange
        case .enabled: return .green
        case .networkChanging: return .yellow
        case .applying: return .blue
        case .error: return .red
        }
    }

    var symbol: String {
        switch self {
        case .disabled: return "circle"
        case .partial: return "exclamationmark.circle.fill"
        case .enabled: return "checkmark.circle.fill"
        case .networkChanging: return "wifi.exclamationmark"
        case .applying: return "arrow.triangle.2.circlepath"
        case .error: return "xmark.octagon.fill"
        case .paused: return "pause.circle.fill"
        case .unavailable: return "lock.slash"
        }
    }
}
