import Darwin
import Dispatch
import Foundation

/// Meaning of a route event is resolved from a fresh authoritative snapshot. Never
/// treat an unrelated RTM_DELETE, a renamed interface or an outdated PID as a fault.
public final class GuardTopologyWatcher {
    private let queue = DispatchQueue(label: "tailscale-route.v2.topology")
    private var routes: DispatchSourceRead?
    private var process: DispatchSourceProcess?
    public init() {}

    // In particular, never let our own RTM_GET lookups start another scan.
    static func isMutation(_ type: UInt8) -> Bool {
        switch Int32(type) {
        case RTM_ADD, RTM_DELETE, RTM_CHANGE, RTM_REDIRECT, RTM_IFINFO,
             RTM_NEWADDR, RTM_DELADDR, RTM_IFINFO2: return true
        default: return false
        }
    }
    public func start(verifiedDaemonPID: pid_t?, invalidate: @escaping @Sendable () -> Void) throws {
        stop()
        let fd = socket(PF_ROUTE, SOCK_RAW, 0)
        guard fd >= 0 else { throw POSIXError(.EACCES) }
        guard fcntl(fd, F_SETFL, O_NONBLOCK) != -1, fcntl(fd, F_SETFD, FD_CLOEXEC) != -1 else {
            close(fd); throw POSIXError(.EIO)
        }
        let source = DispatchSource.makeReadSource(fileDescriptor: fd, queue: queue)
        source.setEventHandler {
            var buffer = [UInt8](repeating: 0, count: 8192)
            var mutated = false
            for _ in 0..<32 {
                let n = buffer.withUnsafeMutableBytes { Darwin.read(fd, $0.baseAddress, $0.count) }
                if n <= 0 { break }
                // All routing-socket messages start with length, version, type.
                if n >= 4, buffer[2] == RTM_VERSION, Self.isMutation(buffer[3]) { mutated = true }
            }
            if mutated { invalidate() }
        }
        source.setCancelHandler { close(fd) }
        routes = source; source.resume()
        if let pid = verifiedDaemonPID, pid > 1 {
            let p = DispatchSource.makeProcessSource(identifier: pid, eventMask: .exit, queue: queue)
            p.setEventHandler(handler: invalidate); process = p; p.resume()
        }
    }
    public func stop() { routes?.cancel(); routes = nil; process?.cancel(); process = nil }
    deinit { stop() }
}
