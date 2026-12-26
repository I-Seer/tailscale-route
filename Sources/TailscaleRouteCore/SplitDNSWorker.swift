import Darwin
import Foundation

/// The installer allocates this non-login account. A name alone never
/// authorizes a socket. Require a consistent forward and reverse lookup.
public enum SplitDNSIdentity {
    public static let name = "_tsroute_dns"
    static let group = gid_t(bitPattern: -2)

    public static func verifiedUID() -> uid_t? {
        var entry = passwd()
        var found: UnsafeMutablePointer<passwd>?
        var bytes = [CChar](repeating: 0, count: 16384)
        func matches(_ row: passwd) -> Bool {
            (300...499).contains(row.pw_uid) && row.pw_gid == group &&
            row.pw_name.map { String(cString: $0) } == name &&
            row.pw_dir.map { String(cString: $0) } == "/var/empty" &&
            row.pw_shell.map { String(cString: $0) } == "/usr/bin/false" &&
            row.pw_gecos.map { String(cString: $0) } == "tailscale-route DNS resolver"
        }
        return bytes.withUnsafeMutableBufferPointer { buf -> uid_t? in
            guard let buffer = buf.baseAddress,
                  getpwnam_r(name, &entry, buffer, buf.count, &found) == 0,
                  found != nil, matches(entry) else { return nil }
            let uid = entry.pw_uid
            found = nil
            guard getpwuid_r(uid, &entry, buffer, buf.count, &found) == 0, found != nil,
                  matches(entry), entry.pw_uid == uid else { return nil }
            return uid
        }
    }

    /// Only a short-lived, newly executed worker may call this before
    /// creating any upstream sockets. Do not change the daemon's identity.
    static func dropPrivileges(to uid: uid_t) -> Bool {
        guard getuid() == 0, geteuid() == 0, (300...499).contains(uid) else { return false }
        var only = group
        guard setgroups(1, &only) == 0, setgid(group) == 0, setuid(uid) == 0,
              getuid() == uid, geteuid() == uid, getgid() == group, getegid() == group else { return false }
        var groups = [gid_t](repeating: 0, count: 32)
        let count = getgroups(Int32(groups.count), &groups)
        return count >= 0 && groups.prefix(Int(count)).allSatisfy { $0 == group }
    }
}

/// A single structured question goes through a private pipe. No listen socket,
/// client-supplied DNS packet, shell command, arbitrary port or root fallback.
public enum SplitDNSWorker {
    public static let mode = "--split-dns-question"
    public static let binary = "/Applications/tailscale-route.app/Contents/MacOS/tailscale-route-helper"
    private static let slots = DispatchSemaphore(value: 20)
    private struct Question: Codable {
        let host: String
        let type: UInt16
        let server: String
        let uid: uid_t
        let interface: String
    }

    private static func readPolicy() -> TailscaleRouteConfiguration? {
        let paths = TailscaleRoutePaths.system
        var st = stat()
        for path in [paths.root.path, paths.config.path] {
            guard lstat(path, &st) == 0, st.st_uid == 0, st.st_mode & 0o022 == 0,
                  st.st_mode & S_IFMT == (path == paths.root.path ? S_IFDIR : S_IFREG) else { return nil }
        }
        guard st.st_size > 0, st.st_size < 1_048_576,
              !FileManager.default.fileExists(atPath: paths.root.appendingPathComponent("kill-switch-emergency-hold").path)
        else { return nil }
        return try? AtomicStore(paths: paths).read(TailscaleRouteConfiguration.self, from: paths.config)
    }

    private static func permitted(_ q: Question) -> Bool {
        guard let config = readPolicy(),
              SplitDNSQuery.allowed(host: q.host, type: q.type, server: q.server, config: config),
              q.interface.hasPrefix("en"), q.interface.count > 2, q.interface.utf8.count < IFNAMSIZ,
              q.interface.dropFirst(2).allSatisfy({ $0.isASCII && $0.isNumber }) else { return false }
        return true
    }

    /// Only the installed daemon launches this mode. Exit on every failed
    /// identity check, never continue into the privileged server entrypoint.
    public static func runChild() -> Int32 {
        var parent = [CChar](repeating: 0, count: 4 * Int(MAXPATHLEN))
        guard getppid() > 1, proc_pidpath(getppid(), &parent, UInt32(parent.count)) > 0,
              String(cString: parent) == binary,
              let uid = SplitDNSIdentity.verifiedUID(), SplitDNSIdentity.dropPrivileges(to: uid) else { return 77 }
        guard let data = try? FileHandle.standardInput.read(upToCount: 1025),
              data.count <= 1024, let q = try? JSONDecoder().decode(Question.self, from: data),
              q.uid == uid, permitted(q),
              let request = SplitDNSQuery.request(host: q.host, type: q.type, id: .random(in: 0...65535)) else { return 65 }
        let index = if_nametoindex(q.interface)
        guard index != 0 else { return 69 }
        // Client transport terminates at loopback. Ask upstream over UDP
        // first even for local TCP clients. Only a matching truncated answer
        // warrants opening an upstream TCP connection.
        let first = WholeDomainDNSRelay.queryUDP(request, server: q.server, port: 53,
                                                  timeout: 1.0, interfaceIndex: index)
        let response: [UInt8]?
        if let first, SplitDNSQuery.requiresTCP(first, for: request) {
            guard permitted(q), if_nametoindex(q.interface) == index else { return 65 }
            response = WholeDomainDNSRelay.queryTCP(request, server: q.server, port: 53, timeout: 1.5, interfaceIndex: index)
        } else { response = first }
        guard let response, SplitDNSQuery.addresses(response, for: request) != nil else { return 69 }
        do { try FileHandle.standardOutput.write(contentsOf: Data(response)); return 0 }
        catch { return 74 }
    }

    /// Installer self-test. No socket creation and no input from the caller.
    public static func checkIdentity() -> Bool {
        guard let uid = SplitDNSIdentity.verifiedUID(), SplitDNSIdentity.dropPrivileges(to: uid) else { return false }
        var st = stat()
        if lstat(TailscaleRoutePaths.system.config.path, &st) != 0 { return errno == ENOENT }
        return readPolicy() != nil
    }

    /// All requests from the root service have a bounded concurrency and a
    /// hard wall-clock deadline, including process launch and TCP fallback.
    static func exchange(host: String, type: UInt16, server: String, interface: String,
                         configuration: TailscaleRouteConfiguration,
                         valid: @Sendable () -> Bool) -> [UInt8]? {
        guard geteuid() == 0, SplitDNSQuery.allowed(host: host, type: type, server: server, config: configuration),
              slots.wait(timeout: .now() + 1.5) == .success else { return nil }
        defer { slots.signal() }
        guard valid(), let uid = SplitDNSIdentity.verifiedUID() else { return nil }
        let q = Question(host: host, type: type, server: server, uid: uid, interface: interface)
        guard permitted(q), let encoded = try? JSONEncoder().encode(q), encoded.count <= 1024 else { return nil }
        let task = Process(), input = Pipe(), output = Pipe()
        let done = DispatchSemaphore(value: 0)
        defer {
            try? input.fileHandleForWriting.close()
            try? input.fileHandleForReading.close()
            try? output.fileHandleForWriting.close()
            try? output.fileHandleForReading.close()
        }
        task.executableURL = URL(fileURLWithPath: binary)
        task.arguments = [mode]
        task.environment = ["PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "HOME": "/var/empty", "LANG": "C"]
        task.standardInput = input
        task.standardOutput = output
        task.standardError = FileHandle.nullDevice
        task.terminationHandler = { _ in done.signal() }
        let fd = output.fileHandleForReading.fileDescriptor
        let deadline = DispatchTime.now() + 4
        do {
            try input.fileHandleForWriting.write(contentsOf: encoded)
            try input.fileHandleForWriting.close()
            guard fcntl(fd, F_SETFL, O_NONBLOCK) == 0, valid() else { return nil }
            try task.run()
        } catch { return nil }
        try? output.fileHandleForWriting.close()
        defer { if task.isRunning { task.terminate() } }
        var buffer = [UInt8](repeating: 0, count: 4096)
        var result = [UInt8]()
        var event = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
        while DispatchTime.now() < deadline {
            let ready = poll(&event, 1, 100)
            if ready < 0 && errno == EINTR { continue }
            guard ready >= 0 else { return nil }
            if ready == 0 {
                guard valid() else { return nil }
                continue
            }
            let n = buffer.withUnsafeMutableBytes { Darwin.read(fd, $0.baseAddress, $0.count) }
            if n == 0 { break }
            if n < 0 && (errno == EAGAIN || errno == EINTR) { continue }
            guard n > 0, result.count + n <= 65535 else { return nil }
            result.append(contentsOf: buffer.prefix(n))
        }
        guard done.wait(timeout: deadline) == .success, task.terminationStatus == 0, valid(),
              let id = DNSWireMessage.id(result),
              let request = SplitDNSQuery.request(host: host, type: type, id: id),
              SplitDNSQuery.addresses(result, for: request) != nil else { return nil }
        return result
    }
}
