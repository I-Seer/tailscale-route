import Darwin
import Foundation
import RouteSocket

public struct RejectedConnectionLogStatus: Codable, Equatable, Sendable {
    public let active: Bool
    public let rulesLogging: Bool
    public let written: UInt64
    public let kernelDropped: UInt64?
    public let message: String
    public let path: String
}

/// One fixed two-file ring. Directory and files must already be owned by the
/// service identity; never follow symlinks, relax permissions or persist raw
/// packet bytes. The production caller checks root and the canonical path.
final class RejectedMetadataFile {
    struct Failure: LocalizedError { let errorDescription: String? }
    let directory: URL
    let current: URL
    let previous: URL
    private let owner: uid_t
    private let limit: Int
    private var fd: Int32 = -1
    private var size = 0

    init(directory: URL, owner: uid_t, limit: Int = 1_048_576) throws {
        self.directory = directory; self.owner = owner; self.limit = limit
        current = directory.appendingPathComponent("rejected.jsonl")
        previous = directory.appendingPathComponent("rejected.previous.jsonl")
        if mkdir(directory.path, 0o700) != 0 && errno != EEXIST { throw Failure(errorDescription: "不能创建私有日志目录") }
        var st = stat()
        guard lstat(directory.path,&st) == 0, st.st_mode & S_IFMT == S_IFDIR,
            st.st_uid == owner, st.st_mode & 0o077 == 0 else {
            throw Failure(errorDescription: "日志目录所有者或权限不安全")
        }
        try validatePrevious()
        try reopen()
    }
    deinit { if fd >= 0 { Darwin.close(fd) } }

    private func validatePrevious() throws {
        var st = stat()
        if lstat(previous.path,&st) != 0 {
            if errno == ENOENT { return }
            throw Failure(errorDescription: "不能核对旧日志")
        }
        guard st.st_mode & S_IFMT == S_IFREG, st.st_uid == owner, st.st_nlink == 1,
              st.st_mode & 0o077 == 0, st.st_size <= limit else {
            throw Failure(errorDescription: "旧日志不安全或超限")
        }
    }
    private func reopen() throws {
        fd = open(current.path,O_WRONLY|O_CREAT|O_APPEND|O_NOFOLLOW|O_CLOEXEC,0o600)
        guard fd >= 0 else { throw Failure(errorDescription: "不能打开私有拒绝日志") }
        var st = stat()
        guard fstat(fd,&st)==0, st.st_mode&S_IFMT==S_IFREG, st.st_uid==owner,
              st.st_nlink==1, st.st_mode&0o077==0, st.st_size<=limit else {
            Darwin.close(fd); fd = -1
            throw Failure(errorDescription: "拒绝日志所有者、权限或大小不安全")
        }
        size = Int(st.st_size)
    }
    func append(_ row: String) throws {
        let bytes = Array((row + "\n").utf8)
        guard bytes.count <= min(limit, 1024), !row.contains("\n"), fd >= 0 else {
            throw Failure(errorDescription: "无效的元数据记录")
        }
        if size + bytes.count > limit {
            try validatePrevious()
            Darwin.close(fd); fd = -1
            guard rename(current.path,previous.path)==0 else { throw Failure(errorDescription: "日志轮转失败") }
            try reopen()
        }
        var offset=0
        while offset < bytes.count {
            let result = bytes.withUnsafeBytes { Darwin.write(fd,$0.baseAddress!.advanced(by:offset),bytes.count-offset) }
            if result < 0 && errno == EINTR { continue }
            guard result > 0 else { throw Failure(errorDescription: "写入拒绝日志失败") }
            offset += result; size += result
        }
    }
}

/// Remembers the one pseudo-interface created for logging, so that it can be removed
/// after a crash. /var/run is emptied at boot, exactly when the interface vanishes too.
/// Name AND kernel index must match: another firewall's pflog is never touched.
struct RejectedLogInterface: Sendable {
    struct Record: Codable, Equatable { let name: String; let index: UInt32 }
    static let system = RejectedLogInterface(url: URL(fileURLWithPath: "/var/run/tailscale-route-pflog.json"), owner: 0)
    let url: URL
    let owner: uid_t
    var currentIndex: @Sendable (String) -> UInt32 = { if_nametoindex($0) }

    func save(_ record: Record) throws {
        try JSONEncoder().encode(record).write(to: url, options: .atomic)
        try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: url.path)
    }
    func load() -> Record? {
        var st = stat()
        guard lstat(url.path, &st) == 0, st.st_mode & S_IFMT == S_IFREG, st.st_uid == owner,
              st.st_nlink == 1, st.st_mode & 0o022 == 0, st.st_size <= 1024,
              let data = try? Data(contentsOf: url),
              let record = try? JSONDecoder().decode(Record.self, from: data),
              (1...15).contains(where: { record.name == "pflog\($0)" }), record.index != 0 else { return nil }
        return record
    }
    /// The record stays when removal fails, so a later attempt can finish it.
    func destroy(_ record: Record, runner: any CommandRunning) {
        if currentIndex(record.name) == record.index,
           !runner.run("/sbin/ifconfig", arguments: [record.name, "destroy"]).succeeded { return }
        if load() == record { try? FileManager.default.removeItem(at: url) }
    }
    func removeLeftover(runner: any CommandRunning) {
        if let record = load() { destroy(record, runner: runner) }
    }
}

/// Called exclusively by the existing root Helper. The GUI receives only
/// status, not a capture handle. No packet injection, DNS, uploads or traffic
/// bodies; the native decoder returns a bounded metadata object.
final class RejectedConnectionRecorder: @unchecked Sendable {
    struct Failure: LocalizedError { let errorDescription: String? }
    let unit: Int
    let interface: String
    private let index: UInt32
    private let runner: any CommandRunning
    private let queue = DispatchQueue(label: "com.tailscale-route.rejected-metadata", qos: .utility)
    private var reader: UnsafeMutableRawPointer?
    private var file: RejectedMetadataFile?
    private var timer: DispatchSourceTimer?
    private var count: UInt64 = 0
    private var drops: UInt64?
    private var failure: String?
    let path: String

    init(paths: TailscaleRoutePaths, runner: any CommandRunning) throws {
        guard geteuid() == 0, paths.root.standardizedFileURL == TailscaleRoutePaths.system.root.standardizedFileURL else {
            throw Failure(errorDescription: "拒绝日志只由安装后的系统 Helper 启用")
        }
        self.runner = runner
        let directory = paths.root.appendingPathComponent("rejected-connections", isDirectory:true)
        path = directory.appendingPathComponent("rejected.jsonl").path
        file = try RejectedMetadataFile(directory:directory,owner:0)
        RejectedLogInterface.system.removeLeftover(runner: runner)
        // Never use a pre-existing interface or pflog0 (possibly another
        // firewall's logger). Reserve a free unit and track its kernel index.
        var chosen: (Int,String,UInt32)?
        for n in stride(from:15,through:1,by:-1) {
            let name = "pflog\(n)"
            guard if_nametoindex(name) == 0 else { continue }
            let created = runner.run("/sbin/ifconfig",arguments:[name,"create"])
            guard created.succeeded else { continue }
            let ix=if_nametoindex(name)
            if ix != 0 { chosen=(n,name,ix); break }
        }
        guard let (num,name,ix)=chosen else { throw Failure(errorDescription: "不能创建独立 PF 日志接口，现有规则未改动") }
        unit=num; interface=name; index=ix
        let record=RejectedLogInterface.Record(name:name,index:ix)
        do { try RejectedLogInterface.system.save(record) }
        catch {
            RejectedLogInterface.system.destroy(record,runner:runner)
            throw Failure(errorDescription: "不能保存日志接口记录，现有规则未改动")
        }
        guard let handle=tr_open_rejected_reader(name) else {
            RejectedLogInterface.system.destroy(record,runner:runner)
            throw Failure(errorDescription: "独立 PF 日志接口无法按 PFLOG 格式读取，现有规则未改动")
        }
        reader=handle
    }

    func start() {
        queue.sync {
            guard timer == nil, reader != nil else { return }
            let source=DispatchSource.makeTimerSource(queue:queue)
            source.schedule(deadline:.now(),repeating:.milliseconds(250),leeway:.milliseconds(50))
            source.setEventHandler { [weak self] in self?.drain() }
            timer=source; source.resume()
        }
    }
    private func drain() {
        guard let reader, let file, failure == nil else { return }
        var buffer = [CChar](repeating:0,count:512)
        // Cap work per tick so a flood cannot monopolize the Helper.
        for _ in 0..<256 {
            let result = buffer.withUnsafeMutableBufferPointer { tr_next_rejected_metadata(reader,$0.baseAddress,$0.count) }
            if result == 0 { break }
            if result == 2 { continue }  // inbound, unknown or short header
            if result < 0 { failure="PF 日志读取失败"; break }
            let row = String(decoding:buffer.prefix{ $0 != 0 }.map { UInt8(bitPattern:$0) }, as:UTF8.self)
            do { try file.append(row); count &+= 1 }
            catch { failure=error.localizedDescription; break }
        }
        let value=tr_rejected_reader_drops(reader)
        drops=value == UInt64.max ? nil : value
        if failure != nil { timer?.cancel(); timer=nil }
    }
    func status(rulesLogging: Bool) -> RejectedConnectionLogStatus {
        queue.sync {
            .init(active: timer != nil && failure == nil && rulesLogging,
                  rulesLogging:rulesLogging,written:count,kernelDropped:drops,
                  message:failure ?? (rulesLogging ? "正在记录被 PF 否决的出站包元数据（非请求数）" : "采集器已就绪，等待规则确认"),
                  path:path)
        }
    }
    func stop() {
        queue.sync {
            timer?.cancel(); timer=nil
            if let reader { tr_close_rejected_reader(reader) }
            reader=nil; file=nil
        }
        // Only destroy the interface created by this instance. Never touch any
        // existing firewall interface, never flush PF or modify routes.
        RejectedLogInterface.system.destroy(.init(name:interface,index:index),runner:runner)
    }
}
