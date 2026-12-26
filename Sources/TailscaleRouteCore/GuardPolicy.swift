import Foundation

/// The guard has only a user-controlled on/off state. Node liveness is not
/// a policy input. LockRecord is only for reading legacy recovery receipts.
public enum GuardPolicy {
    public enum Phase: String, Codable, Sendable { case inactive, protecting }
    public struct LockRecord: Codable, Equatable, Sendable {
        public let node: String?
        public let reason: String
        public let time: Date
    }
}

/// Load failures must not be treated as no lock. Stored separately from volatile pf tokens.
/// The host creates this store only inside its pre-existing root-owned application-support directory.
public struct GuardLockJournal: Sendable {
    public let url: URL
    public init(root: URL) { url = root.appendingPathComponent("kill-switch-lock-v2.json") }
    public init(url: URL) { self.url = url }
    public func read() throws -> GuardPolicy.LockRecord? {
        do { return try JSONDecoder().decode(GuardPolicy.LockRecord.self, from: Data(contentsOf: url)) }
        catch let e as CocoaError where e.code == .fileReadNoSuchFile { return nil }
    }
    /// Only after authorized release of the owned anchor succeeded.
    public func clearAfterAuthorizedRelease() throws {
        do { try FileManager.default.removeItem(at: url) }
        catch let e as CocoaError where e.code == .fileNoSuchFile { return }
    }
}

public enum GuardPFPreview {
    public struct Endpoint: Equatable, Sendable {
        public enum Transport: String, Sendable { case tcp, udp }
        public var ip: String
        public var port: UInt16
        public var proto: Transport
        public init(_ ip: String, _ port: UInt16, _ proto: Transport) {
            self.ip = ip; self.port = port; self.proto = proto
        }
    }
}
