import Foundation
import Testing
@testable import TailscaleRouteCore

@Test
func commandRunnerDoesNotLeakFileDescriptors() async throws {
    // /dev/fd is process-wide. Isolate this measurement from unrelated PF,
    // socket, Security.framework and DNS tests. Keep both original limits.
    #if compiler(>=6.2)
    await #expect(processExitsWith: .success) {
        try checkCommandDescriptors()
    }
    #else
    try checkCommandDescriptors()
    #endif
}

private func checkCommandDescriptors() throws {
    let runner = ProcessCommandRunner()
    let initialCount = try openFileDescriptorCount()

    // The command only reads the default route. It may fail inside a test
    // sandbox, but both the success and launch-failure paths must close pipes.
    for _ in 0..<40 {
        _ = runner.run("/sbin/route", arguments: ["-n", "get", "default"])
    }

    let afterRouteCount = try settledFileDescriptorCount(limit: initialCount + 2)
    try #require(afterRouteCount <= initialCount + 2)

    // A failed Process.run() used to bypass explicit closure of the
    // temporary-file handles used by non-route commands.
    let missingExecutable = "/private/tmp/tailscale-route-missing-\(UUID().uuidString)"
    for _ in 0..<40 {
        let result = runner.run(missingExecutable, arguments: [])
        try #require(result.exitCode == 127)
    }

    let finalCount = try settledFileDescriptorCount(limit: initialCount + 2)
    try #require(finalCount <= initialCount + 2)
}

/// The count covers the whole process, so tests running in parallel raise it for a moment.
/// A leak stays; anything else drops back within the limit.
private func settledFileDescriptorCount(limit: Int) throws -> Int {
    let deadline = Date().addingTimeInterval(10)
    var count = try openFileDescriptorCount()
    while count > limit, Date() < deadline {
        Thread.sleep(forTimeInterval: 0.05)
        count = try openFileDescriptorCount()
    }
    return count
}

private func openFileDescriptorCount() throws -> Int {
    try FileManager.default.contentsOfDirectory(atPath: "/dev/fd").count
}
