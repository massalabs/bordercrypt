// XCTest wrapper around the bordercrypt devbench suite, for Google Cloud's
// Developer Device Platform (`gcloud alpha device-run sessions submit xctest`).
//
// The single test runs the suite inside the host app (`devbench.app`), writes
// the JSON report to the app's Documents/results.json (pulled back with
// `--paths-to-pull=org.bordercrypt.devbench:/Documents`), attaches it to the
// test result, and logs it in chunks as a last resort.

import UIKit
import XCTest

// C ABI exported by libdevbench.a (paper/bench/harness); the test bundle links
// the static library itself, so it does not depend on the host's exports.
@_silgen_name("devbench_run")
private func devbench_run(_ dir: UnsafePointer<CChar>?) -> UnsafeMutablePointer<CChar>?
@_silgen_name("devbench_free")
private func devbench_free(_ p: UnsafeMutablePointer<CChar>?)

final class DevbenchTests: XCTestCase {
    func testRunBenchmarkSuite() throws {
        let docs = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask)[0]
        let done = expectation(description: "devbench suite")
        var out = "{\"error\":\"null result\"}"
        // Off the main thread so the host app's run loop keeps servicing the
        // test harness; devbench_run spawns its own 16 MiB-stack worker.
        Thread.detachNewThread {
            if let ptr = docs.path.withCString({ devbench_run($0) }) {
                out = String(cString: ptr)
                devbench_free(ptr)
            }
            done.fulfill()
        }
        wait(for: [done], timeout: 40 * 60)

        let wrapped = "{\"device\":{\"model\":\"\(Self.deviceModel())\",\"system\":\"iOS \(UIDevice.current.systemVersion)\"},\"bench\":\(out)}"
        let url = docs.appendingPathComponent("results.json")
        try wrapped.write(to: url, atomically: true, encoding: .utf8)

        let attachment = XCTAttachment(string: wrapped)
        attachment.name = "results.json"
        attachment.lifetime = .keepAlways
        add(attachment)

        var index = 0
        var rest = Substring(wrapped)
        while !rest.isEmpty {
            let chunk = rest.prefix(900)
            NSLog("DEVBENCH[%d] %@", index, String(chunk))
            rest = rest.dropFirst(chunk.count)
            index += 1
        }

        XCTAssertTrue(out.contains("\"primitives\""), "suite did not produce a report: \(out.prefix(300))")
    }

    private static func deviceModel() -> String {
        var sys = utsname()
        uname(&sys)
        return withUnsafePointer(to: &sys.machine) {
            $0.withMemoryRebound(to: CChar.self, capacity: 1) { String(cString: $0) }
        }
    }
}
