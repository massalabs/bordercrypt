// Minimal benchmark app around the bordercrypt devbench suite (native Rust
// static lib, arm64). It serves two harnesses:
//
// * Firebase Test Lab game loop (`build.sh` -> .ipa): on launch it runs the
//   suite and writes the JSON report to Documents/GameLoopResults/results.json,
//   which Test Lab collects.
// * Developer Device Platform XCTest (`build-xctest.sh` -> .zip): the app is
//   only the test host; `Tests/DevbenchTests.swift` runs the suite. The
//   auto-run is skipped when XCTest is loaded into the process.

import UIKit

// C ABI exported by libdevbench.a (paper/bench/harness).
@_silgen_name("devbench_run")
func devbench_run(_ dir: UnsafePointer<CChar>?) -> UnsafeMutablePointer<CChar>?
@_silgen_name("devbench_free")
func devbench_free(_ p: UnsafeMutablePointer<CChar>?)

@main
class AppDelegate: UIResponder, UIApplicationDelegate {
    var window: UIWindow?
    static var started = false

    /// True when the app is the host of an XCTest run (Device Run), in which
    /// case the test, not the app, drives the benchmark.
    static var hostedByXCTest: Bool {
        let env = ProcessInfo.processInfo.environment
        return env["XCTestBundlePath"] != nil || env["XCTestConfigurationFilePath"] != nil
            || env["XCTestSessionIdentifier"] != nil || NSClassFromString("XCTestCase") != nil
    }

    func application(
        _ application: UIApplication,
        didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]?
    ) -> Bool {
        window = UIWindow(frame: UIScreen.main.bounds)
        let vc = UIViewController()
        vc.view.backgroundColor = .white
        let label = UILabel(frame: vc.view.bounds)
        label.text = "bordercrypt devbench running\u{2026}"
        label.textAlignment = .center
        label.autoresizingMask = [.flexibleWidth, .flexibleHeight]
        vc.view.addSubview(label)
        window?.rootViewController = vc
        window?.makeKeyAndVisible()
        application.isIdleTimerDisabled = true
        if !Self.hostedByXCTest {
            Self.startBench()
        }
        return true
    }

    // Test Lab launches the app with firebase-game-loop://?scenario=N.
    func application(
        _ app: UIApplication,
        open url: URL,
        options: [UIApplication.OpenURLOptionsKey: Any] = [:]
    ) -> Bool {
        Self.startBench()
        return true
    }

    static func startBench() {
        guard !started else { return }
        started = true
        Thread.detachNewThread {
            let docs = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask)[0]
            // devbench_run spawns its own 16 MiB-stack worker thread internally.
            let out: String
            if let ptr = docs.path.withCString({ devbench_run($0) }) {
                out = String(cString: ptr)
                devbench_free(ptr)
            } else {
                out = "{\"error\":\"null result\"}"
            }
            let wrapped = "{\"device\":{\"model\":\"\(deviceModel())\",\"system\":\"iOS \(UIDevice.current.systemVersion)\"},\"bench\":\(out)}"
            let resultsDir = docs.appendingPathComponent("GameLoopResults", isDirectory: true)
            try? FileManager.default.createDirectory(at: resultsDir, withIntermediateDirectories: true)
            try? wrapped.write(
                to: resultsDir.appendingPathComponent("results.json"),
                atomically: true,
                encoding: .utf8
            )
            NSLog("DEVBENCH RESULT %@", wrapped)
            DispatchQueue.main.async {
                // Signal game-loop completion to Test Lab.
                if let u = URL(string: "firebase-game-loop-complete://") {
                    UIApplication.shared.open(u)
                }
            }
        }
    }

    static func deviceModel() -> String {
        var sys = utsname()
        uname(&sys)
        return withUnsafePointer(to: &sys.machine) {
            $0.withMemoryRebound(to: CChar.self, capacity: 1) { String(cString: $0) }
        }
    }
}
