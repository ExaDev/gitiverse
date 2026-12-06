import AppKit
import Foundation

final class GitiverseAppDelegate: NSObject, NSApplicationDelegate {
    private var receivedOpenEvent = false
    private var pendingCount = 0
    private var exitStatus: Int32 = 0

    func applicationDidFinishLaunching(_ notification: Notification) {
        // Support direct CLI arguments while ignoring LaunchServices process serial number flags (-psn_*).
        let cliURLs = CommandLine.arguments.dropFirst().compactMap { arg -> URL? in
            guard arg.lowercased().hasPrefix("gitiverse://") else { return nil }
            return URL(string: arg)
        }
        if !cliURLs.isEmpty {
            receivedOpenEvent = true
            handle(urls: cliURLs)
            return
        }

        // LaunchServices may deliver `application(_:open:)` immediately after launch completes.
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.5) { [weak self] in
            guard let self else { return }
            if !self.receivedOpenEvent && self.pendingCount == 0 {
                Darwin.exit(self.exitStatus)
            }
        }
    }

    func application(_ application: NSApplication, open urls: [URL]) {
        receivedOpenEvent = true
        handle(urls: urls)
    }

    private func handle(urls: [URL]) {
        let validURLs = urls.filter { $0.scheme?.lowercased() == "gitiverse" }
        guard !validURLs.isEmpty else {
            exitStatus = 1
            presentFailure(
                title: "Unsupported URL",
                message: "Gitiverse only handles gitiverse:// links."
            )
            if pendingCount == 0 {
                Darwin.exit(exitStatus)
            }
            return
        }

        guard let gitiverseBin = resolveGitiverseBinary() else {
            exitStatus = 1
            presentFailure(
                title: "Gitiverse CLI Not Found",
                message: "Could not locate the gitiverse executable in Homebrew (/opt/homebrew or /usr/local), ~/.cargo/bin, or PATH. Install it with: brew install exadev/gitiverse/gitiverse"
            )
            if pendingCount == 0 {
                Darwin.exit(exitStatus)
            }
            return
        }

        for url in validURLs {
            pendingCount += 1
            launchGitiverseOpen(binary: gitiverseBin, url: url)
        }
    }

    private func launchGitiverseOpen(binary: String, url: URL) {
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            let process = Process()
            process.executableURL = URL(fileURLWithPath: binary)
            process.arguments = ["open", url.absoluteString]
            let errPipe = Pipe()
            process.standardInput = FileHandle.nullDevice
            process.standardOutput = FileHandle.nullDevice
            process.standardError = errPipe

            do {
                try process.run()
                let errData = errPipe.fileHandleForReading.readDataToEndOfFile()
                process.waitUntilExit()
                let status = process.terminationStatus
                DispatchQueue.main.async {
                    guard let self else { return }
                    if status != 0 {
                        self.exitStatus = status
                        let detail = String(data: errData, encoding: .utf8)?
                            .trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
                        let msg = detail.isEmpty
                            ? "gitiverse open exited with status \(status) for \(url.absoluteString)"
                            : detail
                        self.presentFailure(title: "Could Not Open Gitiverse Link", message: msg)
                    }
                    self.pendingCount -= 1
                    if self.pendingCount == 0 {
                        Darwin.exit(self.exitStatus)
                    }
                }
            } catch {
                DispatchQueue.main.async {
                    guard let self else { return }
                    self.exitStatus = 1
                    self.presentFailure(
                        title: "Failed to Launch Gitiverse CLI",
                        message: error.localizedDescription
                    )
                    self.pendingCount -= 1
                    if self.pendingCount == 0 {
                        Darwin.exit(self.exitStatus)
                    }
                }
            }
        }
    }

    private func resolveGitiverseBinary() -> String? {
        let fm = FileManager.default
        let homeCargoBin = fm.homeDirectoryForCurrentUser
            .appendingPathComponent(".cargo/bin/gitiverse").path
        var candidates = [
            "/opt/homebrew/opt/gitiverse/bin/gitiverse",
            "/opt/homebrew/bin/gitiverse",
            "/usr/local/opt/gitiverse/bin/gitiverse",
            "/usr/local/bin/gitiverse",
            homeCargoBin,
        ]
        if let pathEnv = ProcessInfo.processInfo.environment["PATH"] {
            for entry in pathEnv.split(separator: ":") where !entry.isEmpty {
                let candidate = URL(fileURLWithPath: String(entry))
                    .appendingPathComponent("gitiverse").path
                candidates.append(candidate)
            }
        }
        for path in candidates where fm.isExecutableFile(atPath: path) {
            return path
        }
        return nil
    }

    private func presentFailure(title: String, message: String) {
        if let data = "\(title): \(message)\n".data(using: .utf8) {
            FileHandle.standardError.write(data)
        }
        let env = ProcessInfo.processInfo.environment
        if env["CI"] != nil || env["GITIVERSE_HANDLER_NO_ALERT"] == "1" {
            return
        }
        let alert = NSAlert()
        alert.alertStyle = .critical
        alert.messageText = title
        alert.informativeText = message
        alert.addButton(withTitle: "OK")
        NSApp.activate(ignoringOtherApps: true)
        alert.runModal()
    }
}

let app = NSApplication.shared
let delegate = GitiverseAppDelegate()
app.setActivationPolicy(.accessory)
app.delegate = delegate
app.run()
