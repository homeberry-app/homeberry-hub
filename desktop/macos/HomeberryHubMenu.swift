import AppKit
import Foundation
import SwiftUI

struct HubStatusSnapshot: Sendable {
    var running: Bool = false
    var secureListener: Bool = false
    var lanURL: String? = nil
    var deviceCount: Int = 0
    var snapshotCount: Int = 0
    var version: String = ""
    var error: String? = nil
}

@MainActor
@Observable
final class HubMenuController {
    var status = HubStatusSnapshot()
    var busy = false
    var feedback: String? = nil
    var copiedLAN = false
    private var pollTask: Task<Void, Never>?
    private let localDashboardURL = URL(string: "http://127.0.0.1:8787/")!

    var bundledHubPath: String {
        Bundle.main.bundleURL
            .appendingPathComponent("Contents/MacOS/homeberry-hub")
            .path
    }

    var installedHubPath: String {
        FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent("Library/Application Support/PrismHub/homeberry-hub")
            .path
    }

    var resolvedHubPath: String {
        if FileManager.default.isExecutableFile(atPath: bundledHubPath) {
            return bundledHubPath
        }
        return installedHubPath
    }

    func start() {
        guard pollTask == nil else { return }
        pollTask = Task { [weak self] in
            guard let self else { return }
            await self.refresh()
            if !self.status.running {
                await self.installAndStart(openDashboardAfter: true)
            }
            while !Task.isCancelled {
                try? await Task.sleep(for: .seconds(6))
                await self.refresh()
            }
        }
    }

    func refresh() async {
        var req = URLRequest(url: URL(string: "http://127.0.0.1:8787/admin/status")!)
        req.timeoutInterval = 2.0
        req.setValue("1", forHTTPHeaderField: "X-Prism-Admin")
        do {
            let (data, response) = try await URLSession.shared.data(for: req)
            guard let http = response as? HTTPURLResponse, http.statusCode == 200 else {
                status.running = false
                return
            }
            if let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any] {
                status.running = true
                status.secureListener = (json["secure_listener"] as? Bool) ?? false
                status.lanURL = json["lan_url"] as? String
                status.deviceCount = (json["devices"] as? [[String: Any]])?.count
                    ?? (json["vaults"] as? [[String: Any]])?.count
                    ?? 0
                status.snapshotCount = (json["snapshot_count"] as? Int)
                    ?? (json["snapshots"] as? Int)
                    ?? 0
                status.version = (json["version"] as? String)
                    ?? (Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "")
                status.error = nil
            }
        } catch {
            status.running = false
        }
    }

    func openDashboard() {
        NSWorkspace.shared.open(localDashboardURL)
    }

    func copyLANURL() {
        guard let lanURL = status.lanURL else { return }
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(lanURL, forType: .string)
        copiedLAN = true
        Task {
            try? await Task.sleep(for: .seconds(2))
            copiedLAN = false
        }
    }

    func installAndStart(openDashboardAfter: Bool = false) async {
        guard !busy else { return }
        busy = true
        feedback = "Starting Homeberry Hub…"
        defer { busy = false }
        let exe = resolvedHubPath
        guard FileManager.default.isExecutableFile(atPath: exe) else {
            feedback = "Bundled homeberry-hub binary not found."
            return
        }
        let result = await runProcess(exe, arguments: ["install"])
        if result.exitCode == 0 {
            feedback = nil
            try? await Task.sleep(for: .milliseconds(900))
            await refresh()
            if openDashboardAfter {
                openDashboard()
            }
        } else {
            feedback = result.stderr.isEmpty ? "Could not start Hub service." : result.stderr
        }
    }

    func stopService() async {
        guard !busy else { return }
        busy = true
        feedback = "Stopping Hub service…"
        defer { busy = false }
        let exe = resolvedHubPath
        let result = await runProcess(exe, arguments: ["uninstall"])
        if result.exitCode == 0 {
            feedback = "Service stopped (your encrypted data is preserved)."
            await refresh()
        } else {
            feedback = result.stderr.isEmpty ? "Could not stop Hub service." : result.stderr
        }
    }

    func checkForUpdates() async {
        guard !busy else { return }
        busy = true
        feedback = "Checking for updates…"
        defer { busy = false }
        let exe = resolvedHubPath
        let result = await runProcess(exe, arguments: ["update", "--check"])
        let out = result.stdout.trimmingCharacters(in: .whitespacesAndNewlines)
        let err = result.stderr.trimmingCharacters(in: .whitespacesAndNewlines)
        feedback = !out.isEmpty ? out : (!err.isEmpty ? err : "Up to date.")
    }

    private func runProcess(_ executable: String, arguments: [String]) async -> (exitCode: Int32, stdout: String, stderr: String) {
        await withCheckedContinuation { continuation in
            DispatchQueue.global(qos: .userInitiated).async {
                let proc = Process()
                proc.executableURL = URL(fileURLWithPath: executable)
                proc.arguments = arguments
                let outPipe = Pipe()
                let errPipe = Pipe()
                proc.standardOutput = outPipe
                proc.standardError = errPipe
                do {
                    try proc.run()
                    proc.waitUntilExit()
                    let outStr = String(data: outPipe.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8) ?? ""
                    let errStr = String(data: errPipe.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8) ?? ""
                    continuation.resume(returning: (proc.terminationStatus, outStr, errStr))
                } catch {
                    continuation.resume(returning: (-1, "", error.localizedDescription))
                }
            }
        }
    }
}

struct HubPopoverView: View {
    @Bindable var controller: HubMenuController

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack(spacing: 10) {
                Circle()
                    .fill(controller.status.running ? Color.green : Color.orange)
                    .frame(width: 10, height: 10)
                VStack(alignment: .leading, spacing: 2) {
                    Text("Homeberry Hub")
                        .font(.headline)
                    Text(controller.status.running
                         ? (controller.status.secureListener ? "Running · LAN TLS active" : "Running locally")
                         : "Not running")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                Spacer()
                if !controller.status.version.isEmpty {
                    Text("v\(controller.status.version)")
                        .font(.caption.monospaced())
                        .foregroundStyle(.secondary)
                }
            }

            if controller.status.running {
                VStack(alignment: .leading, spacing: 6) {
                    HStack {
                        Label("\(controller.status.deviceCount) paired", systemImage: "ipad.and.iphone")
                            .font(.caption)
                        Spacer()
                        Label("\(controller.status.snapshotCount) backups", systemImage: "lock.shield")
                            .font(.caption)
                    }
                    .foregroundStyle(.secondary)

                    if let lan = controller.status.lanURL {
                        HStack(spacing: 6) {
                            Text(lan)
                                .font(.caption2.monospaced())
                                .foregroundStyle(.secondary)
                                .lineLimit(1)
                                .truncationMode(.middle)
                            Spacer()
                            Button(controller.copiedLAN ? "Copied" : "Copy LAN") {
                                controller.copyLANURL()
                            }
                            .buttonStyle(.borderless)
                            .font(.caption2.weight(.semibold))
                        }
                        .padding(.horizontal, 8)
                        .padding(.vertical, 5)
                        .background(.quaternary.opacity(0.6), in: RoundedRectangle(cornerRadius: 7))
                    }
                }
            }

            Button {
                controller.openDashboard()
            } label: {
                Label("Open Dashboard (PWA)", systemImage: "safari")
                    .frame(maxWidth: .infinity)
            }
            .buttonStyle(.borderedProminent)
            .tint(Color(red: 0.72, green: 0.11, blue: 0.34))
            .disabled(!controller.status.running)

            Divider()

            VStack(alignment: .leading, spacing: 6) {
                Button {
                    Task { await controller.installAndStart(openDashboardAfter: false) }
                } label: {
                    Label(controller.status.running ? "Restart & Ensure Start at Login" : "Start Hub Service", systemImage: "arrow.clockwise")
                        .frame(maxWidth: .infinity, alignment: .leading)
                }
                .buttonStyle(.plain)
                .disabled(controller.busy)

                Button {
                    Task { await controller.checkForUpdates() }
                } label: {
                    Label("Check for Updates", systemImage: "arrow.down.circle")
                        .frame(maxWidth: .infinity, alignment: .leading)
                }
                .buttonStyle(.plain)
                .disabled(controller.busy)

                if controller.status.running {
                    Button(role: .destructive) {
                        Task { await controller.stopService() }
                    } label: {
                        Label("Stop Background Hub Service", systemImage: "stop.circle")
                            .frame(maxWidth: .infinity, alignment: .leading)
                    }
                    .buttonStyle(.plain)
                    .disabled(controller.busy)
                }
            }
            .font(.subheadline)

            if let feedback = controller.feedback {
                Text(feedback)
                    .font(.caption2)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }

            Divider()

            HStack {
                Text("Zero-knowledge · Local-first")
                    .font(.caption2)
                    .foregroundStyle(.tertiary)
                Spacer()
                Button("Quit Menu Bar") {
                    NSApp.terminate(nil)
                }
                .buttonStyle(.borderless)
                .font(.caption)
            }
        }
        .padding(16)
        .frame(width: 300)
    }
}

@main
struct HomeberryHubMenuApp: App {
    @State private var controller = HubMenuController()

    init() {
        NSApplication.shared.setActivationPolicy(.accessory)
    }

    var body: some Scene {
        MenuBarExtra {
            HubPopoverView(controller: controller)
                .task { controller.start() }
        } label: {
            Image(systemName: controller.status.running ? "server.rack" : "externaldrive.badge.exclamationmark")
                .accessibilityLabel("Homeberry Hub")
        }
        .menuBarExtraStyle(.window)
    }
}
