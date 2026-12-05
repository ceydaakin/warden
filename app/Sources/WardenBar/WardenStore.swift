import Foundation
import SwiftUI

/// Reads the CLI's state file and runs the CLI. Idle cost is zero: the file is
/// watched with a kernel event source, not polled.
@MainActor
final class WardenStore: ObservableObject {
    @Published var report: Report?
    @Published var selected: Set<String> = []
    @Published var busy: String?          // "Scanning…" / "Cleaning…"
    @Published var lastResult: String?
    @Published var watcherOn = false
    @Published var cliMissing = false

    private let statePath = FileManager.default.homeDirectoryForCurrentUser
        .appendingPathComponent("Library/Application Support/warden/state.json")
    private var watcher: DispatchSourceFileSystemObject?

    init() {
        load()
        watchStateDir()
        Task { await refreshWatcherStatus() }
    }

    var cleanable: [Finding] { (report?.findings ?? []).filter(\.cleanable) }
    var others: [Finding] { (report?.findings ?? []).filter { !$0.cleanable } }
    var selectedBytes: Int64 { cleanable.filter { selected.contains($0.id) }.reduce(0) { $0 + $1.bytes } }
    var hasWarnings: Bool { !(report?.health.warnings ?? []).isEmpty }

    // MARK: CLI

    /// The CLI shipped inside the app, else one on PATH (brew, go install).
    nonisolated static func cliURL() -> URL? {
        if let bundled = Bundle.main.url(forResource: "warden", withExtension: nil) { return bundled }
        for dir in ["/opt/homebrew/bin", "/usr/local/bin", NSHomeDirectory() + "/go/bin"] {
            let u = URL(fileURLWithPath: dir).appendingPathComponent("warden")
            if FileManager.default.isExecutableFile(atPath: u.path) { return u }
        }
        return nil
    }

    nonisolated static func run(_ args: [String]) async -> (code: Int32, out: Data, err: String) {
        guard let cli = cliURL() else { return (127, Data(), "warden CLI not found") }
        return await withCheckedContinuation { cont in
            let p = Process()
            p.executableURL = cli
            p.arguments = args
            let out = Pipe(), err = Pipe()
            p.standardOutput = out
            p.standardError = err
            p.standardInput = FileHandle.nullDevice
            p.terminationHandler = { proc in
                let o = out.fileHandleForReading.readDataToEndOfFile()
                let e = String(data: err.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8) ?? ""
                cont.resume(returning: (proc.terminationStatus, o, e))
            }
            do { try p.run() } catch { cont.resume(returning: (126, Data(), error.localizedDescription)) }
        }
    }

    func scan() async {
        busy = "Scanning…"
        defer { busy = nil }
        let r = await Self.run(["scan", "--json"])
        if r.code == 127 { cliMissing = true; return }
        if let rep = try? JSONDecoder.warden.decode(Report.self, from: r.out) {
            report = rep
            selected = selected.intersection(Set(cleanable.map(\.id)))
        } else {
            lastResult = "Scan failed: \(r.err.trimmingCharacters(in: .whitespacesAndNewlines))"
        }
    }

    func cleanSelected() async {
        let ids = cleanable.filter { selected.contains($0.id) }.map(\.id)
        guard !ids.isEmpty else { return }
        busy = "Cleaning…"
        let r = await Self.run(["clean", "--yes", "--id", ids.joined(separator: ",")])
        let text = String(data: r.out, encoding: .utf8) ?? ""
        let summary = text.split(separator: "\n").last(where: { $0.hasPrefix("Freed") }).map(String.init)
        lastResult = r.code == 0 ? (summary ?? "Done.") : "Some items were not cleaned. See `warden history`."
        selected = []
        busy = nil
        load()
    }

    func setWatcher(_ on: Bool) async {
        _ = await Self.run(["watch", on ? "install" : "uninstall"])
        await refreshWatcherStatus()
    }

    func refreshWatcherStatus() async {
        let r = await Self.run(["watch", "status"])
        cliMissing = r.code == 127
        watcherOn = String(data: r.out, encoding: .utf8)?.contains("watcher: on") ?? false
    }

    // MARK: state file

    func load() {
        guard let data = try? Data(contentsOf: statePath),
              let st = try? JSONDecoder.warden.decode(WardenState.self, from: data) else { return }
        if st.report != report { report = st.report }
    }

    /// Watches the folder (the CLI replaces the file atomically, so the file's
    /// own descriptor would go stale after the first write).
    private func watchStateDir() {
        let dir = statePath.deletingLastPathComponent()
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let fd = open(dir.path, O_EVTONLY)
        guard fd >= 0 else { return }
        let src = DispatchSource.makeFileSystemObjectSource(fileDescriptor: fd, eventMask: .write, queue: .main)
        src.setEventHandler { [weak self] in Task { @MainActor in self?.load() } }
        src.setCancelHandler { close(fd) }
        src.resume()
        watcher = src
    }
}
