import SwiftUI

struct PanelView: View {
    @EnvironmentObject var store: WardenStore
    @State private var showOthers = false
    @State private var confirming = false

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            header
            Divider()
            if store.cliMissing {
                missingCLI
            } else if let rep = store.report {
                content(rep)
            } else {
                emptyState
            }
            Divider()
            footer
        }
        .frame(width: 400)
        .confirmationDialog(
            "Clean \(store.selected.count) items (\(Bytes.human(store.selectedBytes)))?",
            isPresented: $confirming
        ) {
            Button("Clean") { Task { await store.cleanSelected() } }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("warden checks every item again first and skips anything a running process is using.")
        }
    }

    // MARK: header

    private var header: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack {
                Text("warden").font(.headline)
                Spacer()
                if let busy = store.busy {
                    ProgressView().controlSize(.small)
                    Text(busy).font(.caption).foregroundStyle(.secondary)
                } else {
                    Button { Task { await store.scan() } } label: {
                        Label("Scan", systemImage: "arrow.clockwise")
                    }
                    .buttonStyle(.borderless)
                    .help("Full scan (sizes, worktrees, open files)")
                }
            }
            if let h = store.report?.health {
                HStack(spacing: 14) {
                    Gauge(label: "Load", value: String(format: "%.0f", h.load1), detail: "\(h.cpus) cores",
                          bad: h.cpus > 0 && h.load1 > 2 * Double(h.cpus))
                    Gauge(label: "Swap", value: String(format: "%.1f GB", h.swap_used_mb / 1024),
                          detail: String(format: "of %.1f", h.swap_total_mb / 1024),
                          bad: h.swap_total_mb > 0 && h.swap_used_mb / h.swap_total_mb > 0.8)
                    Gauge(label: "Free disk", value: Bytes.human(Int64(h.disk_free)), detail: "",
                          bad: h.disk_total > 0 && Double(h.disk_free) / Double(h.disk_total) < 0.1)
                }
                ForEach(h.warnings ?? [], id: \.self) { w in
                    Label(w, systemImage: "exclamationmark.triangle.fill")
                        .font(.caption)
                        .foregroundStyle(.orange)
                }
            }
        }
        .padding(12)
    }

    // MARK: content

    @ViewBuilder
    private func content(_ rep: Report) -> some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 2) {
                if store.cleanable.isEmpty {
                    Label("Nothing to clean.", systemImage: "checkmark.circle")
                        .foregroundStyle(.secondary)
                        .padding(.vertical, 18)
                        .frame(maxWidth: .infinity)
                } else {
                    sectionTitle("Can be cleaned")
                    ForEach(store.cleanable) { f in
                        FindingRow(finding: f, selectable: true, isOn: binding(for: f.id))
                    }
                }
                if !store.others.isEmpty {
                    DisclosureGroup(isExpanded: $showOthers) {
                        ForEach(store.others) { f in
                            FindingRow(finding: f, selectable: false, isOn: .constant(false))
                        }
                    } label: {
                        sectionTitle("In use or kept (\(store.others.count))")
                    }
                    .padding(.top, 6)
                }
                if let result = store.lastResult {
                    Text(result).font(.caption).foregroundStyle(.secondary).padding(.top, 8)
                }
            }
            .padding(.horizontal, 12)
            .padding(.vertical, 8)
        }
        .frame(maxHeight: 380)

        if !store.cleanable.isEmpty {
            HStack {
                Button(store.selected.count == store.cleanable.count ? "Select none" : "Select all") {
                    store.selected = store.selected.count == store.cleanable.count ? [] : Set(store.cleanable.map(\.id))
                }
                .buttonStyle(.borderless)
                Spacer()
                Button {
                    confirming = true
                } label: {
                    Text(store.selected.isEmpty ? "Clean" : "Clean \(Bytes.human(store.selectedBytes))")
                        .frame(minWidth: 90)
                }
                .buttonStyle(.borderedProminent)
                .disabled(store.selected.isEmpty || store.busy != nil)
            }
            .padding(12)
        }
    }

    private func sectionTitle(_ s: String) -> some View {
        Text(s.uppercased())
            .font(.caption2.weight(.semibold))
            .foregroundStyle(.secondary)
            .padding(.top, 4)
    }

    private func binding(for id: String) -> Binding<Bool> {
        Binding(
            get: { store.selected.contains(id) },
            set: { on in
                if on { store.selected.insert(id) } else { store.selected.remove(id) }
            }
        )
    }

    private var emptyState: some View {
        VStack(spacing: 8) {
            Text("No scan yet.").foregroundStyle(.secondary)
            Button("Scan now") { Task { await store.scan() } }
        }
        .frame(maxWidth: .infinity)
        .padding(24)
    }

    private var missingCLI: some View {
        VStack(alignment: .leading, spacing: 6) {
            Text("The warden command was not found.").font(.callout)
            Text("Reinstall with `brew install --cask ceydaakin/tap/warden`.")
                .font(.caption).foregroundStyle(.secondary)
        }
        .padding(12)
    }

    // MARK: footer

    private var footer: some View {
        HStack {
            Toggle(isOn: Binding(
                get: { store.watcherOn },
                set: { on in Task { await store.setWatcher(on) } }
            )) {
                Text("Watch in background").font(.caption)
            }
            .toggleStyle(.switch)
            .controlSize(.mini)
            .help("A light check every 15 minutes. Notifies only, never cleans.")
            Spacer()
            if let t = store.report?.time {
                Text("\(t, style: .relative) ago").font(.caption2).foregroundStyle(.tertiary)
            }
            Button("Quit") { NSApp.terminate(nil) }
                .buttonStyle(.borderless)
                .font(.caption)
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 8)
    }
}

private struct Gauge: View {
    let label: String, value: String, detail: String
    let bad: Bool

    var body: some View {
        VStack(alignment: .leading, spacing: 1) {
            Text(label).font(.caption2).foregroundStyle(.secondary)
            HStack(alignment: .firstTextBaseline, spacing: 3) {
                Text(value).font(.system(.callout, design: .rounded).weight(.semibold))
                    .foregroundStyle(bad ? .orange : .primary)
                if !detail.isEmpty {
                    Text(detail).font(.caption2).foregroundStyle(.tertiary)
                }
            }
        }
    }
}
