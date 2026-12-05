import SwiftUI

struct FindingRow: View {
    let finding: Finding
    let selectable: Bool
    @Binding var isOn: Bool
    @State private var hovering = false

    var body: some View {
        HStack(alignment: .top, spacing: 8) {
            if selectable {
                Toggle("", isOn: $isOn).labelsHidden().toggleStyle(.checkbox)
            }
            Image(systemName: finding.symbol)
                .frame(width: 16)
                .foregroundStyle(selectable ? Color.accentColor : .secondary)
            VStack(alignment: .leading, spacing: 2) {
                HStack {
                    Text(finding.title).font(.callout).lineLimit(1).truncationMode(.middle)
                    Spacer(minLength: 6)
                    Text(Bytes.human(finding.bytes))
                        .font(.callout.monospacedDigit())
                        .foregroundStyle(.secondary)
                }
                Text(finding.reason)
                    .font(.caption)
                    .foregroundStyle(statusColor)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
        .padding(.vertical, 5)
        .padding(.horizontal, 6)
        .background(RoundedRectangle(cornerRadius: 6).fill(hovering && selectable ? Color.primary.opacity(0.06) : .clear))
        .contentShape(Rectangle())
        .onHover { hovering = $0 }
        .onTapGesture { if selectable { isOn.toggle() } }
        .help(finding.target)
    }

    private var statusColor: Color {
        switch finding.status {
        case "in_use": return .blue
        case "keep": return .secondary
        default: return .secondary
        }
    }
}
