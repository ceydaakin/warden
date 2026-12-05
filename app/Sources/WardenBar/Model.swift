import Foundation

// Mirrors the JSON the CLI writes (internal/detect.Report, internal/store.State).
// The CLI owns every rule; the app only shows its answer and passes ids back.

struct Health: Codable, Equatable {
    var load1: Double
    var cpus: Int
    var swap_used_mb: Double
    var swap_total_mb: Double
    var disk_free: UInt64
    var disk_total: UInt64
    var processes: Int
    var warnings: [String]?
}

struct Finding: Codable, Identifiable, Equatable {
    var id: String
    var kind: String
    var title: String
    var reason: String
    var target: String
    var bytes: Int64
    var status: String
    var action: String

    var cleanable: Bool { status == "cleanable" }

    var symbol: String {
        switch kind {
        case "process": return "gearshape.2"
        case "container": return "shippingbox"
        case "scratch": return "sparkles"
        case "worktree": return "arrow.triangle.branch"
        case "cache": return "archivebox"
        default: return "questionmark.circle"
        }
    }
}

struct Report: Codable, Equatable {
    var time: Date
    var mode: String
    var health: Health
    var findings: [Finding]?
    var notes: [String]?
}

struct WardenState: Codable {
    var report: Report
}

/// Same format as the CLI's finding.HumanBytes ("31.2 GB"), so numbers from
/// the app and from CLI-written warnings read alike in one panel.
enum Bytes {
    static func human(_ n: Int64) -> String {
        guard n > 0 else { return "" }
        if n < 1000 { return "\(n) B" }
        var value = Double(n) / 1000
        var i = 0
        let units = ["kB", "MB", "GB", "TB", "PB"]
        while value >= 1000 && i < units.count - 1 { value /= 1000; i += 1 }
        return String(format: "%.1f %@", locale: Locale(identifier: "en_US_POSIX"), value, units[i])
    }
}

extension JSONDecoder {
    static let warden: JSONDecoder = {
        let d = JSONDecoder()
        d.dateDecodingStrategy = .custom { decoder in
            let s = try decoder.singleValueContainer().decode(String.self)
            let f = ISO8601DateFormatter()
            f.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
            if let date = f.date(from: s) { return date }
            f.formatOptions = [.withInternetDateTime]
            if let date = f.date(from: s) { return date }
            throw DecodingError.dataCorruptedError(in: try decoder.singleValueContainer(), debugDescription: "bad date \(s)")
        }
        return d
    }()
}
