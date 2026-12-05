// swift-tools-version:5.9
import PackageDescription

let package = Package(
    name: "WardenBar",
    platforms: [.macOS(.v13)],
    targets: [
        .executableTarget(name: "WardenBar", path: "Sources/WardenBar")
    ]
)
