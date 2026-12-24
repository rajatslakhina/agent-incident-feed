// swift-tools-version: 6.0
import PackageDescription

// Platforms are exactly the ones CI builds: macOS (swift build + swift test, debug and release)
// and iOS Simulator (xcodebuild). The library has no app or executable target; the runnable demo
// lives in its own repository (agent-incident-feed-demo-app).
//
// Every source file is wrapped in `#if DEBUG`, so a Release build of this package is an empty
// module. See README, "The release gate".
let package = Package(
    name: "IncidentFeed",
    platforms: [.iOS(.v17), .macOS(.v14)],
    products: [
        .library(name: "IncidentFeed", targets: ["IncidentFeed"]),
    ],
    targets: [
        .target(name: "IncidentFeed"),
        .testTarget(name: "IncidentFeedTests", dependencies: ["IncidentFeed"]),
    ]
)
