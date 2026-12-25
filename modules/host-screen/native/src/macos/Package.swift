// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "dsh-hostscreen",
    platforms: [
        .macOS(.v13)
    ],
    products: [
        .executable(name: "dsh-hostscreen", targets: ["dsh-hostscreen"])
    ],
    targets: [
        .executableTarget(
            name: "dsh-hostscreen",
            path: "Sources/dsh-hostscreen",
            linkerSettings: [
                .linkedFramework("ScreenCaptureKit"),
                .linkedFramework("VideoToolbox"),
                .linkedFramework("CoreMedia"),
                .linkedFramework("CoreVideo"),
                .linkedFramework("AppKit"),
                .linkedFramework("Network"),
                .linkedFramework("Foundation")
            ]
        )
    ]
)
