// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "dsh-botvm",
    platforms: [
        .macOS(.v13)
    ],
    products: [
        .executable(name: "dsh-botvm", targets: ["dsh-botvm"])
    ],
    targets: [
        .executableTarget(
            name: "dsh-botvm",
            path: "Sources/dsh-botvm",
            linkerSettings: [
                .linkedFramework("Virtualization"),
                .linkedFramework("Foundation")
            ]
        )
    ]
)
