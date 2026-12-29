#!/bin/bash
# Builds SnakeKit's merge for TestSameAsSwift, with Swift 6.2 on Linux or a
# Mac: swift.sh SNAKE-APP-FOLDER BUILD-FOLDER, and prints the program's path.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
app=$1/mac/Sources out=$2
mkdir -p "$out/Sources/merge"
cp -R "$app/SnakeKit" "$app/SnakeGlance" "$out/Sources/"
cp "$here/swift/main.swift" "$out/Sources/merge/"
if [ "$(uname)" = Linux ]; then
    # What only a Mac or an iPhone has.
    cd "$out/Sources/SnakeKit"
    rm -f GlanceFeed.swift RuleUseMenu.swift ProblemNotice.swift
    sed -i 's/^import Darwin/import Glibc/; s/Darwin\./Glibc./g; s/SOCK_STREAM,/Int32(SOCK_STREAM.rawValue),/; /SO_NOSIGPIPE/d; /^import CryptoKit/d' ./*.swift
    sed -i '/^import SwiftUI/,/^\/\/\/ .*rule/{/^\/\/\/ .*rule/!d}' KeepEdits.swift
    cat > Linux.swift <<'S'
import Foundation
/// Marks are only compared with each other.
enum SHA256 {
    static func hash(data: Data) -> [UInt8] {
        var h: [UInt64] = [14695981039346656037, 1099511628211, 88172645463325252, 1469598103934665603]
        for b in data { for i in h.indices { h[i] = (h[i] ^ UInt64(b)) &* 1099511628211 &+ UInt64(i) } }
        return h.flatMap { x in (0..<8).map { UInt8(truncatingIfNeeded: x >> ($0 * 8)) } }
    }
}
S
    cd - >/dev/null
    cat > "$out/Sources/SnakeGlance/Linux.swift" <<'S'
import Foundation
extension FileManager {
    func containerURL(forSecurityApplicationGroupIdentifier: String) -> URL? { nil }
}
S
fi
cat > "$out/Package.swift" <<'P'
// swift-tools-version: 6.2
import PackageDescription
let v5: [SwiftSetting] = [.swiftLanguageMode(.v5)]
let package = Package(name: "merge", platforms: [.macOS(.v26)], targets: [
    .target(name: "SnakeGlance", swiftSettings: v5),
    .target(name: "SnakeKit", dependencies: ["SnakeGlance"], swiftSettings: v5),
    .executableTarget(name: "merge", dependencies: ["SnakeKit"], swiftSettings: v5),
])
P
swift build --package-path "$out" >&2
echo "$(swift build --package-path "$out" --show-bin-path)/merge"
