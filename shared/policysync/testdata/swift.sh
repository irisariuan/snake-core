#!/bin/bash
# Builds SnakeKit's sync for TestSameAsSwift and TestRoundsAsSwift, with Swift
# 6.2 on Linux or a Mac: swift.sh SNAKE-APP-FOLDER BUILD-FOLDER, and prints the
# program's path.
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
enum SHA256 {
    private static let k: [UInt32] = {
        // The fractions of the cube roots of the first 64 primes.
        let primes = (2...311).filter { n in !(2..<n).contains { n % $0 == 0 } }
        return primes.map { p in
            var low: UInt64 = 0, high: UInt64 = 7 << 32
            while low + 1 < high {
                let mid = (low + high) / 2, square = mid.multipliedFullWidth(by: mid)
                // mid^3 against p << 96, in 128 bits.
                let cube = (UInt128(square.high) << 64 | UInt128(square.low)).multipliedReportingOverflow(by: UInt128(mid))
                if !cube.overflow, cube.partialValue <= UInt128(p) << 96 { low = mid } else { high = mid }
            }
            return UInt32(truncatingIfNeeded: low)
        }
    }()

    static func hash(data: Data) -> [UInt8] {
        var h: [UInt32] = [0x6a09_e667, 0xbb67_ae85, 0x3c6e_f372, 0xa54f_f53a, 0x510e_527f, 0x9b05_688c, 0x1f83_d9ab, 0x5be0_cd19]
        var all = [UInt8](data) + [0x80]
        while all.count % 64 != 56 { all.append(0) }
        all += (0..<8).reversed().map { UInt8(truncatingIfNeeded: data.count * 8 >> ($0 * 8)) }
        func turn(_ x: UInt32, _ n: UInt32) -> UInt32 { x >> n | x << (32 - n) }
        for at in stride(from: 0, to: all.count, by: 64) {
            var w = (0..<16).map { i in all[(at + i * 4)..<(at + i * 4 + 4)].reduce(UInt32(0)) { $0 << 8 | UInt32($1) } }
            for i in 16..<64 {
                let a = w[i - 15], b = w[i - 2]
                let s0 = turn(a, 7) ^ turn(a, 18) ^ a >> 3, s1 = turn(b, 17) ^ turn(b, 19) ^ b >> 10
                w.append(w[i - 16] &+ s0 &+ w[i - 7] &+ s1)
            }
            var v = h
            for i in 0..<64 {
                let s1 = turn(v[4], 6) ^ turn(v[4], 11) ^ turn(v[4], 25), s0 = turn(v[0], 2) ^ turn(v[0], 13) ^ turn(v[0], 22)
                let one = v[7] &+ s1 &+ (v[4] & v[5] ^ ~v[4] & v[6]) &+ k[i] &+ w[i]
                let two = s0 &+ (v[0] & v[1] ^ v[0] & v[2] ^ v[1] & v[2])
                v = [one &+ two, v[0], v[1], v[2], v[3] &+ one, v[4], v[5], v[6]]
            }
            for i in 0..<8 { h[i] = h[i] &+ v[i] }
        }
        return h.flatMap { x in (0..<4).reversed().map { UInt8(truncatingIfNeeded: x >> ($0 * 8)) } }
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
