# Build and test

## Before you start

- Go 1.26.12 or newer (`go.mod` says which).
- For OpenVPN: `git submodule update --init` fetches its source.

## Tests

```sh
go test ./...                 # the core
go -C shared test ./...       # the shared packages: a module of their own
```

Some tests read documents. They fail when the document no longer fits the code:

| Document | Test |
|---|---|
| [RULES.md](../RULES.md) | `rules/doc_test.go` runs every example, and wants every command and option described |
| [COMMAND.md](COMMAND.md) | `cmd/snake/doc_test.go` compares the help texts |
| [API.md](API.md) | `daemon/doc_test.go` compares the list of calls |
| Links between documents | `python3 .github/wiki/wiki.py` |

### End to end

These run the real helper, with a real virtual interface. Run the Mac and Windows
ones on a test machine.

`sudo` often does not find Go. Then write `sudo env "PATH=$PATH" sh test/…`.

| Script | System | What it does to your machine |
|---|---|---|
| `sudo sh test/e2e-linux.sh` | Linux | nothing: private network namespaces |
| `sudo sh test/e2e-linux-home.sh` | Linux | the same, with a stand-in for the router |
| `sudo sh test/e2e-linux-phone.sh` | Linux | the same, as a phone app runs the core |
| `sudo sh test/e2e-linux-ovpn.sh`, `e2e-linux-ovpn-server.sh` | Linux | the same, with OpenVPN |
| `sudo sh test/e2e-darwin.sh` | macOS | **routes the whole Mac** for a minute or two, with breaks, changes pf and forwarding while it runs, and **removes an installed Snake helper** |
| `sudo sh test/e2e-darwin-ovpn-server.sh OPENVPN` | macOS | **routes the whole Mac** for some seconds |
| `pwsh test/e2e-windows.ps1` | Windows, as administrator | **routes the whole computer** for a few minutes; adds firewall rules and test adapters, and switches forwarding on |
| `pwsh test/e2e-windows-service.ps1` | Windows, as administrator | **routes the whole computer** for about a minute, makes a user `snaketest` for a while, and **deletes the Snake settings and keys of this computer and removes its helper** |
| `sh test/e2e-android-ovpn.sh` | an emulator or phone on adb | only the OpenVPN part, no VPN on the device |

`test/bench-linux.sh` measures the speed. What each script needs is in its first
lines.

## Builds for the apps

[snake-app](https://github.com/irisariuan/snake-app) calls these scripts. You need
them alone only to test a change here.

| Script | Makes | Needs |
|---|---|---|
| `sh scripts/build-mac-helper.sh [OUT]` | The Mac helper with OpenVPN, the `snake` command and the `openvpn` program | Homebrew: asio, fmt, lz4, openssl@3, autoconf, automake, libtool, pkg-config |
| `.\scripts\build-windows-helper.ps1 [-Out FILE]` | The Windows helper with OpenVPN | MSYS2 |
| `sh scripts/build-ios-core.sh [DIR]` | `Mobile.xcframework` | A Mac with Xcode; Homebrew: asio, fmt |
| `sh scripts/build-android.sh [OUT]` | `snakecore.aar` | JDK, Android SDK (`ANDROID_HOME`) and NDK (`ANDROID_NDK_HOME`), perl, make |

The iPhone and Android builds make OpenSSL and LZ4 first. That takes some minutes,
once. `SNAKE_NO_OPENVPN=1` (iPhone) and `SNAKE_OPENVPN=0` (Android) leave OpenVPN
out. `SKIP_OPENVPN=1` leaves out only the Mac's `openvpn` program, not the client.

### OpenVPN

A plain `go build` has no OpenVPN client. `snake status` says so then. With it, on
Debian or Ubuntu:

```sh
sudo apt-get install libasio-dev libfmt-dev liblz4-dev libssl-dev
git submodule update --init
go build -tags openvpn3 ./cmd/snaked
```

### The sync of policies

`shared/policysync` and the `Sync` folder of SnakeKit in snake-app must come to the
same result, so a change in one belongs in the other too. That is about what a round
does, not about iCloud: `SyncMerge`, `SyncUnits`, `SyncRound`, `SyncApply`,
`SyncExport`, `SyncHere`, `SyncOwn`, `SyncVault`, `SyncSwitches` and what they use.
`go test` compares the package with answers of SnakeKit that are kept in
`testdata/*.jsonl.gz`. To compare it with SnakeKit itself, on documents and devices
made at random, you need Swift 6.2 and a clone of snake-app:

```sh
cd shared/policysync
export SNAKE_SWIFT_MERGE=$(testdata/swift.sh ~/snake-app /tmp/merge)
SNAKE_SWIFT_CASES=20000 go test . -run TestSameAsSwift     # merges
SNAKE_SWIFT_CASES=8000 go test . -run TestRoundsAsSwift    # whole rounds
SNAKE_SWIFT_KEEP=1 go test .   # keeps new answers, after a change in both
```

`SNAKE_SWIFT_SEED` makes other ones. With `SNAKE_SWIFT_SHOW=/tmp/round`, a round that
differs is written to `/tmp/round.asked`, `.got` and `.want`.

## CI

`ci.yml` tests a pull request by the files it changes: a file for Windows only
starts the Windows jobs, and documents start none of the app jobs. The Linux jobs
always run. Whoever adds a folder adds a line there, or everything runs.

`docs.yml` checks the links between the documents. On `main` it also copies them to
the wiki.

## Pinned versions

| What | Why |
|---|---|
| gVisor | It is the version that wireguard-go is built with. Newer ones do not compile with it |
| `quic-go` (`replace` in both `go.mod` files) | The patched copy from snakey-protocol |
| `libquickjs` (`replace`) | The changed copy in `third_party/` |
| gomobile | The version in `go.mod`, so that every build is the same |

After a change in `shared/`, the router's pin has to move before routers get it.
The apps build with the newest `main` and have no pin.

A change in [snake-hiss](https://github.com/irisariuan/snake-hiss) (rules and
matching sites) gets here when both `go.mod` files name its commit:

```sh
go get github.com/irisariuan/snake-hiss@main && go mod tidy
go -C shared get github.com/irisariuan/snake-hiss@main && go -C shared mod tidy
```
