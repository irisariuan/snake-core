module github.com/irisariuan/snake-core

go 1.26.12

require (
	github.com/Microsoft/go-winio v0.6.4
	github.com/irisariuan/snake-core/shared v0.0.0
	github.com/irisariuan/snake-hiss v0.0.0-20270102074147-63744cee2721
	github.com/irisariuan/snakey-protocol v0.8.1-0.20261229094140-76719add0007
	github.com/tailscale/wf v0.0.0-20261217075928-a7e78b7e3968
	golang.org/x/mobile v0.0.0-20261210021432-8278c22f72ca
	golang.org/x/net v0.65.0
	golang.org/x/sys v0.51.0
	golang.zx2c4.com/wireguard v0.0.0-20261024220952-b3bc704ef0ee
	golang.zx2c4.com/wireguard/windows v1.1.1
	gvisor.dev/gvisor v0.0.0-20250503011706-39ed1f5ac29c
)

require (
	filippo.io/nistec v0.0.4 // indirect
	github.com/BurntSushi/toml v1.6.0 // indirect
	github.com/coder/websocket v1.8.17 // indirect
	github.com/dunglas/httpsfv v1.1.2 // indirect
	github.com/dustin/go-humanize v1.1.0 // indirect
	github.com/flynn/noise v1.1.0 // indirect
	github.com/google/btree v1.1.2 // indirect
	github.com/google/uuid v1.6.0 // indirect
	github.com/mattn/go-isatty v0.0.24 // indirect
	github.com/ncruces/go-strftime v1.1.0 // indirect
	github.com/quic-go/qpack v0.6.0 // indirect
	github.com/quic-go/quic-go v0.67.0 // indirect
	github.com/remyoudompheng/bigfft v0.0.0-20230129092748-24d4a6f8daec // indirect
	github.com/yosida95/uritemplate/v3 v3.0.2 // indirect
	go4.org/netipx v0.0.0-20260823151212-3075585bcbeb // indirect
	golang.org/x/crypto v0.62.0 // indirect
	golang.org/x/exp/typeparams v0.0.0-20261206190424-7640f1e0f9bf // indirect
	golang.org/x/mod v0.44.0 // indirect
	golang.org/x/sync v0.25.0 // indirect
	golang.org/x/text v0.45.0 // indirect
	golang.org/x/time v0.15.0 // indirect
	golang.org/x/tools v0.54.0 // indirect
	golang.zx2c4.com/wintun v0.0.0-20230126152724-0fa3db229ce2 // indirect
	honnef.co/go/tools v0.8.2 // indirect
	modernc.org/libc v1.83.0 // indirect
	modernc.org/libquickjs v0.16.0 // indirect
	modernc.org/mathutil v1.7.1 // indirect
	modernc.org/memory v1.13.1 // indirect
	modernc.org/quickjs v0.28.0 // indirect
)

replace github.com/quic-go/quic-go => github.com/irisariuan/snakey-protocol/third_party/quic-go v0.0.0-20261223201312-482b75d4c1f7

replace github.com/irisariuan/snake-core/shared => ./shared

// The JavaScript engine of extensions (shared/extension): see shared/go.mod.
replace modernc.org/libquickjs => ./third_party/libquickjs
