// The code that the router (github.com/irisariuan/snake) and the client
// core share. A module of its own, so that the router takes nothing else
// from the core and none of its dependencies. Each folder is a feature that
// a program takes by importing it; only those that import snakey put it
// into the program.
module github.com/irisariuan/snake-core/shared

go 1.26.12

require golang.org/x/net v0.65.0

require (
	filippo.io/nistec v0.0.4 // indirect
	github.com/dunglas/httpsfv v1.1.2 // indirect
	github.com/dustin/go-humanize v1.1.0 // indirect
	github.com/flynn/noise v1.1.0 // indirect
	github.com/google/uuid v1.6.0 // indirect
	github.com/mattn/go-isatty v0.0.24 // indirect
	github.com/ncruces/go-strftime v1.1.0 // indirect
	github.com/quic-go/qpack v0.6.0 // indirect
	github.com/quic-go/quic-go v0.67.0 // indirect
	github.com/remyoudompheng/bigfft v0.0.0-20230129092748-24d4a6f8daec // indirect
	github.com/yosida95/uritemplate/v3 v3.0.2 // indirect
	modernc.org/libc v1.83.0 // indirect
	modernc.org/libquickjs v0.16.0 // indirect
	modernc.org/mathutil v1.7.1 // indirect
	modernc.org/memory v1.13.1 // indirect
)

require (
	github.com/coder/websocket v1.8.17
	github.com/irisariuan/snake-hiss v0.0.0-20270101034652-36843a6902b4
	github.com/irisariuan/snakey-protocol v0.8.1-0.20261229094140-76719add0007
	golang.org/x/crypto v0.62.0
	golang.org/x/sys v0.51.0
	golang.org/x/text v0.45.0
	modernc.org/quickjs v0.28.0
)

replace github.com/quic-go/quic-go => github.com/irisariuan/snakey-protocol/third_party/quic-go v0.0.0-20261223201312-482b75d4c1f7

// A copy of the JavaScript engine in which no script can go on after its
// time. A program that uses extension needs this line too.
replace modernc.org/libquickjs => ../third_party/libquickjs
