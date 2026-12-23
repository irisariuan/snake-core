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
	github.com/coder/websocket v1.8.17 // indirect
	github.com/dunglas/httpsfv v1.1.2 // indirect
	github.com/flynn/noise v1.1.0 // indirect
	github.com/quic-go/qpack v0.6.0 // indirect
	github.com/quic-go/quic-go v0.67.0 // indirect
	github.com/yosida95/uritemplate/v3 v3.0.2 // indirect
	golang.org/x/crypto v0.62.0 // indirect
	golang.org/x/sys v0.51.0 // indirect
	golang.org/x/text v0.45.0 // indirect
)

require github.com/irisariuan/snakey-protocol v0.6.1-0.20261223173835-3951a43625c3

replace github.com/quic-go/quic-go => github.com/irisariuan/snakey-protocol/third_party/quic-go v0.0.0-20261223173835-3951a43625c3
