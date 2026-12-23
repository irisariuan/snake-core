// The code that the router (github.com/irisariuan/snake) and the client
// core share. A module of its own, so that the router takes nothing else
// from the core: not its dependencies, and not its version of snakey.
module github.com/irisariuan/snake-core/shared

go 1.26.12

require golang.org/x/net v0.62.0

require golang.org/x/text v0.43.0 // indirect
