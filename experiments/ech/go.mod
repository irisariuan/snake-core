module echlab

go 1.27

require (
	github.com/irisariuan/snake-core v0.0.0
	github.com/irisariuan/snake-core/shared v0.0.0
	golang.org/x/crypto v0.62.0
	golang.org/x/net v0.65.0
)

require golang.org/x/text v0.45.0 // indirect

replace github.com/irisariuan/snake-core => ../..

replace github.com/irisariuan/snake-core/shared => ../../shared
