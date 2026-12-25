package server

import (
	"testing"

	"github.com/irisariuan/snakey-protocol/snakey/auth"

	"github.com/irisariuan/snake-core/shared/config"
	"github.com/irisariuan/snake-core/shared/decide"
)

func decideNew(cfg *config.Config) *decide.Engine { return decide.New(cfg, nil) }

func testPin(t *testing.T) string {
	t.Helper()
	_, _, pin, err := auth.GenerateIdentity("device")
	if err != nil {
		t.Fatal(err)
	}
	return pin
}
