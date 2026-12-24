package daemon

import (
	"slices"
	"testing"

	"github.com/irisariuan/snake-core/shared/config"
)

// A changed copy never changes the configuration it came from (the
// running one, which GET reads without the lock).
func TestCloneKeepsRevokedApart(t *testing.T) {
	cur := &config.Server{OpenVPN: config.OpenVPN{
		Clients: []config.OpenVPNClient{{Name: "a", CN: "caaaaaaaaaaaaaaaa", Address: "10.99.0.2"}},
		Revoked: []string{"czzzzzzzzzzzzzzzz"},
	}}
	c := cloneServer(cur)
	c.OpenVPN.Clients = nil
	c.KeepSecrets(cur)
	if !slices.Equal(cur.OpenVPN.Revoked, []string{"czzzzzzzzzzzzzzzz"}) || len(cur.OpenVPN.Clients) != 1 {
		t.Fatalf("running configuration changed: %+v", cur.OpenVPN)
	}
	if !slices.Equal(c.OpenVPN.Revoked, []string{"caaaaaaaaaaaaaaaa", "czzzzzzzzzzzzzzzz"}) {
		t.Fatalf("revoked %v", c.OpenVPN.Revoked)
	}
}
