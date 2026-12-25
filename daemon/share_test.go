package daemon

import (
	"slices"
	"testing"

	"github.com/irisariuan/snake-core/shared/config"
	"github.com/irisariuan/snake-core/shared/decide"
)

// Rules shared with a device no server knows say so, others do not.
func TestNotShared(t *testing.T) {
	c := &config.Server{Devices: []config.ServerDevice{{Name: "phone"}}, OpenVPN: config.OpenVPN{Clients: []config.OpenVPNClient{{Name: "Laptop"}}},
		WireGuard: config.WireGuard{Clients: []config.WireGuardClient{{Name: "console"}}}, Gateway: config.Gateway{On: true, Devices: []config.GatewayDevice{{Name: "TV"}}}}
	p := config.Default()
	p.Policies = []config.Policy{{ID: 1, Name: "Shop", Enabled: true, Action: config.ActionBlock, Domains: []string{
		"drop[share=Phone;share=laptop;share=console]:a.example", "if:b.example;then:route[share=tv;share=192.168.1.9;share=kids]:c.example", "drop[share=global]:d.example"}}}
	e := decide.New(p, nil)
	want := []string{"Shop: share=kids: no Snake Server on this device has a device of this name, so the rule is not shared"}
	if got := notShared(e.Shares, c); !slices.Equal(got, want) || len(e.Unsupported) != 0 {
		t.Errorf("%q %q", got, e.Unsupported)
	}
	if got := notShared(e.Shares, &config.Server{}); len(got) != 6 {
		t.Errorf("%q", got)
	}
}
