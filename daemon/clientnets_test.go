package daemon

import (
	"net/netip"
	"testing"

	"github.com/irisariuan/snake-core/shared/config"
)

// The networks follow the configuration: also those of the servers
// being replaced until the change is done.
func TestClientNets(t *testing.T) {
	d := &Daemon{}
	is := func(s string) bool { return d.isClient(netip.MustParseAddr(s)) }
	if is("10.99.0.2") {
		t.Fatal("a client without any server")
	}
	old := &config.Server{OpenVPN: config.OpenVPN{On: true, Network: "10.50.0.0/24"}, WireGuard: config.WireGuard{On: true}}
	d.changeClientNets(nil, old)()
	if !is("10.50.0.2") || !is("10.97.0.2") || is("10.98.0.2") || is("192.168.1.2") {
		t.Fatal("OpenVPN and WireGuard on")
	}
	done := d.changeClientNets(old, &config.Server{On: true})
	if !is("10.50.0.2") || !is("10.98.0.2") {
		t.Fatal("during the change")
	}
	done()
	if is("10.50.0.2") || is("10.97.0.2") || !is("10.98.0.2") {
		t.Fatal("after the change")
	}
}
