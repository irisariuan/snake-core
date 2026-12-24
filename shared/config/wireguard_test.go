package config

import (
	"encoding/base64"
	"strings"
	"testing"
)

func wgClient(name, addr string, key byte) WireGuardClient {
	return WireGuardClient{Name: name, Address: addr, PublicKey: base64.StdEncoding.EncodeToString([]byte(strings.Repeat(string(rune('a'+key)), 32)))}
}

func TestWireGuardValidate(t *testing.T) {
	ok := Server{WireGuard: WireGuard{On: true, Clients: []WireGuardClient{wgClient("a", "10.97.0.2", 0), wgClient("b", "10.97.0.3", 1)}}}
	if err := ok.Validate(); err != nil {
		t.Fatal(err)
	}
	// Not in use, its network may be anyone's (files from before it).
	if err := (&Server{Address: "10.97.0.1/24"}).Validate(); err != nil {
		t.Fatal(err)
	}
	on := func(cs ...WireGuardClient) Server { return Server{WireGuard: WireGuard{On: true, Clients: cs}} }
	bad := map[string]Server{
		"the snakey server's network": {Address: "10.97.0.1/24", WireGuard: WireGuard{On: true}},
		"the OpenVPN server's":        {OpenVPN: OpenVPN{On: true, Network: "10.97.0.0/24"}, WireGuard: WireGuard{On: true}},
		"the capture's":               {WireGuard: WireGuard{On: true, Network: "198.18.4.0/24"}},
		"a gateway device in it":      {Gateway: Gateway{Devices: []GatewayDevice{{Name: "tv", Address: "10.97.0.9"}}}, WireGuard: WireGuard{On: true}},
		"port":                        {WireGuard: WireGuard{Port: 70000}},
		"network":                     {WireGuard: WireGuard{Network: "fd00::/64"}},
		"one key twice":               on(wgClient("a", "10.97.0.2", 0), wgClient("b", "10.97.0.3", 0)),
		"one address twice":           on(wgClient("a", "10.97.0.2", 0), wgClient("b", "10.97.0.2", 1)),
		"the server's address":        on(wgClient("a", "10.97.0.1", 0)),
		"no key":                      on(WireGuardClient{Name: "a", Address: "10.97.0.2"}),
		"one name twice":              {Devices: []ServerDevice{{Name: "A"}}, WireGuard: WireGuard{Clients: []WireGuardClient{wgClient("a", "10.97.0.2", 0)}}},
	}
	for what, s := range bad {
		if s.Validate() == nil {
			t.Errorf("accepted: %s", what)
		}
	}
}

func TestWireGuardKeyStaysHere(t *testing.T) {
	old := &Server{WireGuard: WireGuard{PrivateKey: "secret"}}
	p := old.Public()
	if p.WireGuard.PrivateKey != "" {
		t.Fatal("Public shows the private key")
	}
	p.KeepSecrets(old)
	if p.WireGuard.PrivateKey != "secret" {
		t.Fatal("the key was not kept")
	}
}
