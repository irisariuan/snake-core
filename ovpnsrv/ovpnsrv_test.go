package ovpnsrv

import (
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/irisariuan/snake-core/shared/config"
)

// Keys are made once and go together; clients get the next free
// address and a profile that pins this server.
func TestFillAndClients(t *testing.T) {
	var c config.OpenVPN
	changed, err := Fill(&c)
	if err != nil || !changed {
		t.Fatalf("fill: %v %v", changed, err)
	}
	if err := Check(&c); err != nil {
		t.Fatal(err)
	}
	if changed, _ := Fill(&c); changed {
		t.Error("filled again")
	}
	if _, err := AddClient(&c, "phone", ""); err == nil {
		t.Error("a profile without a host")
	}
	p1, err := AddClient(&c, "phone", "home.example.net")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := AddClient(&c, "laptop", "home.example.net"); err != nil {
		t.Fatal(err)
	}
	if c.Clients[0].Address != "10.99.0.2" || c.Clients[1].Address != "10.99.0.3" || c.Clients[0].CN == c.Clients[1].CN {
		t.Fatalf("clients %+v", c.Clients)
	}
	for _, want := range []string{"remote home.example.net 1194", "proto udp", "verify-x509-name snake-openvpn-server name", "remote-cert-tls server", "<tls-crypt>", "BEGIN PRIVATE KEY"} {
		if !strings.Contains(p1, want) {
			t.Errorf("profile lacks %q", want)
		}
	}
	// A removed client's address is free again, its name never.
	s := config.Server{OpenVPN: c}
	old := s
	old.OpenVPN.Clients = append([]config.OpenVPNClient(nil), c.Clients...)
	s.OpenVPN.Clients = s.OpenVPN.Clients[1:]
	s.KeepSecrets(&old)
	if len(s.OpenVPN.Revoked) != 1 || s.OpenVPN.Revoked[0] != c.Clients[0].CN {
		t.Fatalf("revoked %v", s.OpenVPN.Revoked)
	}
	// An app sending the old list back does not bring it back.
	again := old
	again.OpenVPN.Revoked = nil
	again.KeepSecrets(&s)
	if err := again.Validate(); err == nil {
		t.Error("a removed client came back")
	}
	if a, _ := freeAddr(&s.OpenVPN); a != netip.MustParseAddr("10.99.0.2") {
		t.Errorf("free address %v", a)
	}
}

func TestServerConf(t *testing.T) {
	var c config.OpenVPN
	Fill(&c)
	c.TCP, c.Port, c.Network = true, 443, "10.50.0.0/16"
	text := ServerConf(&c, ServerConfOptions{Dev: "dev snakeovpn\ndev-type tun", CCD: `C:\x\ccd`, Status: "/run/s", DNS: netip.MustParseAddr("198.18.0.2"), User: "nobody", Group: "nogroup", Mark: 7, Multihome: true})
	for _, want := range []string{"proto tcp-server", "port 443", "server 10.50.0.0 255.255.0.0", "topology subnet", "ccd-exclusive",
		`client-config-dir "C:\\x\\ccd"`, `push "dhcp-option DNS 198.18.0.2"`, `push "redirect-gateway def1 ipv6"`, `push "ifconfig-ipv6 fd53:6e61:6b65::2/64 fd53:6e61:6b65::1"`,
		`push "block-ipv6"`, "\nblock-ipv6\n", `push "block-outside-dns"`, "verify-client-cert require",
		"\nmark 7\n", "user nobody", "group nogroup", "dh none", "<key>\n-----BEGIN PRIVATE KEY"} {
		if !strings.Contains(text, want) {
			t.Errorf("configuration lacks %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, "explicit-exit-notify") {
		t.Error("explicit-exit-notify is for UDP")
	}
	if strings.Contains(text, "multihome") {
		t.Error("multihome is for UDP")
	}
	c.TCP = false
	if text := ServerConf(&c, ServerConfOptions{}); !strings.Contains(text, "explicit-exit-notify 1\n") {
		t.Error("UDP server does not tell its clients when it stops")
	} else if strings.Contains(text, "\nmark ") {
		t.Error("a mark where there is none (macOS and Windows refuse the option)")
	} else if strings.Contains(text, "multihome") {
		t.Error("multihome where there is none")
	}
	if text := ServerConf(&c, ServerConfOptions{Multihome: true}); !strings.Contains(text, "\nmultihome\n") {
		t.Error("no multihome")
	}
}

func TestOnlyAdded(t *testing.T) {
	var c config.OpenVPN
	Fill(&c)
	c.On = true
	AddClient(&c, "a", "vpn.example")
	more := c
	more.Clients = slices.Clone(c.Clients)
	AddClient(&more, "b", "vpn.example")
	if !onlyAdded(c, more) {
		t.Error("an added client restarts the server")
	}
	if onlyAdded(more, c) {
		t.Error("a removed client does not restart the server")
	}
	other := more
	other.Port = 1195
	if onlyAdded(c, other) {
		t.Error("a new port does not restart the server")
	}
}

func TestGoodHost(t *testing.T) {
	for h, want := range map[string]bool{"vpn.example.com": true, "192.0.2.1": true, "2001:db8::1": true,
		"": false, "a b": false, "x\vy": false, "-x": false, "a;b": false, "vpn.example:443": false, "a\x00": false} {
		if goodHost(h) != want {
			t.Errorf("goodHost(%q) = %v", h, !want)
		}
	}
}

func TestConnected(t *testing.T) {
	for line, want := range map[string]string{
		"192.0.2.7:51000":             "192.0.2.7:51000",
		"udp4:192.0.2.7:51000":        "192.0.2.7:51000",
		"tcp4-server:192.0.2.7:51000": "192.0.2.7:51000",
		"udp6:[2001:db8::7]:51000":    "[2001:db8::7]:51000",
		"2001:db8::7":                 "2001:db8::7",
	} {
		status := "TITLE,OpenVPN\nHEADER,CLIENT_LIST,Common Name,Real Address,Virtual Address\nCLIENT_LIST,cabc12345," + line + ",10.99.0.2,,1,2\nCLIENT_LIST,cunknown1,192.0.2.8:1,10.99.0.9\nEND\n"
		got := connected(status, map[string]string{"cabc12345": "phone"})
		if len(got) != 1 || got[0] != (Connected{Name: "phone", From: want}) {
			t.Errorf("%s: %+v", line, got)
		}
	}
}
