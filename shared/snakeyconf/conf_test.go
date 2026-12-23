package snakeyconf

import (
	"errors"
	"strings"
	"testing"

	"github.com/irisariuan/snakey-protocol/snakey/auth"
	"github.com/irisariuan/snakey-protocol/snakey/mamba"
)

// testInvite is a server's invite with every protocol but Krait.
func testInvite(t *testing.T, edit func(*Invite)) string {
	t.Helper()
	server, err := NewKeys("server")
	if err != nil {
		t.Fatal(err)
	}
	knock, err := auth.NewKnockKey()
	if err != nil {
		t.Fatal(err)
	}
	inv := Invite{Version: 1, ServerPin: server.Pin, KnockKey: knock.String(), MambaKey: server.MambaPub,
		Endpoints: Endpoints{QUICAddr: "home.example.net:4443", MambaAddr: "home.example.net:7443", CobraAddr: "home.example.net:7443",
			WSURL: "wss://home.example.net:4443/x", PinOuter: true, Order: []string{"mamba", "cobra", "quic", "ws"}}}
	if edit != nil {
		edit(&inv)
	}
	return inv.String()
}

// A configuration a snake router saved: "public" for the Mamba key's
// public half and the congestion control outside the quic part.
func TestRouterSpelling(t *testing.T) {
	c, err := Import(testInvite(t, func(i *Invite) { i.Endpoints.MambaAddr = "" }), "router", nil)
	if err != nil {
		t.Fatal(err)
	}
	old := strings.Replace(c.Text(), `"pub"`, `"public"`, 1)
	if old == c.Text() {
		t.Fatalf("no public key in %s", old)
	}
	got, err := Parse(old)
	if err != nil || got.Cobra.Pub != c.Cobra.Pub || got.MambaPub() != c.Cobra.Pub {
		t.Fatalf("%v: %+v", err, got)
	}
	if got.Text() != c.Text() {
		t.Errorf("written as %s", got.Text())
	}
	// A key that is not the private key's half is refused in either
	// spelling.
	_, other, err := mamba.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Parse(strings.Replace(old, c.Cobra.Pub, other.String(), 1)); err == nil {
		t.Error("took a public key of another device")
	}

	c.Congestion = "nonsense"
	if _, err := Parse(c.Text()); err == nil {
		t.Errorf("outer congestion: %v", err)
	}
	c.QUIC.Congestion = "bbr"
	if _, err := Parse(c.Text()); err != nil {
		t.Errorf("the quic part's own goes first: %v", err)
	}
}

func TestInviteErrors(t *testing.T) {
	v := VersionError{}
	if _, err := ParseInvite(testInvite(t, func(i *Invite) { i.Version = 2 })); !errors.As(err, &v) || v.Version != 2 {
		t.Errorf("version: %v", err)
	}
	c, err := Import(testInvite(t, nil), "phone", nil)
	if err != nil {
		t.Fatal(err)
	}
	before := c.Text()
	for name, line := range map[string]string{
		"no invite": "nonsense",
		"damaged":   InvitePrefix + "??",
		"no pin":    testInvite(t, func(i *Invite) { i.ServerPin = "x" }),
	} {
		if changed, err := c.ApplyInvite(line); err == nil || changed || c.Text() != before {
			t.Errorf("%s: %v %v", name, changed, err)
		}
	}
	k := (*KeyError)(nil)
	c.Key = ""
	if _, err := Parse(c.Text()); !errors.As(err, &k) {
		t.Errorf("no key: %v", err)
	}
}

// Written by hand: Cobra names the server's key and leaves its own to the
// Mamba part, whose public half is not written down.
func TestCobraWithMambaKey(t *testing.T) {
	c, err := Import(testInvite(t, nil), "router", nil)
	if err != nil {
		t.Fatal(err)
	}
	pub := c.Mamba.Pub
	c.Cobra.ServerKey, c.Mamba.Pub = c.Mamba.ServerKey, ""
	got, err := Parse(c.Text())
	if err != nil || got.MambaPub() != pub {
		t.Fatalf("%v: %+v", err, got)
	}
}
