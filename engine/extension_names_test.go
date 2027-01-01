package engine

import (
	"strings"
	"testing"

	"github.com/irisariuan/snake-core/shared/config"
	"github.com/irisariuan/snake-core/shared/decide"
	"github.com/irisariuan/snake-core/shared/extension"
	hiss "github.com/irisariuan/snake-hiss"
)

// Rules in Hiss go by a function that an extension declares, and what it starts while
// it looks at a connection counts for that one already.
func TestExtensionNames(t *testing.T) {
	const code = `// @function work(port: number = 1): boolean
// @trigger begun(subject: text)
function work(c, port) { return c.port === port && c.names.includes("work.example") }
function connection(c) { if (c.port === 8444) start("begun", "maths"); return true }`
	rules := strings.Split(`@rules 2.1
use work, begun from extension "Kids"
var busy = false
on begun("maths") -> set($busy, true)
work.example and work(8443) -> route
play.example and extension("Kids") == "block" -> drop
play.example and $busy -> route`, "\n")
	r := newRigWith(t, []config.Policy{{ID: 1, Name: "asks", Enabled: true, Tunnels: []string{"tokyo"}, Domains: rules}}, func(c *config.Config) {
		c.Extensions = []config.Extension{{Name: "Kids", Code: code}}
	})
	r.w.dns["work.example"] = []string{"192.0.2.80"}
	r.w.dns["play.example"] = []string{"192.0.2.81"}
	h := extension.NewHost(extension.NewLocal(extension.Phone), extension.Phone, nil)
	defer h.Close()
	set := func(allowed bool) {
		h.Set([]extension.Source{{Name: "Kids", Code: code, Allowed: allowed, Open: []string{"trigger begun"}}})
		r.e.ForgetExtensions()
	}
	set(true)
	r.e.SetExtensions(h.Connection)
	r.e.SetFunctions(h.Call)
	r.lookup(t, "work.example")
	r.lookup(t, "play.example")
	try := func(what, addr, want string) {
		t.Helper()
		if got, err := r.get(t, addr); err != nil || got != want+":"+addr {
			t.Errorf("%s: %q %v", what, got, err)
		}
	}
	try("it says yes", "192.0.2.80:8443", "tokyo")
	try("it says no", "192.0.2.80:8445", "direct")
	try("not started", "192.0.2.81:8443", "direct")
	try("started by this one", "192.0.2.81:8444", "tokyo")
	try("started before", "192.0.2.81:8443", "tokyo")
	set(false)
	try("no answer: the more protected way", "192.0.2.80:8445", "tokyo")

	// What an extension asks for itself is told to none.
	q := &hiss.Call{Extension: "Kids", Function: "work", Given: []*hiss.Value{{Kind: hiss.Number, Num: 443}}}
	set(true)
	f := decide.Flow{Names: []string{"work.example"}}
	if a := r.e.Told(f, q); a.Failed || a.Value.Num != 1 {
		t.Errorf("%+v", a)
	}
}
