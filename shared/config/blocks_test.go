package config

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestBlocks(t *testing.T) {
	was := NoApps
	defer func() { NoApps = was }()
	text := `@rules 2.2
var work = false
@place app {
  app("Slack"|"Mail")
  app("Mail") and ads.example -> drop
  !app("Safari")
  app("Work") and a.example -> set($work, true)
}

@place policy {
  b.example
}
@place mitm {
  b.example
}`
	const on, mitm = `{"place":"app","from":3,"to":8,"state":"on"},{"place":"policy","from":10,"to":12,"state":"on"}`, `{"place":"mitm","from":13,"to":15,"state":"`
	const off = `{"place":"app","from":3,"to":8,"state":"off","lost":[{"what":"route","who":["Slack","Mail"]},{"what":"drop","who":["Mail"]},{"what":"exclude","who":["Safari"]},{"what":"set","who":["work"]}]}`
	for _, x := range []struct {
		none bool // no apps here
		mitm bool
		held bool
		text string
		want string
	}{
		{false, true, false, text, on + "," + mitm + `on"}`},
		{false, false, false, text, on + "," + mitm + `mitm_off"}`},
		{false, true, true, text, on + "," + mitm + `held"}`},
		{true, true, false, text, off + `,{"place":"policy","from":10,"to":12,"state":"on"},` + mitm + `on"}`},
		{true, true, false, "@rules 2.2\n@place app {\napp(\"A\") and a.example\n}\n@place mitm {\n*\n}", `{"place":"app","from":2,"to":4,"state":"off","lost":[{"what":"route","who":["A"]}]},{"place":"mitm","from":5,"to":7,"state":"empty"}`},
		{true, true, false, "@rules 2.2\n@place app\napp(\"A\")", `{"place":"app","from":1,"to":3,"state":"off","lost":[{"what":"route","who":["A"]}]}`},
		{true, true, false, "@rules 2.2\na.example", ""},
		{true, true, false, "@rules 2.2\n# see @place\na.example", ""},
		{true, true, false, "@rules 2.2\n@place app {\nlocal var x = false\napp(\"A*\") and not app(\"AB\") and a.example -> set($x, true)\napp(\"A*\") and not app(\"AB\") and $x -> route\n}", `{"place":"app","from":2,"to":6,"state":"off","lost":[{"what":"route","who":["A*"]},{"what":"set","who":["x"]}]}`},
		{true, true, false, "@rules 2.2\n@place app {\napp(\"A\") and a.example -> drop\n}\n@place mitm {\n*\n}", `{"place":"app","from":2,"to":4,"state":"off","lost":[{"what":"drop","who":["A"]}]},{"place":"mitm","from":5,"to":7,"state":"on"}`},
		{true, true, false, "@rules 2\na.example", ""},
		{true, true, false, "a.example", ""},
		{true, true, false, "@rules 2.2\n@place app {\nb.example\n}", ""},
	} {
		NoApps = x.none
		c := Default()
		c.MITM.On = x.mitm
		b, _ := json.Marshal(c.Blocks(Policy{ID: 1, Domains: strings.Split(x.text, "\n"), MITMHeld: x.held}))
		if got := strings.TrimSuffix(strings.TrimPrefix(string(b), "["), "]"); got != x.want && !(x.want == "" && got == "null") {
			t.Errorf("%+v\n%s", x, got)
		}
	}

	// With All Traffic the sites of a MITM block are also those of who is not left out.
	NoApps = true
	c := Default()
	c.MITM.On = true
	for line, want := range map[string]string{`!app("Safari")`: BlockOn, `app("A")`: BlockEmpty, `app("A") -> drop`: BlockOn} {
		b := c.Blocks(Policy{ID: 1, AllTraffic: true, Domains: strings.Split("@rules 2.2\n@place app {\n"+line+"\n}\n@place mitm {\na.example\n}", "\n")})
		if len(b) != 2 || b[1].State != want {
			t.Errorf("%s: %+v", line, b)
		}
	}
}
