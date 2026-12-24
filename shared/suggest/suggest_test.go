package suggest

import (
	"slices"
	"strings"
	"testing"
)

// at asks for suggestions at the | in text.
func at(r Rule, text string) []string {
	before, after, _ := strings.Cut(text, "|")
	c := r.Complete(before+after, Units(before))
	if c == nil {
		return nil
	}
	var out []string
	for _, it := range c.Items {
		out = append(out, before[:ByteAt(before, c.Start)]+it.Text)
	}
	return out
}

func TestComplete(t *testing.T) {
	r := Rule{Start: Start, Share: []Item{{Text: "kids", Kind: "value"}, {Text: "bad;name", Kind: "value"}}}
	for _, c := range []struct {
		text string
		want []string // nil: nothing
	}{
		{"dr|", []string{"drop:", "drop[", "drop[blockDNS=true]:"}},
		{"\U0001F600.example.com\n  drop[t|", []string{"\U0001F600.example.com\n  drop[type=", "\U0001F600.example.com\n  drop[ttl="}},
		{"drop[type=|", []string{"drop[type=reject", "drop[type=pretend"}},
		{"session[ttl=10m;share=|", []string{"session[ttl=10m;share=global", "session[ttl=10m;share=kids"}},
		{"session[share=k|", []string{"session[share=kids", "session[share=k]:", "session[share=k;"}},
		{"session[share=kids;s|", []string{"session[share=kids;share="}},
		{"session[ttl=1h;onlookup=true;share=global;share=kids;|", nil},
		{"session[share=kids;share=|", []string{"session[share=kids;share=global"}},
		{"if:example.com;then:dr|", []string{"if:example.com;then:drop:", "if:example.com;then:drop[", "if:example.com;then:drop[blockDNS=true]:"}},
		{"asn:1|", nil},
		{"# dr|", nil},
		{"example.com # dr|", nil},
	} {
		if got := at(r, c.text); !slices.Equal(got, c.want) {
			t.Errorf("%q: %q, want %q", c.text, got, c.want)
		}
	}
}

// Every option and value the table offers is one the parser knows.
func TestOptionTable(t *testing.T) {
	for _, o := range ruleOptions {
		r := optionRule{word: "drop", target: "example.com"}
		if o.name == "matchReverseDNS" {
			r.word = "route"
		}
		if o.name == "mode" {
			r = optionRule{word: "redirect", target: "a.example;to:b.example"}
		}
		if o.name == "onfail" {
			r = optionRule{word: "extension", target: "name"}
		}
		for _, v := range o.values {
			opts := o.name + "=" + v.Text
			if o.name == "set" {
				opts += ";ttl=-1"
			}
			if !r.takes(opts) {
				t.Errorf("%s is refused", opts)
			}
		}
	}
}
