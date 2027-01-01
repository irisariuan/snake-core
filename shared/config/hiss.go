package config

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"

	hiss "github.com/irisariuan/snake-hiss"
	"github.com/irisariuan/snake-hiss/convert"
	"github.com/irisariuan/snake-hiss/interception"
	"github.com/irisariuan/snake-hiss/match"
	"github.com/irisariuan/snake-hiss/ruleset"
)

// The rules of a policy, and those of a rule list, are in one of two versions of
// the rule language. The person chooses which: rules that begin with the line
// "@rules 2" are in Hiss (github.com/irisariuan/snake-hiss), all others in version
// 1. It stands in the rules and not in a setting beside them, so that a program
// that does not know Hiss refuses them and never takes a policy for one without
// rules.
//
//	Policy.Domains, "@rules 2" first --> Hiss --+
//	its lists in Hiss ------------------------- +--> one set of rules
//	its lists in version 1 --> converted -------+

// IsHiss reports whether rules are in Hiss.
func IsHiss(lines []string) bool {
	for _, l := range lines {
		if l = strings.TrimSpace(strings.TrimPrefix(l, "\ufeff")); l != "" {
			return hiss.Headed(l)
		}
	}
	return false
}

// HissTexts are the texts that a policy in Hiss goes by, for
// ruleset.CompileHissAll: its own, then those of its lists. The lists in version 1
// are one text, converted. The error is about a rule that has no form in Hiss: such
// a text is not to be used, as the rule may be what blocks a site.
func (c *Config) HissTexts(p Policy) ([]string, error) {
	texts := []string{strings.Join(p.Domains, "\n")}
	var old []string
	var names []string // of the list that each of old is from
	for _, n := range p.Lists {
		l, ok := c.List(n)
		switch {
		case !ok:
		case IsHiss(l.Domains):
			texts = append(texts, strings.Join(l.Domains, "\n"))
		default:
			old = append(old, l.Domains...)
			for _, r := range l.CIDRs {
				old = append(old, "cidr:"+r)
			}
			for _, a := range l.ASNs {
				old = append(old, "asn:"+strconv.Itoa(a))
			}
			for len(names) < len(old) {
				names = append(names, n)
			}
		}
	}
	if len(old) == 0 {
		return texts, nil
	}
	var taken []string
	for _, t := range texts {
		for _, d := range hiss.Definitions(t) {
			taken = append(taken, d.Name)
		}
	}
	r := converted(old, taken)
	for _, n := range r.Notes {
		if n.Lost {
			i := min(max(n.Line, 1), len(old)) - 1
			return nil, fmt.Errorf("rule list %q: %q has no form in version 2 of the rules: %s", names[i], strings.TrimSpace(old[i]), n.Text)
		}
	}
	return append(texts, r.Text), nil
}

// kept are the last conversions: the same lists are converted when settings are
// checked, when they are used and when old sessions are ended, and a long one takes
// a second.
var kept struct {
	sync.Mutex
	keys [4][sha256.Size]byte
	made [4]*convert.Result
	next int
}

func converted(lines, taken []string) *convert.Result {
	h := sha256.New()
	for _, list := range [][]string{lines, taken} {
		fmt.Fprintf(h, "%d\n", len(list))
		for _, l := range list {
			fmt.Fprintf(h, "%d %s", len(l), l)
		}
	}
	key := [sha256.Size]byte(h.Sum(nil))
	kept.Lock()
	defer kept.Unlock()
	for i, r := range kept.made {
		if r != nil && kept.keys[i] == key {
			return r
		}
	}
	r := convert.Policy(lines, convert.Options{Taken: taken, Session: ruleset.SessionTTL})
	kept.keys[kept.next], kept.made[kept.next] = key, &r
	kept.next = (kept.next + 1) % len(kept.made)
	return &r
}

// asksNetwork: rules in Hiss may ask on which network the device is. One rule too
// many only waits for the answer after a change of the network.
func (c *Config) asksNetwork() bool {
	asks := func(lines []string) bool {
		return IsHiss(lines) && slices.ContainsFunc(lines, func(l string) bool {
			return strings.Contains(l, "network") || strings.Contains(l, "join") || strings.Contains(l, "leave")
		})
	}
	return slices.ContainsFunc(c.Policies, func(p Policy) bool {
		return asks(p.Domains) || asks(p.MITM) || p.MITMAgreed != nil && (asks(p.MITMAgreed.Lines) ||
			slices.ContainsFunc(p.MITMAgreed.Texts, func(t string) bool { return asks(strings.Split(t, "\n")) }))
	}) ||
		slices.ContainsFunc(c.RuleLists, func(l RuleList) bool { return asks(l.Domains) })
}

// ExtensionsIn are the names of the extensions that rules ask, in either version.
func ExtensionsIn(lines []string) []string {
	if !IsHiss(lines) {
		return match.Extensions(lines)
	}
	d, _ := ruleset.CompileHiss(strings.Join(lines, "\n"), nil)
	return d.Extensions()
}

// inRules: it is a mistake in the text of rules in Hiss.
func inRules(err error) bool {
	var e *hiss.Error
	return errors.As(err, &e)
}

// TabMistake is what is wrong with the rules of a MITM tab in Hiss, which then
// opens nothing.
func TabMistake(lines []string) error {
	if !IsHiss(lines) {
		return nil
	}
	if d, errs := interception.Compile(hissText(lines), nil); len(errs) == 0 {
		if len(d.Set().Rules) == 0 {
			if err := elsewhere(hissText(lines)); err != nil {
				return err
			}
		}
		return CheckHissApps(d.Set()) // what else NotYet tells of stops no other rule
	}
	_, err := tabLines(lines)
	return err
}

// checkHissText checks rules in Hiss by themselves.
func checkHissText(text string) error {
	d, errs := ruleset.CompileHiss(text, nil)
	if len(errs) == 0 {
		if err := NotYet(text, d.Set(), hiss.Connections); err != nil {
			errs = []error{err}
		}
	}
	if len(errs) == 0 && placesIn(text).mitm && IsNewer(text) {
		tab, bad := interception.Compile(text, nil)
		if errs = bad; len(errs) == 0 {
			if err := notDone(tab.Set()); err != nil {
				errs = []error{err}
			} else if err := CheckHissApps(tab.Set()); err != nil {
				return err
			}
		}
	}
	if len(errs) > 0 {
		var e *hiss.Error
		if errors.As(errs[0], &e) {
			return fmt.Errorf("line %d: %w", 1+strings.Count(text[:min(e.Pos, len(text))], "\n"), errs[0])
		}
		return errs[0]
	}
	return CheckHissApps(d.Set())
}

// PolicyNamed is the policy that turn_on and turn_off mean, and how many have this
// name. One from a router counts only if none of the person's own has it, as its
// name is the router's to choose.
func (c *Config) PolicyNamed(name string) (id, n int) {
	for _, own := range []bool{true, false} {
		for _, p := range c.Policies {
			if p.Name == name && (p.From == nil) == own {
				id = p.ID
				n++
			}
		}
		if n > 0 {
			break
		}
	}
	return id, n
}

// SwitchedOn are the policies that a rule of one that is on anywhere turns on when the
// device comes onto a network or leaves it (on join, on leave). While it is not known
// where the device is, they count as on.
func (c *Config) SwitchedOn() map[int]bool {
	var out map[int]bool
	for _, p := range c.Policies {
		if !c.MayRun(p) {
			continue
		}
		for _, s := range c.Switches(p) {
			if id, n := c.PolicyNamed(s.Policy); s.On && n == 1 {
				if out == nil {
					out = map[int]bool{}
				}
				out[id] = true
			}
		}
	}
	return out
}

// Switches are what a policy's rules turn on or off when the network changes.
func (c *Config) Switches(p Policy) []ruleset.Switch {
	p = c.Effective(p)
	if !IsHiss(p.Domains) || p.AllTraffic && !p.AllTrafficRules || p.From != nil {
		return nil
	}
	net, turns := false, false // most rules say nothing of both, and long ones take long to compile
	for _, l := range p.Domains {
		net = net || strings.Contains(l, "join") || strings.Contains(l, "leave")
		turns = turns || strings.Contains(l, "turn_o")
	}
	if !net || !turns {
		return nil
	}
	text := hissText(p.Domains)
	key := sha256.Sum256([]byte(text))
	switchesOf.Lock()
	defer switchesOf.Unlock()
	if out, ok := switchesOf.m[key]; ok {
		return out
	}
	d, _ := ruleset.CompileHiss(text, nil)
	if switchesOf.m == nil || len(switchesOf.m) >= 16 {
		switchesOf.m = map[[sha256.Size]byte][]ruleset.Switch{}
	}
	switchesOf.m[key] = d.Switches()
	return d.Switches()
}

// switchesOf keeps what Switches found, by the text: it is asked for at each save and each
// change of the network, and a long text takes a second.
var switchesOf struct {
	sync.Mutex
	m map[[sha256.Size]byte][]ruleset.Switch
}

// BadSwitch says what is wrong with a rule that turns a policy on or off when the network
// changes. Such a rule does nothing. profs are the profiles that can run then, away from
// all saved routers (nil: none does); there are none if the device is at a router.
//
// Away needs no proof, so a policy that goes out directly there is not turned on by it.
func (c *Config) BadSwitch(p Policy, s ruleset.Switch, profs ...*Profile) error {
	id, n := c.PolicyNamed(s.Policy)
	switch {
	case n != 1: // decide.New tells
	case id == p.ID && !s.On:
		return fmt.Errorf("a policy cannot turn itself off when the network changes, as it could not turn itself on again: write this rule in another policy than %q", s.Policy)
	case s.On && s.Leave:
		to := c.Policies[slices.IndexFunc(c.Policies, func(p Policy) bool { return p.ID == id })]
		if slices.ContainsFunc(profs, func(prof *Profile) bool {
			a := c.PlaceOf(c.EffectiveIn(to, prof), "").Action
			return a == ActionDirect || a == PlaceRouterDecides
		}) {
			return fmt.Errorf("on leave(...) cannot turn on %q, which goes out directly: whoever keeps your router from answering could turn it on", s.Policy)
		}
	}
	return nil
}

// AwayProfiles are the profiles that can run away from all saved routers, nil for none. One
// that is linked to a router runs there only while it is picked.
func (c *Config) AwayProfiles() (out []*Profile) {
	for i := range c.Profiles {
		if p := &c.Profiles[i]; len(p.Routers) == 0 || p.ID == c.DefaultProfile || p.ID == c.ProfilePick {
			out = append(out, p)
		}
	}
	if _, ok := c.Profile(c.DefaultProfile); !ok {
		out = append(out, nil)
	}
	return out
}

// noTurns refuses rules that turn policies on or off where others write them.
func noTurns(text, why string) error {
	if !strings.Contains(text, "turn_o") {
		return nil
	}
	if d, _ := ruleset.CompileHiss(text, nil); len(ruleset.Turns(d.Set())) > 0 {
		return errors.New(why)
	}
	return nil
}

var errInHiss = errors.New("in version 2 addresses and networks stand among the rules, as 10.0.0.0/8 or AS13335: move them there")

// checkHiss checks a policy in Hiss with its lists.
func (c *Config) checkHiss(p Policy, had hadText) error {
	switch {
	case len(p.ASNs)+len(p.CIDRs) > 0:
		return errInHiss
	case p.RulesHere != nil && len(p.RulesHere.Domains) > 0:
		return errOnlyWhole
	}
	for _, a := range p.Apps {
		if r, err := ParseApp(a); err == nil && r.Limited {
			return fmt.Errorf("%q only names an app (route=false): in version 2 the rules do that, as app(\"curl\") and example.com", a)
		}
	}
	if err := checkHissText(hissText(p.Domains)); inRules(err) && had(hadRules, hissText(p.Domains)) {
		return nil
	} else if err != nil {
		return err
	}
	if p.From != nil {
		if err := noTurns(strings.Join(p.Domains, "\n"), "the rules of a policy from a router cannot turn policies of this device on or off"); err != nil {
			return err
		}
	}
	if c.Network != nil && len(c.Switches(p)) > 0 {
		return errors.New("a router joins no network, so on join(...) and on leave(...) cannot turn policies on or off here")
	}
	texts, err := c.HissTexts(p)
	if err != nil || len(texts) == 1 {
		return err
	}
	_, errs := ruleset.CompileHissAll(texts, nil)
	if tab := c.TabTexts(p); len(errs) == 0 && len(tab) > 1 {
		_, errs = interception.CompileAll(tab, nil)
	}
	if err = errors.Join(errs...); !inRules(err) {
		return err
	} else if had(hadAll, c.HissRules(p)) {
		return nil
	}
	for _, n := range p.Lists {
		if l, _ := c.List(n); IsHiss(l.Domains) && inRules(checkHissText(hissText(l.Domains))) {
			return nil // validate has judged the list by itself
		}
	}
	return err
}

// hissApps tells of each app(...), device(...) and group(...) in rules what it
// means: all of these rules have to match. key is AppKey.
func hissApps(s *hiss.Set, f func(key string, all []AppRule)) (err error) {
	s.Walk(func(n *hiss.Node) {
		if n.Op != hiss.OpFact || n.Text != "app" && n.Text != "device" && n.Text != "group" {
			return
		}
		in := make(map[string]*hiss.Node, len(n.Args))
		for _, a := range n.Args {
			in[a.Name] = a.Value
		}
		all, bad := appRules(n.Text, in)
		if bad != nil && err == nil {
			err = bad
		}
		f(AppKey(n.Text, in), all)
	})
	return err
}

// CheckHissApps says what is wrong with an app(...), device(...) or group(...).
func CheckHissApps(s *hiss.Set) error { return hissApps(s, func(string, []AppRule) {}) }

// HissApps are the apps, devices and groups that rules in Hiss name, by AppKey.
func HissApps(s *hiss.Set) map[string][]AppRule {
	out := map[string][]AppRule{}
	_ = hissApps(s, func(key string, all []AppRule) { out[key] = all })
	return out
}

var appArgs = []string{"name", "id", "folder", "exact", "where", "pid", "children"}

// AppKey is the same for facts that say the same: fact is app, device or group.
func AppKey(fact string, in map[string]*hiss.Node) string {
	if len(in) == 1 && in["name"] != nil {
		return fact + "\x00" + in["name"].Value().Text
	}
	var b strings.Builder
	b.WriteString(fact)
	for _, a := range appArgs {
		if n := in[a]; n != nil {
			b.WriteString("\x01" + a + "\x00" + n.Value().String())
		}
	}
	return b.String()
}

func appRules(fact string, in map[string]*hiss.Node) (all []AppRule, err error) {
	add := func(rule string) {
		r, e := parseAppRule(rule)
		if e != nil && err == nil {
			err = e
		}
		all = append(all, r)
	}
	if fact != "app" {
		add(fact + ":" + in["name"].Value().Text)
		return all, err
	}
	children := ""
	if n := in["children"]; n != nil {
		switch v := n.Value(); {
		case v.Kind == hiss.Bool && v.Num != 0:
			children = "children:"
		case v.Kind == hiss.Number && v.Num >= 1 && v.Num == float64(int(v.Num)) && !v.Range:
			children = fmt.Sprintf("children[depth=%d]:", int(v.Num))
		case v.Kind != hiss.Bool:
			return nil, errors.New("children: true, or how many steps down, as children: 2")
		}
	}
	for _, a := range appArgs[:len(appArgs)-1] {
		n := in[a]
		if n == nil {
			continue
		}
		v := strings.TrimSpace(n.Value().String())
		if v == "" {
			return nil, fmt.Errorf("app(...): %s is empty", a)
		}
		if a != "name" {
			v = a + ":" + v
		}
		if add(children + v); err == nil && a == "name" {
			if k := all[len(all)-1].Kind; k == AppDevice || k == AppGroup {
				return nil, fmt.Errorf("write %s(...) for %q", k, v)
			}
		}
	}
	if len(all) == 0 && err == nil {
		err = errors.New("app(...) needs the name of an app")
	}
	return all, err
}
