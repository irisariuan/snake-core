package policysync

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"iter"
	"math/rand/v2"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"testing"

	"github.com/irisariuan/snake-core/shared/config"
)

// A question is one merge, as testdata/swift/main.swift reads it.
type question struct {
	Base     *Doc                `json:"base,omitempty"`
	Mine     *Doc                `json:"mine"`
	Theirs   *Doc                `json:"theirs"`
	On       []string            `json:"on"`
	Runs     map[string][]string `json:"runs"`
	Home     string              `json:"home,omitempty"`
	Switches bool                `json:"switches"`
}

type answer struct {
	Doc     *Doc              `json:"doc"`
	Notices []Notice          `json:"notices"`
	Copies  map[string]string `json:"copies"`
	Twins   map[string]string `json:"twins"`
}

func (q question) answer() answer {
	n := 0
	m := Merge{Base: q.Base, Mine: q.Mine, Theirs: q.Theirs, On: q.On, Runs: q.Runs, Home: q.Home, NewID: func() string {
		n++
		return fmt.Sprintf("new-%d", n)
	}}.Do()
	twins := Twins(q.Base, q.Mine, q.Theirs, q.Switches, func(exit string, tunnels []string) bool {
		i := find(q.Mine.Exits, "uid", exit)
		return i >= 0 && slices.Equal(q.Mine.Exits[i].texts("tunnels"), tunnels)
	})
	return answer{m.Doc, m.Notices, m.Copies, twins}
}

// plain is the answer as text. Swift appends exits that came back in the order
// of a dictionary, which is another one each time.
func (a answer) plain(t *testing.T) string {
	t.Helper()
	slices.SortStableFunc(a.Doc.Exits, func(x, y Fields) int { return cmpText(x.text("uid"), y.text("uid")) })
	if a.Notices == nil {
		a.Notices = []Notice{}
	}
	b, err := json.MarshalIndent(a, "", " ")
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func cmpText(a, b string) int { return bytes.Compare([]byte(a), []byte(b)) }

// TestSameAsSwift merges documents made at random as SnakeKit does. Without
// SnakeKit it goes by the answers that this gave when they were last kept.
//
//	SNAKE_SWIFT_MERGE  the program that testdata/swift.sh builds
//	SNAKE_SWIFT_CASES  how many to compare
//	SNAKE_SWIFT_KEEP   not empty: keeps the first ones for later
func TestSameAsSwift(t *testing.T) {
	const kept = "testdata/swift.jsonl.gz"
	type pair struct {
		Q question `json:"q"`
		A answer   `json:"a"`
	}
	program := os.Getenv("SNAKE_SWIFT_MERGE")
	if program == "" {
		n := 0
		for p := range readKept[pair](t, kept) {
			if got, want := p.Q.answer().plain(t), p.A.plain(t); got != want {
				t.Fatalf("case %d is not as SnakeKit does it:\n%s", n, difference(got, want))
			}
			n++
		}
		if n < 100 {
			t.Fatalf("only %d cases", n)
		}
		return
	}
	cases, _ := strconv.Atoi(os.Getenv("SNAKE_SWIFT_CASES"))
	cases = max(cases, 200)
	seed, _ := strconv.ParseUint(os.Getenv("SNAKE_SWIFT_SEED"), 10, 64)
	var keep []pair
	workers, keeps := 4, os.Getenv("SNAKE_SWIFT_KEEP") != ""
	if keeps {
		cases = max(cases, 1200)
	}
	for w := range workers {
		t.Run(fmt.Sprint(w), func(t *testing.T) {
			if !keeps {
				t.Parallel()
			}
			cmd := exec.Command(program)
			cmd.Stderr = os.Stderr
			in, err := cmd.StdinPipe()
			if err != nil {
				t.Fatal(err)
			}
			out, err := cmd.StdoutPipe()
			if err != nil {
				t.Fatal(err)
			}
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			defer func() {
				_ = in.Close()
				_ = cmd.Wait()
			}()
			lines := bufio.NewReaderSize(out, 1<<20)
			bad := 0
			for i := range cases / workers {
				n := seed + uint64(i*workers+w)
				q := randomQuestion(rand.New(rand.NewPCG(n, 7)))
				b, err := json.Marshal(q)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := in.Write(append(b, '\n')); err != nil {
					t.Fatal(err)
				}
				line, err := lines.ReadBytes('\n')
				if err != nil {
					t.Fatalf("case %d: %v\n%s", n, err, b)
				}
				var want answer
				if err := json.Unmarshal(line, &want); err != nil {
					t.Fatal(err)
				}
				if keeps && len(keep) < 300 && len(b) < 6000 {
					keep = append(keep, pair{q, want})
				}
				if got, want := q.answer().plain(t), want.plain(t); got != want {
					t.Errorf("case %d (%d bytes):\n%s", n, len(b), difference(got, want))
					if bad++; bad == 3 {
						return
					}
				}
			}
		})
	}
	if keeps && !t.Failed() {
		writeKept(t, kept, keep)
	}
}

// readKept reads what writeKept kept in testdata.
func readKept[P any](t *testing.T, name string) iter.Seq[P] {
	return func(yield func(P) bool) {
		f, err := os.Open(name)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		z, err := gzip.NewReader(f)
		if err != nil {
			t.Fatal(err)
		}
		for d := json.NewDecoder(z); d.More(); {
			var p P
			if err := d.Decode(&p); err != nil {
				t.Fatal(err)
			}
			if !yield(p) {
				return
			}
		}
	}
}

func writeKept[P any](t *testing.T, name string, all []P) {
	var b bytes.Buffer
	z, _ := gzip.NewWriterLevel(&b, gzip.BestCompression)
	e := json.NewEncoder(z)
	for _, p := range all {
		if err := e.Encode(p); err != nil {
			t.Fatal(err)
		}
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(name, b.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
}

// difference is what surrounds the first line that differs.
func difference(got, want string) string {
	g, w := bytes.Split([]byte(got), []byte("\n")), bytes.Split([]byte(want), []byte("\n"))
	i := 0
	for i < min(len(g), len(w)) && bytes.Equal(g[i], w[i]) {
		i++
	}
	part := func(l [][]byte) []byte { return bytes.Join(l[max(0, i-12):min(len(l), i+8)], []byte("\n")) }
	return fmt.Sprintf("got:\n%s\nwant:\n%s", part(g), part(w))
}

type dice struct{ *rand.Rand }

func (r dice) is(percent int) bool         { return r.IntN(100) < percent }
func (r dice) of(all ...string) string     { return all[r.IntN(len(all))] }
func (r dice) some(all ...string) []string { return r.few(3, all) }
func (r dice) few(most int, all []string) []string {
	all = slices.Clone(all)
	r.Shuffle(len(all), func(i, j int) { all[i], all[j] = all[j], all[i] })
	return all[:r.IntN(min(most, len(all))+1)]
}

func (r dice) has(all []Fields, key string) string {
	if len(all) == 0 {
		return ""
	}
	return all[r.IntN(len(all))].text(key)
}

var (
	folderNames = []string{"Fun", "Work", "Kids", "Déjà"}
	listNames   = []string{"Ads", "Video", "News"}
	scriptNames = []string{"Sorter", "guard", "aé"}
	siteLines   = []string{"a.example", "b.example", "!c.example", "app[tag=x]:Safari", "extension:sorter;is:games", "extension[onfail=block]: guard", "extension:guardian", "extension:\u00a0Sorter", "myextension:guard", "extension:aé"}
	uids        = []string{"p1", "p2", "p3", "p4", "p5", "p6", "p7"}
	exitIDs     = []string{"e1", "e2", "e3", "e4"}
	profileIDs  = []string{"f1", "f2", "f3"}
	refs        = []string{"t1", "t2", "t3"}
	routerKeys  = []string{"r1", "r2", "r3"}
	deviceIDs   = []string{"d1", "d2", "?"}
)

func (r dice) thing(d *Doc, k kind) Fields {
	switch k {
	case policies:
		f := Fields{"uid": r.of(uids...), "name": r.of("Bank", "Video", "bank ", "All"), "enabled": r.is(70)}
		for range r.IntN(5) {
			r.edit(d, k, f)
		}
		return f
	case profiles:
		f := Fields{"uid": r.of(profileIDs...), "name": r.of("Home", "home", "Away")}
		f.put("policies", list(r.few(5, keys(d.Policies, "uid"))))
		f.put("routers", list(r.some(routerKeys...)))
		return f
	case exits:
		f := Fields{"uid": r.of(exitIDs...)}
		for range 1 + r.IntN(4) {
			r.edit(d, k, f)
		}
		return f
	case folders:
		f := Fields{"name": r.of(folderNames...)}
		for range r.IntN(3) {
			r.edit(d, k, f)
		}
		return f
	case lists:
		if r.is(25) {
			return Fields{"name": r.of(listNames...), "domains": list(r.hiss(listNames))}
		}
		return Fields{"name": r.of(listNames...), "domains": list(append(r.some(siteLines...), "x.example"))}
	case mitmLists:
		f := Fields{"name": r.of(listNames...), "lines": list(append(r.some(siteLines...), "x.example"))}
		if r.is(50) {
			f["source"] = r.of("https://a.example", "https://b.example")
		}
		return f
	}
	n := r.of(scriptNames...)
	if r.is(30) {
		n = map[string]string{"Sorter": "sorter", "guard": "GUARD", "aé": "aÉ"}[n]
	}
	return Fields{"name": n, "code": r.of("1", "2", "3")}
}

// hiss is a text in version 2, 2.1 or 2.2, where it names rule lists.
func (r dice) hiss(all []string) []string {
	head := r.of("@rules 2", " @rules 2.1", "@rules 2.2")
	out := append([]string{head}, r.some(hissLines...)...)
	if head != "@rules 2.2" {
		return out
	}
	if r.is(20) {
		out = append(out, "@place app {", `app("Slack")`, "}")
	}
	for _, n := range r.some(all...) {
		out = append(out, r.of(`use list %q`, `  use list %q # all of it`, `if app("Slack") { use list %q }`))
		out[len(out)-1] = fmt.Sprintf(out[len(out)-1], n)
	}
	return out
}

// edit changes one thing of an item.
func (r dice) edit(d *Doc, k kind, f Fields) {
	exit := func() string { return r.of(append(keys(d.Exits, "uid"), directID, blockID, "e1")...) }
	entry := func(key, name string, v any) {
		o := f.fields(key).without(name)
		if r.is(80) {
			o[name] = v
		}
		f.put(key, o)
	}
	switch k {
	case policies:
		switch r.IntN(16) {
		case 0:
			f["name"] = r.of("Bank", "Video", "All", "Mail")
		case 1:
			f["enabled"] = f["enabled"] != true
		case 2:
			f.put("domains", list(r.some(siteLines...)))
			if r.is(25) {
				f.put("domains", list(append([]string{""}, r.hiss(listNames)...)))
			}
		case 3:
			f.put("apps", list(r.some("Safari", "tag=x Mail", "Chrome")))
		case 4:
			f.put("all_traffic", map[bool]any{true: true}[r.is(60)])
		case 5:
			f.put("folder", map[bool]any{true: r.of(folderNames...)}[r.is(70)])
		case 6:
			f.put("lists", list(r.some(listNames...)))
		case 7:
			f.put("mitm_lists", list(r.some(listNames...)))
		case 8:
			f.put("mitm", list(r.some("x.example; run: sorter", "y.example;run:'guard'", "z.example")))
			if r.is(25) {
				f.put("mitm", list(append([]string{"@rules 2"}, r.some(`x.example -> run("sorter")`, "!z.example", "z.example", "* -> drop")...)))
				if !config.IsHiss(f.texts("domains")) {
					f.put("domains", nil)
				}
			}
		case 9, 10, 11:
			f["exit"] = exit()
		case 12, 13:
			entry("exits", r.of(profileIDs...), exit())
		case 14:
			f.put("asns", map[bool]any{true: []any{int64(64500), 1.5}}[r.is(50)])
		case 15:
			f["new_word"] = Fields{"a": []any{r.of("1", "2")}}
		}
	case exits:
		switch r.IntN(10) {
		case 0:
			f.put("name", map[bool]any{true: r.of("Fast", "fast", "Office", "")}[r.is(80)])
		case 1:
			f.put("kind", map[bool]any{true: r.of("direct", "router", "block")}[r.is(70)])
		case 2, 3:
			f.put("tunnels", list(r.some(refs...)))
		case 4:
			f.put(ownTunnels, list(slices.Sorted(slices.Values(r.some(deviceIDs...)))))
		case 5:
			f.put(apart, map[int]any{0: true, 1: false}[r.IntN(3)])
		case 6:
			f.put("kill_switch", map[int]any{0: true, 1: false}[r.IntN(3)])
		case 7:
			key := r.of("dns_server", "dns_protocol", "block_dot", "own_dot", "block_doh", "ipv6")
			entry("leak", key, r.of("1", "2"))
		case 8:
			f.put("router", map[bool]any{true: r.of(routerKeys...)}[r.is(70)])
		case 9:
			f.put(r.of("router_policy", "fallback"), map[bool]any{true: r.of("A", "B")}[r.is(60)])
		}
		// They mean nothing without one of these, and no app writes them then.
		if f["kind"] == nil && f["router"] == nil {
			delete(f, "router_policy")
			delete(f, "fallback")
		}
	case folders:
		switch r.IntN(4) {
		case 0:
			f.put("off", map[bool]any{true: true}[r.is(50)])
		case 1, 2:
			f.put("parent", map[bool]any{true: r.of(folderNames...)}[r.is(70)])
		case 3:
			f["at"] = int64(r.IntN(4))
		}
	case profiles:
		switch r.IntN(4) {
		case 0:
			f["name"] = r.of("Home", "home", "Away", "Car")
		case 1:
			f.put("routers", list(r.some(routerKeys...)))
		default:
			f.put("policies", list(r.few(5, keys(d.Policies, "uid"))))
		}
	case lists:
		f["domains"] = list(append(r.some(siteLines...), "x.example"))
	case mitmLists:
		f["lines"] = list(append(r.some(siteLines...), "x.example"))
	case extensions:
		f["code"] = r.of("1", "2", "3")
	}
}

// change is what a person does on a device between two rounds.
func (r dice) change(d *Doc, times int) {
	for range times {
		k := kind(r.IntN(int(kinds)))
		if r.is(35) {
			k = []kind{policies, exits, profiles}[r.IntN(3)]
		}
		l := d.list(k)
		switch n := r.IntN(10); {
		case n < 2:
			if f := r.thing(d, k); find(*l, k.key(), f.text(k.key())) < 0 && (k != extensions || extensionNames(d)[keyOf(f)] == "") {
				*l = slices.Insert(*l, r.IntN(len(*l)+1), f)
			}
		case len(*l) == 0:
		case n == 2:
			i := r.IntN(len(*l))
			*l = slices.Delete(*l, i, i+1)
		case n == 3:
			i, j := r.IntN(len(*l)), r.IntN(len(*l))
			(*l)[i], (*l)[j] = (*l)[j], (*l)[i]
		case n == 4 && (k == folders || k == lists || k == mitmLists):
			d.rename(k, r.has(*l, "name"), r.of("Other", "Mine", "Déjà vu"))
		case n == 4 && k == extensions:
			f := (*l)[r.IntN(len(*l))]
			f["name"] = map[bool]string{true: "GUARD", false: "guard"}[r.is(50)]
			*l = unique(*l)
		case n == 5:
			if r.is(50) {
				d.DefaultProfile = r.has(d.Profiles, "uid")
			} else if r.is(50) {
				d.DNS = d.DNS.without()
				d.DNS.put(r.of("block_dot", "block_doh"), map[int]any{0: "always", 1: "tunnel"}[r.IntN(3)])
			} else {
				d.Global = d.Global.without()
				d.Global["kill_switch"] = r.is(50)
			}
		default:
			r.edit(d, k, (*l)[r.IntN(len(*l))])
		}
	}
}

func keyOf(f Fields) string {
	d := Doc{Extensions: []Fields{f}}
	return sorted(extensionNames(&d))[0]
}

func unique(all []Fields) []Fields {
	seen := set{}
	return slices.DeleteFunc(all, func(f Fields) bool { return !seen.insert(keyOf(f)) })
}

func (r dice) doc(d *Doc, size int) *Doc {
	if d == nil {
		d = &Doc{Format: Format, Tunnels: map[string]Tunnel{}, Routers: map[string]string{}, Global: Fields{}}
	}
	for _, k := range []kind{extensions, lists, mitmLists, folders, exits, policies, profiles} {
		l := d.list(k)
		for range r.IntN(size + 1) {
			if f := r.thing(d, k); find(*l, k.key(), f.text(k.key())) < 0 && (k != extensions || extensionNames(d)[keyOf(f)] == "") {
				*l = append(*l, f)
			}
		}
	}
	for _, t := range refs {
		d.Tunnels[t] = Tunnel{Name: "Tunnel " + t, Type: "wireguard"}
	}
	for _, k := range routerKeys {
		d.Routers[k] = r.of("Attic", "Cellar")
	}
	return d
}

// asRead is the document as a device gets it.
func asRead(d *Doc) *Doc {
	if d == nil {
		return nil
	}
	data, err := d.Data()
	if err == nil {
		d, err = Read(data)
	}
	if err != nil {
		panic(err)
	}
	return d
}

// randomQuestion: two devices that go on from what they had, or never met.
func randomQuestion(source *rand.Rand) question {
	r := dice{source}
	q := question{Runs: map[string][]string{}, On: r.few(4, uids), Switches: r.is(50)}
	size := 1 + r.IntN(6)
	if r.is(80) {
		q.Base = r.doc(nil, size)
		q.Mine, q.Theirs = q.Base.clone(), q.Base.clone()
	} else {
		q.Mine, q.Theirs = r.doc(nil, size), r.doc(nil, size)
	}
	r.change(q.Mine, r.IntN(8))
	r.change(q.Theirs, r.IntN(8))
	if r.is(30) {
		for _, p := range profileIDs {
			q.Runs[p] = r.few(4, uids)
		}
	}
	q.Home = r.of("", "f1", "f2")
	for _, d := range []**Doc{&q.Base, &q.Mine, &q.Theirs} {
		*d = asRead(*d)
	}
	return q
}
