package rules

import (
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/irisariuan/snake-core/shared/config"
)

func TestReadList(t *testing.T) {
	r, err := ReadList("\uFEFF# snake rules v1\r\n@name Video\r\n@source https://lists.example/video.rules\r\n" +
		"netflix.com\r\n||ads.example.com^\r\n0.0.0.0 track.example.org\r\nasn:2906\r\ncidr:23.246.0.0/18\r\n" +
		"!192.0.2.0/24\r\napp:(name:curl):example.net\r\napp[tag=x]:example.net\r\nnot a rule\r\n")
	if err != nil {
		t.Fatal(err)
	}
	want := config.RuleList{Name: "Video", Source: "https://lists.example/video.rules",
		Domains: []string{"netflix.com", "ads.example.com", "=track.example.org", "!192.0.2.0/24", "app:(name:curl):example.net"},
		ASNs:    []int{2906}, CIDRs: []string{"23.246.0.0/18"}}
	if !reflect.DeepEqual(r.List, want) {
		t.Errorf("list %+v", r.List)
	}
	if r.Converted != 2 || r.LeftOutCount != 2 || r.LeftOut[0].Line != 11 || r.LeftOut[1].Line != 12 {
		t.Errorf("%+v", r)
	}
	// What was read can be saved, and read again.
	c := config.Default()
	c.RuleLists = []config.RuleList{r.List}
	if err := c.Validate(); err != nil {
		t.Error(err)
	}
	again, err := ReadList(ListText(r.List))
	if err != nil || !reflect.DeepEqual(again.List, want) || again.LeftOutCount != 0 {
		t.Errorf("again: %+v %v", again, err)
	}
}

func TestReadListRefuses(t *testing.T) {
	for _, text := range []string{"", "# only a comment\n", "<!DOCTYPE html>\n<html>\n<body class=\"x\">\nexample.com\n</body>\n</html>\n"} {
		if r, err := ReadList(text); err == nil {
			t.Errorf("%q: %+v", text, r)
		}
	}
	// Many lines left out are counted, not all told.
	text := strings.Repeat("a b c\n", 60)
	for i := range 100 {
		text += fmt.Sprintf("x%d.example\n", i)
	}
	r, err := ReadList(text)
	if err != nil || r.LeftOutCount != 60 || len(r.LeftOut) != LeftOutMax || len(r.List.Domains) != 100 {
		t.Errorf("%d %d %d %v", r.LeftOutCount, len(r.LeftOut), len(r.List.Domains), err)
	}
}

// readBack fails when a list that was read cannot be saved, or is not
// the same after it was written and read again.
func readBack(t *testing.T, text string) config.RuleList {
	t.Helper()
	r, err := ReadList(text)
	if err != nil {
		t.Fatalf("%q: %v", text, err)
	}
	c := config.Default()
	r.List.Name = "x"
	c.RuleLists = []config.RuleList{r.List}
	if err := c.Validate(); err != nil {
		t.Errorf("%q: %v", text, err)
	}
	again, err := ReadList(ListText(r.List))
	slices.Sort(r.List.ASNs) // ListText sorts them
	if err != nil || !reflect.DeepEqual(again.List, r.List) {
		t.Errorf("%q: %+v, again %+v %v", text, r.List, again.List, err)
	}
	return r.List
}

func TestReadListAddresses(t *testing.T) {
	l := readBack(t, "1.2.3.0/24 # home\n5.6.7.8\n2001:db8::/32\ncidr:192.0.2.0/24\n||203.0.113.9^\n5.6.7.8\n!10.0.0.1\na.example\n")
	if !slices.Equal(l.CIDRs, []string{"1.2.3.0/24", "5.6.7.8", "2001:db8::/32", "192.0.2.0/24", "203.0.113.9"}) || !slices.Equal(l.Domains, []string{"!10.0.0.1", "a.example"}) {
		t.Errorf("%+v", l)
	}
	r, _ := ReadList("a.example\nb.example\nc.example\n!10.0.0.0/33\n10.0.0.0/33\ncidr:1.2.3.0/024\nd.example\ne.example\n||ads*.example.com/banner\n*.example..\n")
	if r.LeftOutCount != 5 || len(r.List.CIDRs) != 0 || len(r.List.Domains) != 5 {
		t.Errorf("%+v", r)
	}
}

func TestReadListRoutes(t *testing.T) {
	// The end of a rule stays its end without the lines after it.
	l := readBack(t, "route:b.example;\n\nexample.com\nif:or:(a.example,\n  c.example)\nthen:route:d.example\nroute:e.example;\napp:(name:curl):f.example\ng.example\n")
	if len(l.Domains) != 6 || strings.HasSuffix(l.Domains[0], ";") {
		t.Errorf("%q", l.Domains)
	}
	// One without an end takes none of the others with it.
	r, err := ReadList("if:or:(a.example,\n" + strings.Repeat("b.example\nc.example\n", 100))
	if err != nil || r.LeftOutCount != 1 || r.LeftOut[0].Line != 1 || len(r.List.Domains) != 2 {
		t.Errorf("%+v %v", r, err)
	}
}

func TestReadListLimits(t *testing.T) {
	long := strings.Repeat("a", 1<<20)
	plain := ""
	for i := range 5000 {
		plain += fmt.Sprintf("x%d.example\n", i)
	}
	for name, text := range map[string]string{
		"open":     plain + "if:(\n" + strings.Repeat("a.example\n", 20000),
		"many":     plain + strings.Repeat("if:(\n", 4500),
		"branches": plain + "if:a.example;\n" + strings.Repeat("then:b.example;\n", 4500),
		"regex":    plain + strings.Repeat("/1.{1000}/\n", 5000),
		"nested":   plain + strings.Repeat("if:(/a.{1000}/ or /b.{1000}/);then:route:c.example\n", 500),
		"slow":     plain + strings.Repeat("app:(name:curl):/"+strings.Repeat(`\pL`, 1300)+"/\n", 2000),
		"line":     plain + long,
		"names":    plain + "@name " + long + "\n@source " + long,
	} {
		start := time.Now()
		r, err := ReadList(text)
		if err != nil || len(r.List.Domains) < 5000 {
			t.Errorf("%s: %d %v", name, len(r.List.Domains), err)
		}
		if d := time.Since(start); d > 10*time.Second {
			t.Errorf("%s took %v", name, d)
		}
		if b, _ := json.Marshal(r.LeftOut); len(b) > 50000 {
			t.Errorf("%s: %d bytes about lines left out", name, len(b))
		}
		if n := len(r.List.Domains); n > 5100 {
			t.Errorf("%s: %d rules", name, n)
		}
	}
	// A small text of big expressions holds little.
	for name, line := range map[string]string{
		"nested":     "/(((" + strings.Repeat("a", 100) + "){10}){10}){10}/",
		"classes":    "/" + strings.Repeat(`\pL`, 1300) + "/",
		"drop":       "drop:/(((" + strings.Repeat("a", 100) + "){10}){10}){10}/",
		"drop share": "drop[type=pretend]:/((a{100}){100})/",
		"dnsmasq":    "server=/re:((a{100}){9})1/1.1.1.1",
		"case":       "server=/Re:((a{100}){9})1/1.1.1.1",
		"drop in":    "server=/drop:re:((a{100}){9})1/1.1.1.1",
		"session in": "address=/session:re:((a{100}){9})1/1.1.1.1",
		"not in":     "server=/!re:((a{100}){9})1/1.1.1.1",
		"space in":   "server=/a.example/ re:((a{100}){9})1/1.1.1.1",
		"twice":      "drop:drop:/" + strings.Repeat(`\pL`, 1300) + "/",
		"two words":  "session:drop:/" + strings.Repeat(`\pL`, 1300) + "/",
		"options":    "drop[type=pretend]: Drop:/" + strings.Repeat(`\pL`, 1300) + "/",
		"drop not":   "drop:!/" + strings.Repeat(`\pL`, 1300) + "/",
		"app class":  "app:(name:curl):/" + strings.Repeat(`\pL`, 1300) + "/",
		"if":         "if:/((a{10}){10}){10}/;then:route:b.example",
		"app":        "app:(name:curl):/((a{10}){10}){10}/",
	} {
		r, err := ReadList("/^good$/\n" + plain + strings.Repeat(line+"\n", 150) + "/^also$/\n*.good.example\n")
		if err != nil || r.LeftOutCount != 150 || len(r.List.Domains) != 5003 {
			t.Errorf("%s: %d left out, %d rules, %v", name, r.LeftOutCount, len(r.List.Domains), err)
		}
	}
	// A comment behind a line is not read as part of it.
	if l := readBack(t, "server=/a.example/1.1.1.1 #/re:((a{100}){9})1/\n0.0.0.0 b.example # re:x\n"); !slices.Equal(l.Domains, []string{"a.example", "=b.example"}) {
		t.Errorf("%q", l.Domains)
	}
	// Long lists of plain rules are read whole.
	for _, form := range []string{"server=/x%d.example/192.0.2.1", "address=/x%d.example/", "cidr:10.%d.0.0/16", "https://x%d.example/", "||x%d.example^", "||x%d.example^$domain=*.b.example", "0.0.0.0 x%d.example", "x%d.example"} {
		text, n := "", 5000
		if strings.HasPrefix(form, "cidr") {
			n = 250
		}
		for i := range n {
			text += fmt.Sprintf(form+"\n", i)
		}
		r, err := ReadList(text)
		if err != nil || r.LeftOutCount != 0 || len(r.List.Domains)+len(r.List.CIDRs) != n {
			t.Errorf("%s: %d left out, %d + %d rules, %v", form, r.LeftOutCount, len(r.List.Domains), len(r.List.CIDRs), err)
		}
	}
	globs := ""
	for i := range 6000 {
		globs += fmt.Sprintf("*.x%d.example\n", i)
	}
	if _, err := ReadList(globs); err == nil || err.Error() != errPatterns {
		t.Errorf("too many patterns: %v", err)
	}
	r, _ := ReadList("@name A\x1b[2J\u202eb\x00c\n@source javascript:alert(1)\na.example\n")
	if r.List.Name != "A[2Jbc" || r.List.Source != "" {
		t.Errorf("%q %q", r.List.Name, r.List.Source)
	}
}

func FuzzReadList(f *testing.F) {
	f.Add("route:b.example;\n\nexample.com\n||a.example^$third-party\n!10.0.0.0/8\nif:a.example;then:drop:b.example;else:route:/x/")
	f.Add("app:(name:curl):example.net\ncidr:1.2.3.4\ndrop[type=pretend]:asn:5\nsession:x.example\nasn:9\n# c\nroute:a.example;if:b.example")
	f.Fuzz(func(t *testing.T, text string) {
		if _, err := ReadList(text); err != nil {
			return
		}
		readBack(t, text)
	})
}

func TestReadListNoRules(t *testing.T) {
	good := "a.example\nb.example\nc.example\nd.example\ne.example\nf.example\n"
	for _, line := range []string{"fe80::1%lo0 localhost", "!fe80::1%lo0", "fe80::1%en0", "cidr:fe80::1%en0",
		"!cidr:10.0.0.0/33", "!asn:5", "!foo", "drop:10.0.0.0/8", "drop[type=pretend]:1.2.3.4"} {
		r, err := ReadList(good + line + "\n")
		if err != nil || r.LeftOutCount != 1 || len(r.List.Domains) != 6 || len(r.List.CIDRs) != 0 {
			t.Errorf("%s: %+v %v", line, r, err)
		}
	}
	// The comments of AdBlock lists are none of these.
	r, err := ReadList(good + "! Title: x\n!-----\n!\n!g.example\n!10.0.0.1\ndrop:cidr:10.0.0.0/8\n")
	if err != nil || r.LeftOutCount != 0 || len(r.List.Domains) != 9 {
		t.Errorf("%+v %v", r, err)
	}
	// A % is only wrong in an address, and a list keeps its own words.
	r, err = ReadList(good + "@name 100% ads/re:x\n@source https://l.example/a%20b.rules\n! 50% more\nhttps://x.example/a%20b\n")
	if err != nil || r.LeftOutCount != 0 || len(r.List.Domains) != 7 || r.List.Name != "100% ads/re:x" || r.List.Source != "https://l.example/a%20b.rules" {
		t.Errorf("%+v %v", r, err)
	}
	text := good
	for i := range asnMax + 5 {
		text += fmt.Sprintf("asn:%d\n", i+1)
	}
	if r, err := ReadList(text); err != nil || len(r.List.ASNs) != asnMax || r.LeftOutCount != 5 {
		t.Errorf("%d networks, %v", len(r.List.ASNs), err)
	}
}

func TestPhoneLimit(t *testing.T) {
	defer func(was int) { phoneMax = was }(phoneMax)
	text := "a.example\nb.example\nc.example\n"
	phoneMax = 3
	r, err := ReadList(text)
	if err != nil {
		t.Fatal(err)
	}
	c := &config.Config{RuleLists: []config.RuleList{r.List}, Policies: []config.Policy{{Lists: []string{r.List.Name}}}}
	c.RuleLists[0].Domains = append(c.RuleLists[0].Domains, "# a comment")
	if err := CheckSize(c); err != nil {
		t.Error(err)
	}
	c.Policies = append(c.Policies, c.Policies[0])
	if CheckSize(c) == nil {
		t.Error("a list used twice over the limit was taken")
	}
	c.Policies = nil
	c.RuleLists = append(c.RuleLists, config.RuleList{Name: "2", Domains: []string{"d.example"}})
	if CheckSize(c) == nil {
		t.Error("two lists over the limit were taken")
	}
	if _, err := ReadList(text + "d.example"); err == nil {
		t.Error("a list over the limit was read")
	}
	if _, err := ReadList("(a|b|c|d).example"); err == nil {
		t.Error("a group over the limit was read")
	}
	c.RuleLists = []config.RuleList{{Name: "3", Domains: []string{"drop:(a|b|c|d).example"}}}
	c.Policies = []config.Policy{{Lists: []string{"3"}}}
	if CheckSize(c) == nil {
		t.Error("a group over the limit was taken")
	}
}

// A list keeps blockdns=1, spelled as the router saves it or not.
func TestReadListBlockDNS(t *testing.T) {
	r, err := ReadList("drop[blockdns=1]:ads.example.com\ndrop[blockDNS=true]:x.example.com\ndrop[blockdns=1]:asn:5\nif:a.example;then:drop[blockdns=1]:b.example")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"drop[blockdns=1]:ads.example.com", "drop[blockdns=1]:x.example.com", "if:a.example;then:drop[blockdns=1]:b.example"}
	if !reflect.DeepEqual(r.List.Domains, want) || r.LeftOutCount != 1 || r.LeftOut[0].Line != 3 {
		t.Errorf("%+v", r)
	}
}

func TestReadListDropExpression(t *testing.T) {
	long := strings.Repeat("ads.example,\n", 60)
	r, err := ReadList("a.example\ndrop:or:(\nads.example,\n\n~track # words\n)\ndrop:and:(~ads, not:ok.example) # but one\nb.example\n" +
		// Left out, with all their names: those are not to be routed.
		"drop:or:(\nx.example,\ncom,\ny.example\n)\n" +
		"drop:or:(\n" + long + "x.example\n)\nc.example\n" +
		"!drop:or:(x.example,\ny.example)\n" +
		"drop:or:(\nx.example\ny.example\n\nd.example\n" +
		"drop:or:(x.example,\ny.example\nroute:e.example")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"a.example", "drop:or:(\nads.example,\n~track\n)", "drop:and:(~ads, not:ok.example)", "b.example", "c.example", "d.example", "route:e.example"}
	if !reflect.DeepEqual(r.List.Domains, want) || r.LeftOutCount != 5 || r.Converted != 0 {
		t.Errorf("%+v", r)
	}
	again, err := ReadList(ListText(r.List))
	if err != nil || !reflect.DeepEqual(again.List.Domains, want) {
		t.Errorf("again: %+v %v", again, err)
	}
}

// However a drop: rule over several lines is wrong, its names are not
// taken for sites to route.
func TestReadListRefusedDrop(t *testing.T) {
	const good = "a.example\nb.example\nc.example\nd.example\n"
	for _, rule := range []string{
		"drop:or:(ads.example, " + strings.Repeat("y", lineMax) + "\nx.example\n)",
		"app:(name:x):drop:or:(\nx.example\n)",
		"drop:drop:or:(\nx.example\n)",
		"session:drop:or:(\nx.example\n)",
		"drop:and:(\n~ads,\n!ok.example\nx.example\n)",
		"drop:or:(\n~ads,\ndrop:y.example,\nx.example\n)",
		"drop:or:(\n~ads,\n@name z\nx.example\n)",
		"drop:or(\nx.example\n)",
		"drop:or :(\nx.example\n)",
		"drop [ttl=5m]:or:(\nx.example\n)",
		"!drop:or:(\nx.example\n)",
		"drop:or:(\nx.example\ny.example",
		"drop:or:(\n!y.example\n" + strings.Repeat("x.example\n", 60) + "z.example\n)",
		"drop:or:(\na.example,\n!y.example,\n\nz.example\n)",
		"!drop:(\nx.example\n)",
		"drop:!or:(\nx.example\n)",
		"drop::or:(\nx.example\n)",
		"drop:or;(\nx.example\n)",
		"drop:or[ttl=5m]:(\nx.example\n)",
		"drop:a.example, or:(\nx.example\n)",
		"drop:~ads, or:(\nx.example,\ny.example\n)",
		"drop:~or:(\nx.example\n)",
		"!drop:or(\nx.example\n)",
		"drop:any:(a.example\nx.example\n)",
		"drop:orr:(a.example\nx.example\n)",
		"drop:!or:(a.example\nx.example\n)",
		"drop:a.com, or:(a.example\nx.example\n)",
		"drop:!(a.example\nx.example\n)",
		"drop or:(\nx.example,\ny.example\n)",
		"drop;or:(\nx.example,\ny.example\n)",
		"!drop [ttl=5m]:or:(\nx.example\n)",
	} {
		r, err := ReadList(good + rule + "\n\ne.example\n")
		if err != nil || strings.Join(r.List.Domains, " ") != "a.example b.example c.example d.example e.example" || r.LeftOutCount != 1 {
			t.Errorf("%.60q: %+v %v", rule, r, err)
		}
	}
	for _, line := range []string{"! Drop: (old names", "drop:re:^\\(x", "drop:re:(ads|trk", "drop:re:(?:a|\\()x", "drop:/a\\\\/", "drop:x.example (old", "drop:ads (old", "drop:or:(x\n\n" + strings.Repeat("f.example\n", dropMax) + "! :)"} {
		r, err := ReadList(good + line + "\ne.example\n")
		if err != nil || !slices.Contains(r.List.Domains, "e.example") {
			t.Errorf("%q: %+v %v", line, r, err)
		}
	}
}

// Many rules without an end do not make each other slow.
func TestReadListManyOpen(t *testing.T) {
	for _, rule := range []string{"drop :or:(\n\n", "drop [ttl=5m]:or:(\n\n", "session :drop:or:(\n\n", "drop:or:(a.example,\n", "drop:or(\n@x\n"} {
		start := time.Now()
		ReadList(strings.Repeat(rule, 100_000))
		if d := time.Since(start); d > 10*time.Second {
			t.Errorf("%q: %v", rule, d)
		}
	}
}

func TestClosing(t *testing.T) {
	lines := []string{"a", "(", "(", ")", "x) # )", ")", "((", ")", "(", ")"}
	want := []int{0, 4, 3, 3, 4, 5, -1, 7, 9, 9}
	if got := closing(lines); !slices.Equal(got, want) {
		t.Errorf("%v, want %v", got, want)
	}
}

// A refused or misread drop: rule would leave its names behind.
func TestReadListIndentedComment(t *testing.T) {
	for _, c := range []string{"\t# ads :)", "\u00a0# ads :)", "\t# ads :(", "/^x/ # why :)\n,", "~x, # /("} {
		r, err := ReadList("k1.example\nk2.example\ndrop:or:(\n" + c + "\nads.example\n)\nz.example")
		if err != nil || r.LeftOutCount != 0 || len(r.List.Domains) != 4 || slices.Contains(r.List.Domains, "ads.example") {
			t.Errorf("%q: %+v %v", c, r, err)
		}
	}
}

func TestListPatterns(t *testing.T) {
	big := strings.Repeat("*.a.example, ", 200)
	for _, rule := range []string{
		"drop:or:(q%d.example, " + big + "b.example)\n",
		"drop:or:(q%d.example, ~a, # /\n" + big + "b.example)\n",
		"drop:or:(q%d.example, a.example:/x, " + big + "b.example:/x)\n",
		"app:(x):drop:or:(q%d.example, " + big + "b.example)\n",
		"app:(/x1):drop:or:(q%d.example, " + big + "b.example)\n",
		"app:(name:a1 # b):drop:or:(q%d.example, " + big + "b.example)\n",
		"drop:or:(q%d.example, " + strings.Repeat("\r/a/,", 600) + "b.example)\n",
		"route:or:(q%d.example, " + strings.Repeat("\u00a0/a/,", 600) + "b.example)\n",
		"app:(x):drop:or:(q%d.example, " + strings.Repeat("\v/a/,", 600) + "b.example)\n",
		"route:or:(q%d.example, " + strings.Repeat("\rre:a,", 600) + "b.example)\n",
		"drop:or:(q%d.example, /x\n/, " + big + "b.example)\n",
		"route:or:(q%d.example, a.example\n/, " + big + "b.example)\n",
		"drop:or:(q%d.example, " + strings.Repeat("/a/, ", 700) + "b.example)\n",
	} {
		var b strings.Builder
		for i := range 45 {
			fmt.Fprintf(&b, rule, i)
		}
		if r, err := ReadList(b.String()); err == nil || r.LeftOutCount < 30 {
			t.Errorf("%.40q: %d left out, %v", rule, r.LeftOutCount, err)
		}
	}
	// A rule with one pattern costs what it did.
	for _, rule := range []string{"route:*.a%d.example\n", "app:(x):*.a%d.example\n"} {
		var b strings.Builder
		for i := range 800 {
			fmt.Fprintf(&b, rule, i)
		}
		if r, err := ReadList(b.String()); err != nil || r.LeftOutCount != 0 {
			t.Errorf("%q: %d left out, %v", rule, r.LeftOutCount, err)
		}
	}
	// In rules of 40 they count like rules of their own.
	rule := "drop:or:(" + strings.TrimSuffix(strings.Repeat("*.a.example, ", 40), ", ") + ")\n"
	r, err := ReadList(strings.Repeat(rule, 40))
	if err != nil || r.LeftOutCount != 0 {
		t.Errorf("1600: %d left out, %v", r.LeftOutCount, err)
	}
	if r, err = ReadList("drop:or:(" + strings.TrimSuffix(strings.Repeat("*.a.example, ", 200), ", ") + ")"); err != nil || r.LeftOutCount != 0 {
		t.Errorf("a long rule: %+v %v", r, err)
	}
}

// A script or style sheet in place of a list brings no rule for every name.
func TestReadListCommentStars(t *testing.T) {
	got, err := ReadList("/**\n * a.example\n *\n */\nb.example\nc.example\nd.example\ne.example\nf.example\n**/\n")
	if err != nil || len(got.List.Domains) != 5 || got.LeftOutCount != 5 {
		t.Errorf("%v %+v", err, got)
	}
	for _, l := range []string{"**/", "*:before,", "||**^", "! **"} {
		if got, err := ReadList("a.example\nb.example\n" + l); err != nil || len(got.List.Domains) != 2 {
			t.Errorf("%q: %v %+v", l, err, got)
		}
	}
	if got, err := ReadList("*\n!a.example"); err != nil || len(got.List.Domains) != 2 {
		t.Errorf("%v %+v", err, got)
	}
}

// Lists of MITM rules count too, once for each policy that uses them.
func TestCheckSizeMITMLists(t *testing.T) {
	defer func(was int) { phoneMax = was }(phoneMax)
	phoneMax = 3
	c := config.Default()
	c.MITMLists = []config.MITMList{{Name: "A", Lines: []string{"a.example", "b.example"}}}
	c.Policies = []config.Policy{{ID: 1, MITMLists: []string{"A"}}}
	if err := CheckSize(c); err != nil {
		t.Error(err)
	}
	c.Policies = append(c.Policies, config.Policy{ID: 2, MITMLists: []string{" A", "A"}})
	if CheckSize(c) == nil {
		t.Error("two policies: no error")
	}
	// What is used while they wait counts instead where it is more.
	c.Policies = []config.Policy{{ID: 1, MITMLists: []string{"A"}, MITM: []string{"own.example"}, MITMHeld: true, MITMAgreed: &config.MITMAgreed{Lines: []string{"own.example", "a.example"}}}}
	if err := CheckSize(c); err != nil {
		t.Error(err)
	}
	c.Policies[0].MITMAgreed.Lines = []string{"re:x{100}"}
	if CheckSize(c) == nil {
		t.Error("costly rules agreed to: no error")
	}
	c.Policies, c.MITMLists[0].Lines = c.Policies[:1], []string{"re:x{100}"}
	if CheckSize(c) == nil {
		t.Error("a costly pattern: no error")
	}
}
