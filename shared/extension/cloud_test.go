package extension

import (
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
	"time"
)

// appleDevice is a device with the storage of an extension in iCloud.
type appleDevice struct {
	*Host
	t   *testing.T
	now time.Time
}

const inCloud = "icloud/own/a"

func newDevice(t *testing.T, allowed bool) *appleDevice {
	d := &appleDevice{t: t, now: time.UnixMilli(1_800_000_000_000)}
	d.Host = NewHost(NewLocal(Computer), Computer, nil)
	d.Host.now = func() time.Time { return d.now }
	d.KeepsCloud()
	d.Load(Kept{}, func() {})
	s := open("A", "// @storage icloud\n"+runs)
	s.Allowed = allowed
	d.Set([]Source{s})
	return d
}

func (d *appleDevice) set(name, value string) {
	d.t.Helper()
	d.now = d.now.Add(time.Second)
	say(d.t, d.Host, "a", fmt.Sprintf("storage.set(%q, %q)", name, value))
}

func (d *appleDevice) meet(doc *string) (upload bool) {
	d.t.Helper()
	out, upload, err := d.Meet([]byte(*doc), map[string]bool{inCloud: true})
	if err != nil {
		d.t.Fatal(err)
	}
	if upload {
		*doc = string(out)
	}
	return upload
}

func (d *appleDevice) has() string {
	s := d.Storage(inCloud)
	return fmt.Sprint(s.Values, s.Marks)
}

func TestCloud(t *testing.T) {
	a, b, c := newDevice(t, true), newDevice(t, true), newDevice(t, false)
	doc := ""
	if a.meet(&doc) || doc != "" {
		t.Error("nothing goes to iCloud")
	}
	a.set("x", "1")
	a.set("y", "1")
	if !a.meet(&doc) || a.meet(&doc) {
		t.Error("it goes there once")
	}
	if b.meet(&doc) || b.has() != "map[x:1 y:1] [{sites a}]" {
		t.Error(b.has())
	}
	if c.meet(&doc) || c.has() != "map[] []" {
		t.Error("a device that did not allow it has", c.has())
	}
	// The newest counts, also by a clock that is behind.
	b.now = a.now.Add(-time.Hour)
	b.set("x", "2")
	say(t, b.Host, "a", `storage.set("y")`)
	a.set("z", "1")
	b.meet(&doc)
	a.meet(&doc)
	b.meet(&doc)
	if a.has() != "map[x:2 z:1] [{sites a}]" || b.has() != a.has() {
		t.Error(a.has(), b.has())
	}
	// A restart in between forgets none of it.
	kept := a.Keep()
	again := newDevice(t, true)
	again.Load(kept, func() {})
	if again.meet(&doc) || again.has() != a.has() {
		t.Error(again.has())
	}
	// What is emptied is empty everywhere, with its marks, also for one that has
	// the door closed. What is written later is not.
	b.set("late", "1")
	c.now = b.now.Add(-time.Minute)
	c.meet(&doc)
	c.now = c.now.Add(2 * time.Hour)
	c.Put(Saved{Area: inCloud})
	if !c.meet(&doc) {
		t.Error("nobody hears of it")
	}
	b.meet(&doc)
	if a.meet(&doc); a.has() != "map[] []" || b.has() != "map[] []" {
		t.Error(a.has(), b.has())
	}
	a.set("new", "1")
	a.meet(&doc)
	if b.meet(&doc); b.has() != "map[new:1] [{sites a}]" {
		t.Error(b.has())
	}
	// One that nobody asks for goes after a while, but not for that alone.
	later := newDevice(t, true)
	later.now = a.now.Add(cloudUnused + time.Hour)
	later.Set([]Source{open("B", "// @storage icloud\n"+runs)})
	if out, upload, err := later.Meet([]byte(doc), nil); err != nil || upload || string(out) != `{"format":1,"areas":{}}` {
		t.Error(string(out), upload, err)
	}
	v := "1"
	later.stores.apply([]Write{{Area: "icloud/own/b", Name: "n", Value: &v}})
	// Its storage is open, so nothing here is lost although nobody asks.
	if out, upload, _ := later.Meet([]byte(doc), nil); !upload || strings.Contains(string(out), "own/a") || len(later.Storage("icloud/own/b").Values) != 1 {
		t.Error(string(out), upload)
	}
	for _, bad := range []string{"{", `{"format":2}`, `{"format":0}`} {
		if _, _, err := a.Meet([]byte(bad), nil); err == nil {
			t.Error(bad)
		}
	}
	// Nonsense in it does no harm.
	odd := `{"format":1,"areas":{"icloud/own/a":{"values":{"":{"t":5,"v":"x"},"n":{"t":9999999999999999,"v":"x"},"m":{"t":-1}},"marks":[{"what":"all","from":"a","t":5}]},"own/a":{"values":{"n":{"t":5,"v":"x"}}}}}`
	if out, _, err := b.Meet([]byte(odd), map[string]bool{inCloud: true}); err != nil || strings.Contains(string(out), `"v":"x"`) || strings.Contains(string(out), "all") {
		t.Error(string(out), err)
	}
}

// A mark that came with a value closes the network as if it was made here.
func TestCloudMarks(t *testing.T) {
	doc := `{"format":1,"areas":{"icloud/own/a":{"values":{"n":{"t":5,"v":"x"}},"marks":[{"what":"contents","from":"b","t":6}]}}}`
	d := newDevice(t, true)
	s := open("A", "// @storage icloud\n// @network example.com\n"+runs)
	s.Told = []Mark{{KnowsSites, "a"}, {KnowsContents, "a"}}
	d.Set([]Source{s})
	if d.Shut("a") {
		t.Fatal("closed too early")
	}
	if d.meet(&doc); !d.Shut("a") {
		t.Error("the network is open to what came from another device")
	}
}

// Devices that change things at random and meet in any order agree in the end.
func TestCloudAgrees(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	for range 30 {
		all := []*appleDevice{newDevice(t, true), newDevice(t, true), newDevice(t, true)}
		doc := ""
		for range 60 {
			d := all[r.IntN(3)]
			d.now = d.now.Add(time.Duration(r.IntN(5000)) * time.Millisecond)
			v := strings.Repeat("v", r.IntN(30000))
			switch r.IntN(12) {
			case 0:
				d.Put(Saved{Area: inCloud})
			case 1, 2, 3, 4:
				d.meet(&doc)
			case 5, 6:
				d.stores.apply([]Write{{Area: inCloud, Name: fmt.Sprint(r.IntN(6)), gen: d.stores.gens[inCloud]}})
			default:
				d.stores.apply([]Write{{Area: inCloud, Name: fmt.Sprint(r.IntN(6)), Value: &v, gen: d.stores.gens[inCloud]}})
			}
		}
		for range 2 {
			for _, d := range all {
				d.meet(&doc)
			}
		}
		for _, d := range all {
			if d.meet(&doc) || d.has() != all[0].has() {
				t.Fatal("they do not agree")
			}
		}
		var c Cloud
		json.Unmarshal([]byte(doc), &c)
		n := 0
		for name, v := range c.Areas[inCloud].Values {
			if v.Value != nil {
				n += len(name) + len(*v.Value)
			}
		}
		if n > CloudStore {
			t.Error(n)
		}
	}
}

func TestCloudFits(t *testing.T) {
	now := time.UnixMilli(1_800_000_000_000)
	c := Cloud{Areas: map[string]CloudArea{}}
	big := strings.Repeat("x", 30000)
	for i := range 40 {
		area := fmt.Sprintf("icloud/shared/%02d", i)
		c.Areas[area] = CloudArea{Values: map[string]CloudValue{"a": {now.UnixMilli() - int64(i), &big}, "b": {now.UnixMilli() - int64(i), &big}, "c": {now.UnixMilli() - 1000, &big}}}
	}
	gone := CloudArea{Values: map[string]CloudValue{}, Cleared: now.Add(-2 * cloudLong).UnixMilli()}
	for i := range 3 * cloudGone {
		gone.Values[fmt.Sprint(i)] = CloudValue{Time: now.UnixMilli() - 5000 - int64(i)}
	}
	c.Areas["icloud/own/gone"] = gone
	c.fit(now)
	left, taken := []string{}, 0
	for area, a := range c.Areas {
		for name, v := range a.Values {
			if v.Value != nil {
				left = append(left, area+name)
			} else {
				taken++
			}
		}
	}
	slices.Sort(left)
	if len(left) != cloudMost/(30002+3+cloudEach) || !strings.HasSuffix(left[len(left)-1], "08a") || taken != cloudGone+3*40-len(left) || c.Areas["icloud/own/gone"].Cleared != 0 {
		t.Error(len(left), left[len(left)-1], taken)
	}
}

// Without a sync, what is known of values that were taken out stays small.
func TestCloudForgets(t *testing.T) {
	d := newDevice(t, true)
	none := NewHost(NewLocal(Computer), Computer, nil) // without iCloud
	if none.stores.apply([]Write{{Area: inCloud, Name: "n"}}); none.stores.past != nil {
		t.Error("it is remembered where there is no iCloud")
	}
	v := "v"
	for i := range 5000 {
		n := fmt.Sprint(i)
		d.stores.apply([]Write{{Area: inCloud, Name: n, Value: &v}, {Area: inCloud, Name: n}})
	}
	if n := len(d.stores.pastOf(inCloud).Times); n > 2*cloudGone+1 {
		t.Error(n)
	}
}

// Devices with clocks far apart do not go on and on about what is too old.
func TestCloudSettles(t *testing.T) {
	a, b := newDevice(t, true), newDevice(t, true)
	a.set("x", "1")
	a.set("y", "1")
	say(t, a.Host, "a", `storage.set("x")`)
	b.now = a.now.Add(cloudLong + 24*time.Hour)
	doc, uploads := "", 0
	for range 20 {
		for _, d := range []*appleDevice{a, b} {
			if d.meet(&doc) {
				uploads++
			}
		}
	}
	if uploads > 3 {
		t.Error(uploads)
	}
}

// The document has room in one record, whatever a script stores.
func TestCloudIsSmall(t *testing.T) {
	d := newDevice(t, true)
	odd := strings.Repeat("<\x01", 30000)
	all := []Write{{Area: inCloud, Name: "v", Value: &odd}}
	for i := range 1000 {
		n := fmt.Sprintf("%0254d", i)
		all = append(all, Write{Area: inCloud, Name: n, Value: new(string)}, Write{Area: inCloud, Name: n})
	}
	d.stores.apply(all)
	doc := ""
	if d.meet(&doc); len(doc) > cloudMost+cloudGoneMost {
		t.Error(len(doc))
	}
}

// Emptied on a device whose clock is behind and that started anew since.
func TestCloudEmptiesAfterRestart(t *testing.T) {
	a, c := newDevice(t, true), newDevice(t, false)
	a.set("x", "1")
	doc := ""
	a.meet(&doc)
	c.now = a.now.Add(-time.Hour)
	c.meet(&doc)
	again := newDevice(t, false)
	again.now = c.now
	again.Load(c.Keep(), func() {})
	again.Put(Saved{Area: inCloud})
	again.meet(&doc)
	if a.meet(&doc); a.has() != "map[] []" {
		t.Error(a.has())
	}
}

// Emptied, and then the extension was deleted, before the other devices heard.
func TestCloudEmptiesDeleted(t *testing.T) {
	a, b := newDevice(t, true), newDevice(t, true)
	a.set("x", "secret")
	doc := ""
	a.meet(&doc)
	b.meet(&doc)
	b.Put(Saved{Area: inCloud})
	b.Set(nil)
	b.Tidy(nil)
	again := newDevice(t, true)
	again.now = b.now
	again.Load(b.Keep(), func() {})
	again.Set(nil)
	out, upload, err := again.Meet([]byte(doc), nil)
	if err != nil || !upload || strings.Contains(string(out), "secret") {
		t.Fatal(string(out), upload, err)
	}
	if _, upload, _ := again.Meet(out, nil); upload {
		t.Error("once more")
	}
	doc = string(out)
	if a.meet(&doc); a.has() != "map[] []" {
		t.Error(a.has())
	}
}

// A damaged document with a time that is far away does not stop a storage.
func TestCloudFarTimes(t *testing.T) {
	for _, far := range []int64{1<<50 - 1, cloudLast - 1, cloudFar, 1 << 62} {
		a, b := newDevice(t, true), newDevice(t, true)
		doc := fmt.Sprintf(`{"format":1,"areas":{%q:{"values":{"odd":{"t":%d,"v":"1"}}}}}`, inCloud, far)
		a.meet(&doc)
		a.set("x", "1")
		a.meet(&doc)
		if b.meet(&doc); !strings.Contains(b.has(), "x:1") {
			t.Error(far, b.has())
		}
		if a.meet(&doc) || b.meet(&doc) {
			t.Error(far, "goes on")
		}
	}
}

// A list comes again after its storage was emptied elsewhere, also when
// something was written there since.
func TestCloudFetchesAgain(t *testing.T) {
	list := open("A", "// @storage icloud\n// @download list https://example.com/a every 7d\nfunction downloaded(d) { storage.set('list', d.body) }")
	a, c := newDevice(t, true), newDevice(t, true)
	p := post{}
	a.Set([]Source{list})
	a.Carry(p.carry)
	until(t, "the list", func() bool { return a.Storage(inCloud).Values["list"] != "" && len(a.Keep().Fetched) == 1 })
	doc := ""
	a.meet(&doc)
	c.meet(&doc)
	c.Put(Saved{Area: inCloud})
	c.set("w", "1")
	c.meet(&doc)
	a.meet(&doc)
	if a.Storage(inCloud).Values["w"] != "1" {
		t.Error(a.has())
	}
	until(t, "the list again", func() bool { return p.count() == 2 && a.Storage(inCloud).Values["list"] != "" })
}
