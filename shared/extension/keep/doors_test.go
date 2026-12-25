package keep

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/irisariuan/snake-core/shared/config"
	"github.com/irisariuan/snake-core/shared/extension"
)

const asker = `// @storage
// @shared ads icloud
// @network example.com
// @network !my.example.com
function connection(c) { storage.set("n", "1"); network.send("https://example.com/"); return storage.get("n") === "1" }`

const reader = `// @shared ads
// @message to asker
function request(r) {}`

// What the person allowed stays, for this code; what a script stored stays
// too, until it is emptied.
func TestDoors(t *testing.T) {
	dir := t.TempDir()
	all := []config.Extension{{Name: "Asker", Code: asker}, {Name: "reader", Code: strings.Replace(reader, "ads", "ads icloud", 1)}}
	x := New(dir, false, t.Logf)
	x.delay = time.Millisecond
	calls := make(chan string, 10)
	x.Host.Carry(func(_ context.Context, o extension.Order) (extension.Arrival, error) {
		calls <- o.URL
		return extension.Arrival{}, nil
	})
	x.Set(all)
	mux := http.NewServeMux()
	Routes(mux, "/x", nil, API{With: func(f func(*Keeper)) { f(x) }})
	call := func(method, path string, body, to any, want int) {
		t.Helper()
		b, _ := json.Marshal(body)
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, httptest.NewRequest(method, "/x"+path, strings.NewReader(string(b))))
		if w.Code != want {
			t.Fatalf("%s %s: %d %s", method, path, w.Code, w.Body)
		}
		if to != nil {
			reflect.ValueOf(to).Elem().SetZero() // what is left out is not there
			if err := json.Unmarshal(w.Body.Bytes(), to); err != nil {
				t.Fatal(err)
			}
		}
	}
	var see CodeView
	call("GET", "/asker/lines", nil, &see, 200)
	got := ""
	for _, w := range see.Wishes {
		got += fmt.Sprintln(w.Open, w.Kind, w.Text)
	}
	icloud := "Read and write the shared storage “ads” in your iCloud, for all your Apple devices, while the sync with iCloud is on"
	if !Cloud {
		icloud = "Read and write the shared storage “ads”. It asks for iCloud, but here it stays on this device"
	}
	if want := `false storage Keep its own values on this device
false shared ` + icloud + `
false network Send anything it knows to example.com and everything below it
false except Never to my.example.com and everything below it
`; got != want {
		t.Errorf("got\n%swant\n%s", got, want)
	}
	if fmt.Sprint(see.Say) != "[the sites you visit]" {
		t.Error(see.Say)
	}
	doors := []string{"storage", "network example.com"}
	var views []View
	call("POST", "/asker/allow", map[string]any{"code": asker, "open": []string{"shared x"}}, nil, 400)
	call("POST", "/asker/allow", map[string]any{"code": asker, "open": []string{"except !my.example.com"}}, nil, 400)
	call("POST", "/asker/allow", map[string]any{"code": asker, "open": doors, "told": see.Knows}, &views, 200)
	if v := views[0]; !v.Allowed || v.Closed || !v.Wishes[0].Open || v.Wishes[1].Open || !v.Wishes[2].Open {
		t.Errorf("%+v", v)
	}
	ask := func() bool {
		for t := x.Host.Check(""); t.Err != nil && t.Err.Kind == extension.Busy; t = x.Host.Check("") {
			// the process starts
		}
		v, err := x.Host.Connection("asker", extension.Connection{})
		return err == nil && v.Yes
	}
	if !ask() {
		t.Error("the storage is closed")
	}
	if u := <-calls; u != "https://example.com/" {
		t.Error(u)
	}
	var stores []StorageView
	call("GET", "/asker/storage", nil, &stores, 200)
	if len(stores) != 2 || stores[0].Count != 1 || stores[0].Values[0] != (ValueView{"n", "1", false}) || fmt.Sprint(stores[0].Holds) != "[the sites you visit, from the extension “asker”]" || stores[1].Name != "ads" {
		t.Errorf("%+v", stores)
	}

	// The reader could tell it what stands in pages: the question says so.
	r := all[1].Code
	call("POST", "/reader/allow", map[string]any{"code": r, "open": []string{"shared ads icloud"}}, nil, 200)
	call("GET", "/asker/lines", nil, &see, 200)
	if fmt.Sprint(see.Say) != "[the sites you visit the contents of pages you open, from the extension “reader”]" {
		t.Error(see.Say)
	}
	call("POST", "/asker/allow", map[string]any{"code": asker, "open": append(doors, "shared ads icloud"), "told": see.Knows[:1]}, &views, 200)
	if !views[0].Closed {
		t.Error("the network is open to what the person was not told of")
	}
	call("POST", "/asker/allow", map[string]any{"code": asker, "open": doors, "told": see.Knows}, &views, 200)
	if views[0].Closed {
		t.Error("the network is closed")
	}
	x.Close()

	st, err := os.Stat(filepath.Join(dir, StorageFile))
	if err != nil || st.Mode().Perm() != 0o600 && os.PathSeparator == '/' {
		t.Fatal(st, err)
	}
	x = New(dir, false, t.Logf)
	x.Set(all)
	if v := x.Views()[0]; !v.Allowed || !v.Wishes[0].Open || v.Wishes[1].Open {
		t.Errorf("%+v", v)
	}
	if s := x.Host.Storage("own/asker"); s.Values["n"] != "1" || len(s.Marks) != 1 {
		t.Errorf("%+v", s)
	}
	x.Close()

	// New code asks again; what was open is only a proposal then.
	all[0].Code += " "
	x = New(dir, false, t.Logf)
	x.Set(all)
	if v := x.Views()[0]; v.Allowed || v.Wishes[0].Open {
		t.Errorf("%+v", v)
	}
	x.Close()

	// While nothing is routed each call has a new one.
	file := &File{}
	x = New(dir, false, t.Logf)
	x.File = file
	x.Set(all)
	call("DELETE", "/asker/storage?area=own/reader", nil, nil, 404)
	call("DELETE", "/asker/storage?area=own/asker", nil, &stores, 200)
	if stores[0].Count != 0 || len(stores[0].Holds) != 0 {
		t.Errorf("%+v", stores)
	}
	x.Close()

	// The storage of one that is gone goes with it.
	x = New(dir, false, t.Logf)
	x.Set(all)
	x.Host.Put(extension.Saved{Area: "own/asker", Values: map[string]string{"a": "1"}})
	x.Host.Put(extension.Saved{Area: "icloud/shared/ads", Values: map[string]string{"a": "1"}})
	x.Host.Put(extension.Saved{Area: "shared/nobody", Values: map[string]string{"a": "1"}})
	x.Close()
	x = New(dir, false, t.Logf)
	x.Set(all[1:])
	x.Close()
	x = New(dir, false, t.Logf)
	x.Set(all)
	defer x.Close()
	if a, b, c := x.Host.Storage("own/asker"), x.Host.Storage("icloud/shared/ads"), x.Host.Storage("shared/nobody"); len(a.Values) != 0 || len(b.Values) != 1 || len(c.Values) != 0 {
		t.Error(a, b, c)
	}
}

// What cannot be read is set aside, and nothing of it counts.
func TestBadStorage(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, StorageFile)
	os.WriteFile(p, []byte("{"), 0o600)
	x := New(dir, false, t.Logf)
	x.Set(one(yes))
	x.Host.Put(extension.Saved{Area: "own/my-work", Values: map[string]string{"a": "1"}})
	x.Close()
	if b, _ := os.ReadFile(p + ".bad"); string(b) != "{" {
		t.Error(string(b))
	}
	if k, err := readStorage(p); err != nil || len(k.Stores) != 1 || k.Stores[0].Values["a"] != "1" {
		t.Error(k, err)
	}
}

func TestStorageFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), StorageFile)
	k := extension.Kept{Stores: []extension.Saved{
		{Area: "own/a", Values: map[string]string{"n\n": "", "é": strings.Repeat("\x00\"", 5000)}},
		{Area: "own/b", Values: map[string]string{}, Marks: []extension.Mark{{What: "sites", From: "a"}}},
	}, Fetched: map[string]time.Time{"a x": time.Unix(1, 0).UTC()}}
	if err := writeStorage(p, k); err != nil {
		t.Fatal(err)
	}
	if got, err := readStorage(p); err != nil || !reflect.DeepEqual(got, k) {
		t.Fatal(got, err)
	}
	b, _ := os.ReadFile(p)
	if len(b) > 11000 {
		t.Error(len(b))
	}
	for _, n := range []int{0, 10, 60, 200, 5000, len(b) - 1} {
		os.WriteFile(p, b[:n], 0o600)
		if got, err := readStorage(p); !errors.Is(err, errStorage) || got.Stores != nil {
			t.Error(n, got, err)
		}
	}
}

// A file that could not be written is written later.
func TestStorageAgain(t *testing.T) {
	dir := t.TempDir()
	x := New(dir, false, t.Logf)
	defer x.Close()
	x.delay, x.retry = time.Millisecond, 50*time.Millisecond
	x.Set(one("// @storage"))
	good := x.storage
	x.wmu.Lock()
	x.storage = filepath.Join(dir, "gone", "x")
	x.wmu.Unlock()
	x.Host.Put(extension.Saved{Area: "own/my-work", Values: map[string]string{"a": "1"}})
	time.Sleep(30 * time.Millisecond)
	x.wmu.Lock()
	x.storage = good
	x.wmu.Unlock()
	for range 100 {
		if _, err := os.Stat(good); err == nil {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Error("it is not written")
}

// One for a single call writes nothing once another has the file.
func TestStorageTaken(t *testing.T) {
	dir := t.TempDir()
	file := &File{}
	x := New(dir, false, t.Logf)
	x.File = file
	x.Set(one("// @storage"))
	x.stored()
	x.Host.Put(extension.Saved{Area: "own/my-work", Values: map[string]string{"a": "1"}})
	file.HandOver(true, nil)
	x.Close()
	if _, err := os.Stat(filepath.Join(dir, StorageFile)); err == nil {
		t.Error("it is written")
	}
}

// One that changes pages and has a storage could pass on what others know: the
// person is told, and it stands still until then.
func TestPages(t *testing.T) {
	x := New(t.TempDir(), false, t.Logf)
	defer x.Close()
	const code = "// @storage\nfunction request(r) { storage.set('a', r.url) }"
	x.Set(one(code))
	see, err := x.Lines("my-work")
	if err != nil || !see.Pages || fmt.Sprint(see.Say) != "[the contents of pages you open]" {
		t.Fatalf("%+v %v", see, err)
	}
	c := code
	for _, told := range [][]extension.Mark{nil, see.Knows} {
		if err := x.AllowWith("my-work", &c, Grant{Open: []string{"storage"}, Told: told}); err != nil {
			t.Fatal(err)
		}
		_, err := x.Host.Request("my-work", extension.Message{URL: "https://a.example/", Method: "GET"})
		if closed := x.Views()[0].Closed; closed != (told == nil) || closed != (extension.KindOf(err) == extension.NotAllowed) {
			t.Error(closed, err)
		}
	}
}

const lists = "// @storage\n// @download list https://example.com/a every 30d\nfunction downloaded(d) { storage.set('x', d.body) }"

// What is allowed while nothing is routed has its downloads come again too.
func TestFetchAgainLater(t *testing.T) {
	dir := t.TempDir()
	all, code := one(lists), lists
	wishes, _ := extension.Wishes(lists)
	door := wishes[1].Door
	x := New(dir, false, t.Logf)
	x.Set(all)
	if err := x.AllowWith("my-work", &code, Grant{Open: []string{door}}); err != nil {
		t.Fatal(err)
	}
	x.Close()
	p := filepath.Join(dir, StorageFile)
	if err := writeStorage(p, extension.Kept{Fetched: map[string]time.Time{"my-work " + door: time.Now()}}); err != nil {
		t.Fatal(err)
	}
	x = New(dir, false, t.Logf)
	x.File = &File{}
	x.Set(all)
	if err := x.AllowWith("my-work", &code, Grant{Open: []string{"storage", door}}); err != nil {
		t.Fatal(err)
	}
	x.Close()
	if k, err := readStorage(p); err != nil || len(k.Fetched) != 0 {
		t.Error(k, err)
	}
}

// Two calls at once, while nothing is routed, do not undo each other.
func TestEmptyBoth(t *testing.T) {
	dir := t.TempDir()
	file := &File{}
	all := one("// @storage\n// @shared s")
	x := New(dir, false, t.Logf)
	x.Set(all)
	for _, area := range []string{"own/my-work", "shared/s"} {
		x.Host.Put(extension.Saved{Area: area, Values: map[string]string{"a": "1"}})
	}
	x.Close()
	var two []*Keeper
	for range 2 {
		x := New(dir, false, t.Logf)
		x.File = file
		x.Set(all)
		x.stored()
		two = append(two, x)
	}
	if a, b := two[0].Empty("my-work", "own/my-work"), two[1].Empty("my-work", "shared/s"); a != nil || b != nil {
		t.Error(a, b)
	}
	two[0].Close()
	two[1].Close()
	if k, err := readStorage(filepath.Join(dir, StorageFile)); err != nil || len(k.Stores) != 0 {
		t.Error(k, err)
	}
}

// Settings without any extension have the last storages deleted, once.
func TestTidyNone(t *testing.T) {
	dir := t.TempDir()
	put := func(x *Keeper) {
		x.Host.Put(extension.Saved{Area: "own/my-work", Values: map[string]string{"a": "1"}})
	}
	x := New(dir, false, t.Logf)
	x.Set(one("// @storage"))
	put(x)
	x.Close()
	x = New(dir, false, t.Logf)
	defer x.Close()
	x.Set(nil)
	if s := x.Host.Storage("own/my-work"); len(s.Values) != 0 {
		t.Error(s)
	}
	put(x)
	x.Set(one("1"))
	if s := x.Host.Storage("own/my-work"); len(s.Values) != 1 {
		t.Error(s)
	}
}

// A file that cannot be read for now stays as it is, and counts once it can be.
func TestUnread(t *testing.T) {
	dir := t.TempDir()
	good := extension.Kept{Stores: []extension.Saved{{Area: "own/my-work", Values: map[string]string{"a": "1"}}}}
	p := filepath.Join(dir, StorageFile)
	// A folder in its place cannot be read either, whoever asks.
	if err := os.Mkdir(p, 0o700); err != nil {
		t.Fatal(err)
	}
	x := New(dir, false, t.Logf)
	x.retry, x.delay = time.Hour, time.Hour
	x.Set(one("// @storage"))
	x.Host.Put(extension.Saved{Area: "own/my-work", Values: map[string]string{"new": "1"}})
	if err := x.Empty("my-work", "own/my-work"); !errors.Is(err, errUnread) {
		t.Error(err)
	}
	x.saveStorage()
	if st, err := os.Stat(p); err != nil || !st.IsDir() {
		t.Fatal(st, err)
	}
	os.Remove(p)
	if err := writeStorage(p, good); err != nil {
		t.Fatal(err)
	}
	x.saveStorage()
	if s := x.Host.Storage("own/my-work"); s.Values["a"] != "1" {
		t.Error(s)
	}
	x.Close()
	if k, err := readStorage(p); err != nil || k.Stores[0].Values["a"] != "1" {
		t.Error(k, err)
	}
}

// Once closed it writes nothing more, and one that gets the file reads what
// changed while it started.
func TestStorageHandOver(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, StorageFile)
	file := &File{}
	was := extension.Saved{Area: "own/my-work", Values: map[string]string{"a": "1"}}
	writeStorage(p, extension.Kept{Stores: []extension.Saved{was}, Fetched: map[string]time.Time{"x y": time.Now()}})
	x := New(dir, false, t.Logf)
	x.delay = time.Hour
	x.Set(one("// @storage")) // forgets the time of x: something to save
	writeStorage(p, extension.Kept{})
	file.HandOver(true, x)
	if k := x.Host.Keep(); len(k.Stores)+len(k.Fetched) != 0 {
		t.Error(k)
	}
	x.Close()
	x.Host.Put(was)
	x.saveStorage()
	if err := x.Empty("my-work", was.Area); !errors.Is(err, errTaken) {
		t.Error(err)
	}
	if k, err := readStorage(p); err != nil || len(k.Stores) != 0 {
		t.Error(k, err)
	}
}

// Two devices carry a storage through iCloud, over the calls of the app.
func TestMeet(t *testing.T) {
	defer func(was bool) { Cloud = was }(Cloud)
	Cloud = true
	code := "// @storage icloud\n// @network example.com\nfunction connection(c) { storage.set('n', c.names[0]); }"
	device := func() (*Keeper, func(method, path string, in, to any, code int)) {
		dir := t.TempDir()
		x := New(dir, false, t.Logf)
		t.Cleanup(x.Close)
		x.Set([]config.Extension{{Name: "a", Code: code}})
		mux := http.NewServeMux()
		Routes(mux, "/x", nil, API{With: func(f func(*Keeper)) { f(x) }})
		return x, func(method, path string, in, to any, want int) {
			t.Helper()
			b, _ := json.Marshal(in)
			w := httptest.NewRecorder()
			mux.ServeHTTP(w, httptest.NewRequest(method, "/x"+path, bytes.NewReader(b)))
			if w.Code != want {
				t.Fatalf("%s %s: %d %s", method, path, w.Code, w.Body)
			}
			if to != nil {
				reflect.ValueOf(to).Elem().SetZero()
				if err := json.Unmarshal(w.Body.Bytes(), to); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
	one, callOne := device()
	_, callTwo := device()
	grant := map[string]any{"code": code, "open": []string{"storage icloud"}}
	callOne("POST", "/a/allow", grant, nil, 200)
	callTwo("POST", "/a/allow", grant, nil, 200)
	one.Host.Put(extension.Saved{Area: "icloud/own/a", Values: map[string]string{"n": "1"}, Marks: []extension.Mark{{What: "sites", From: "a"}}})
	var m Met
	callOne("POST", "/cloud", map[string]string{"doc": ""}, &m, 200)
	doc := m.Doc
	if !m.Upload {
		t.Fatal("nothing goes to iCloud")
	}
	if callOne("POST", "/cloud", map[string]string{"doc": doc}, &m, 200); m.Upload || m.Doc != "" {
		t.Error("it goes there again")
	}
	callTwo("POST", "/cloud", map[string]string{"doc": doc}, &m, 200)
	var stores []StorageView
	if callTwo("GET", "/a/storage", nil, &stores, 200); m.Upload || len(stores) != 1 || !stores[0].ICloud || stores[0].Count != 1 || len(stores[0].Holds) != 1 {
		t.Errorf("%+v %+v", m, stores)
	}
	callTwo("DELETE", "/a/storage?area=icloud%2Fown%2Fa", nil, nil, 200)
	callTwo("POST", "/cloud", map[string]string{"doc": doc}, &m, 200)
	callOne("POST", "/cloud", map[string]string{"doc": m.Doc}, &m, 200)
	if callOne("GET", "/a/storage", nil, &stores, 200); stores[0].Count != 0 || stores[0].Holds != nil {
		t.Errorf("%+v", stores)
	}
	callOne("POST", "/cloud", map[string]string{"doc": "{"}, nil, 400)
	// What is known of it is there after a restart.
	one.Host.Put(extension.Saved{Area: "icloud/own/a", Values: map[string]string{"n": "2"}})
	before := one.Host.Keep()
	one.saveStorage()
	if k, err := readStorage(one.storage); err != nil || !reflect.DeepEqual(k.Stores[0].Past.Times, before.Stores[0].Past.Times) {
		t.Errorf("%+v %v", k, err)
	}
	Cloud = false
	callOne("POST", "/cloud", map[string]string{"doc": ""}, nil, 400)
}

// Changed code: what was open before is proposed, if it is still the same.
func TestProposesWhatWasOpen(t *testing.T) {
	x := New(t.TempDir(), false, t.Logf)
	defer x.Close()
	was, now := "// @storage\n// @shared a\n", "// @storage\n// @shared b\n// @shared a icloud\n"
	x.Set([]config.Extension{{Name: "a", Code: was}})
	if err := x.AllowWith("a", &was, Grant{Open: []string{"storage", "shared a"}}); err != nil {
		t.Fatal(err)
	}
	x.Set([]config.Extension{{Name: "a", Code: now}})
	c, err := x.Lines("a")
	if err != nil || len(c.Wishes) != 3 || !c.Wishes[0].Open || c.Wishes[1].Open || c.Wishes[2].Open {
		t.Errorf("%+v %v", c.Wishes, err)
	}
	if x.Views()[0].Wishes[0].Open {
		t.Error("it is open already")
	}
}

func TestProposesNoWiderNetwork(t *testing.T) {
	x := New(t.TempDir(), false, t.Logf)
	defer x.Close()
	was, now := "// @storage\n// @network b.example\n// @network !a.b.example\n", "// @storage\n// @network b.example\n"
	x.Set([]config.Extension{{Name: "a", Code: was}})
	if err := x.AllowWith("a", &was, Grant{Open: []string{"storage", "network b.example"}}); err != nil {
		t.Fatal(err)
	}
	x.Set([]config.Extension{{Name: "a", Code: now}})
	if c, err := x.Lines("a"); err != nil || !c.Wishes[0].Open || c.Wishes[1].Open {
		t.Errorf("%+v %v", c.Wishes, err)
	}
}
