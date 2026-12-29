package synchome

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

func doc(text string) json.RawMessage {
	return json.RawMessage(fmt.Sprintf(`{"format":9,"sealed":{"key":"k","data":%q}}`, base64.StdEncoding.EncodeToString([]byte(text))))
}

// made is a store in dir that is ready.
func made(t *testing.T, dir string) *Store {
	t.Helper()
	s := Open(dir)
	if err := s.Create(); err != nil {
		t.Fatal(err)
	}
	return s
}

var mac, phone = Device{"Mac", "pin-mac"}, Device{"Phone", "pin-phone"}

func put(t *testing.T, s *Store, over, text string) Info {
	t.Helper()
	i, err := s.Put(over, doc(text), mac, false)
	if err != nil {
		t.Fatal(err)
	}
	return i
}

func TestPutAndRead(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "sync")
	s := made(t, dir)
	if v, err := s.Get(); err != nil || v.Tag != "" {
		t.Fatalf("%v %v", v, err)
	}
	one := put(t, s, "", "one")
	if now, err := s.Put("", doc("late"), phone, false); !errors.Is(err, ErrChanged) || now != one {
		t.Errorf("a late one: %v %v", now, err)
	}
	two := put(t, s, one.Tag, "two")
	if two.Tag == one.Tag {
		t.Error("the same tag again")
	}
	if two.Line != one.Line || one.Line == "" {
		t.Errorf("lines %q, %q", one.Line, two.Line)
	}
	// As it is after a restart, with what a power cut left.
	left := filepath.Join(dir, tmpPrefix+"1.tmp")
	if err := os.WriteFile(left, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	s = made(t, dir)
	v, err := s.Get()
	if err != nil || v.Info != two || !bytes.Equal(v.Doc, doc("two")) || v.By != "Mac" {
		t.Errorf("%+v %v", v, err)
	}
	put(t, s, two.Tag, "three")
	if _, err := os.Stat(left); err == nil {
		t.Error("a file that was not finished is still there")
	}
	if tags, err := s.docs(); err != nil || len(tags) != 2 { // it and a copy
		t.Errorf("%v %v", tags, err)
	}
	for _, name := range []string{indexName, docPrefix + one.Tag + docSuffix} {
		if info, err := os.Stat(filepath.Join(dir, name)); err != nil || runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
			t.Errorf("%s: %v %v", name, info, err)
		}
	}
}

// What is damaged does not look like an empty place, nothing takes its place,
// and a copy can be put back.
func TestDamage(t *testing.T) {
	for name, damage := range map[string]func(s *Store, newest string) error{
		"index": func(s *Store, _ string) error {
			return os.WriteFile(filepath.Join(s.dir, indexName), []byte("{"), 0o600)
		},
		"no index":    func(s *Store, _ string) error { return os.Remove(filepath.Join(s.dir, indexName)) },
		"document":    func(s *Store, newest string) error { return os.WriteFile(s.docPath(newest), doc("other"), 0o600) },
		"no document": func(s *Store, newest string) error { return os.Remove(s.docPath(newest)) },
	} {
		t.Run(name, func(t *testing.T) {
			s := made(t, t.TempDir())
			one := put(t, s, "", "one")
			two := put(t, s, one.Tag, "two")
			for range 2 {
				if i, err := s.Check(); err != nil || i != two {
					t.Errorf("%+v %v", i, err)
				}
			}
			if err := damage(s, two.Tag); err != nil {
				t.Fatal(err)
			}
			if _, err := s.Get(); !errors.Is(err, ErrDamaged) {
				t.Errorf("get: %v", err)
			}
			if _, err := s.Check(); !errors.Is(err, ErrDamaged) {
				t.Errorf("check: %v", err)
			}
			if _, err := s.Put("", doc("three"), mac, false); err == nil {
				t.Error("it writes as if nothing was there")
			}
			got, err := s.Restore(one.Tag, "here")
			if err != nil || got.Line == one.Line {
				t.Fatalf("%+v %v", got, err)
			}
			if v, err := s.Get(); err != nil || !bytes.Equal(v.Doc, doc("one")) {
				t.Errorf("%s %v", v.Doc, err)
			}
			put(t, s, got.Tag, "three")
		})
	}
}

// A damaged version is not made a copy.
func TestDamagedIsNoCopy(t *testing.T) {
	s := made(t, t.TempDir())
	one := put(t, s, "", "one")
	if err := os.WriteFile(s.docPath(one.Tag), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	put(t, s, one.Tag, "two")
	if all, err := s.Copies(); err != nil || len(all) != 0 {
		t.Errorf("%v %v", all, err)
	}
}

// A folder on a drive that is not there is no empty one, and nothing is made in
// its place.
func TestFolderGone(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "drive")
	s := made(t, dir)
	one := put(t, s, "", "one")
	if err := os.Rename(dir, dir+"2"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Get(); !errors.Is(err, ErrDamaged) {
		t.Error(err)
	}
	if _, err := s.Wait(t.Context(), one.Tag); !errors.Is(err, ErrDamaged) {
		t.Error(err)
	}
	if _, err := s.Put("", doc("two"), mac, false); !errors.Is(err, ErrDamaged) {
		t.Error(err)
	}
	if err := s.SetLink(mac.Pin, ""); !errors.Is(err, ErrDamaged) {
		t.Error(err)
	}
	if _, err := s.Copies(); !errors.Is(err, ErrDamaged) {
		t.Error(err)
	}
	if _, err := s.Restore(one.Tag, ""); !errors.Is(err, ErrDamaged) {
		t.Error(err)
	}
	if _, err := os.Stat(dir); err == nil {
		t.Error("it made the folder")
	}
	if err := os.Rename(dir+"2", dir); err != nil {
		t.Fatal(err)
	}
	if v, err := s.Get(); err != nil || v.Info != one {
		t.Errorf("%v %v", v, err)
	}
}

// Without a copy there is still a way to begin anew.
func TestClear(t *testing.T) {
	s := made(t, t.TempDir())
	one := put(t, s, "", "one")
	for _, index := range []string{"{", "null", "{}"} {
		if err := os.WriteFile(filepath.Join(s.dir, indexName), []byte(index), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := s.Create(); !errors.Is(err, ErrDamaged) {
			t.Errorf("%s: %v", index, err)
		}
		if _, err := s.Put("", doc("two"), mac, false); !errors.Is(err, ErrDamaged) {
			t.Errorf("%s: %v", index, err)
		}
	}
	if err := os.WriteFile(filepath.Join(s.dir, indexName), []byte(`{"format":2}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Restore(one.Tag, ""); err == nil || errors.Is(err, ErrDamaged) {
		t.Errorf("a newer version's: %v", err)
	}
	if err := s.Clear(); err != nil {
		t.Fatal(err)
	}
	if two := put(t, s, "", "two"); two.Line == one.Line {
		t.Error("the same line")
	}
	if tags, err := s.docs(); err != nil || len(tags) != 1 {
		t.Errorf("%v %v", tags, err)
	}
}

func TestOnlySealed(t *testing.T) {
	s := made(t, t.TempDir())
	for _, d := range []string{``, `null`, `{}`, `{"format":9}`, `{"format":9,"policies":[]}`, `{"format":9,"sealed":{"key":"k","data":""}}`,
		`{"format":9,"sealed":{"key":"k","data":"eA=="},"policies":[]}`, `{"format":9,"sealed":{"key":"k","data":"eA=="}}{}`,
		`{"format":9,"sealed":{"key":"bank.example","data":"eA=="}}`, `{"format":9,"sealed":{"key":"k","data":"bank.example"}}`,
		`{"format":9,"sealed":{"key":"k","data":"eA==\n"}}`, `{"format":9,"sealed":{"key":"` + strings.Repeat("k", 65) + `","data":"eA=="}}`} {
		if _, err := s.Put("", json.RawMessage(d), mac, false); !errors.Is(err, ErrNotSealed) {
			t.Errorf("%s: %v", d, err)
		}
	}
	// Only what counts is kept.
	if _, err := s.Put("", json.RawMessage(`{ "format":9, "sealed":{"key":"bank.example","KEY":"k","data":"eA=="}}`), mac, false); err != nil {
		t.Error(err)
	}
	if v, err := s.Get(); err != nil || !bytes.Equal(v.Doc, doc("x")) || v.Size != len(v.Doc) {
		t.Errorf("%s %v", v.Doc, err)
	}
	if _, err := s.Put("", make(json.RawMessage, MaxData+1), mac, false); !errors.Is(err, ErrTooLarge) {
		t.Error(err)
	}
}

func TestCopies(t *testing.T) {
	s := made(t, t.TempDir())
	now := time.Date(2026, 12, 29, 0, 0, 0, 0, time.UTC)
	s.now = func() time.Time { return now }
	tag := ""
	for i := range 40 { // every 20 minutes
		tag = put(t, s, tag, fmt.Sprint(i)).Tag
		now = now.Add(20 * time.Minute)
	}
	all, err := s.Copies()
	if err != nil || len(all) != mostCopies {
		t.Fatalf("%d copies, %v", len(all), err)
	}
	for i := range all[1:] {
		if d := all[i].At.Sub(all[i+1].At); d != copyEvery {
			t.Errorf("copies are %v apart", d)
		}
	}
	newest, err := s.Get()
	if err != nil {
		t.Fatal(err)
	}
	old, err := os.ReadFile(s.docPath(all[4].Tag))
	if err != nil {
		t.Fatal(err)
	}
	got, err := s.Restore(all[4].Tag, "here")
	if err != nil || got.Tag == all[4].Tag || got.Tag == tag || got.Line == newest.Line {
		t.Errorf("%v %v", got, err)
	}
	if v, err := s.Get(); err != nil || !bytes.Equal(v.Doc, old) {
		t.Errorf("another document is there: %v", err)
	}
	// The one that it replaced is a copy, though it is not an hour newer. What
	// was put back is not kept twice, so that nothing gets lost by trying.
	oldest := all[4]
	if all, err = s.Copies(); err != nil || len(all) != mostCopies || all[0] != newest.Info || all[4] != oldest {
		t.Errorf("%v %v", all, err)
	}
	for range 3 {
		if got, err = s.Restore(all[1].Tag, "here"); err != nil {
			t.Fatal(err)
		}
		if got, err = s.Restore(newest.Tag, "here"); err != nil {
			t.Fatal(err)
		}
		if all, err = s.Copies(); err != nil || len(all) != mostCopies || all[0] != newest.Info || all[4] != oldest {
			t.Errorf("%v %v", all, err)
		}
	}
	for _, bad := range []string{"", "nope", "../current", got.Tag} {
		if _, err := s.Restore(bad, ""); !errors.Is(err, ErrNoCopy) {
			t.Errorf("%q: %v", bad, err)
		}
	}
	// The clock went back.
	before := all
	now = now.Add(-1000 * time.Hour)
	for i := range 30 {
		got = put(t, s, got.Tag, fmt.Sprint("back", i))
		now = now.Add(time.Minute)
	}
	if all, err = s.Copies(); err != nil || len(all) != mostCopies || all[1] != before[0] {
		t.Errorf("%v, not after %v, %v", all, before, err)
	}
}

func TestOneIsFaster(t *testing.T) {
	s := made(t, t.TempDir())
	first := put(t, s, "", "one")
	var won int
	var mu sync.Mutex
	var all sync.WaitGroup
	for i := range 8 {
		all.Go(func() {
			_, err := s.Put(first.Tag, doc(fmt.Sprint(i)), mac, false)
			mu.Lock()
			defer mu.Unlock()
			if err == nil {
				won++
			} else if !errors.Is(err, ErrChanged) {
				t.Error(err)
			}
		})
	}
	all.Wait()
	if won != 1 {
		t.Errorf("%d were first", won)
	}
}

type callerKey struct{}

var logged []string // of the last served

// ask sends a request of by.
func ask(t *testing.T, h http.Handler, by Device, method, path, body string) (int, map[string]any) {
	t.Helper()
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), callerKey{}, by)))
	var out map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatalf("%s %s: %d %s", method, path, w.Code, w.Body)
	}
	return w.Code, out
}

func served(s *Store, names map[string]string) http.Handler {
	mux := http.NewServeMux()
	logged = nil
	s.Routes(mux, Options{
		Caller: func(ctx context.Context) (Device, bool) {
			d, ok := ctx.Value(callerKey{}).(Device)
			return d, ok
		},
		Name: func(pin string) string { return names[pin] },
		Logf: func(f string, a ...any) { logged = append(logged, fmt.Sprintf(f, a...)) },
	})
	return mux
}

func TestAPI(t *testing.T) {
	s := made(t, t.TempDir())
	names := map[string]string{mac.Pin: mac.Name, phone.Pin: phone.Name}
	h := served(s, names)
	if code, got := ask(t, h, mac, "GET", "/v1/sync", ""); code != 200 || got["tag"] != "" || got["doc"] != nil || got["link"] != "" {
		t.Fatalf("%d %v", code, got)
	}
	code, got := ask(t, h, mac, "PUT", "/v1/sync", `{"over":"","doc":`+string(doc("one"))+`}`)
	tag, _ := got["tag"].(string)
	if code != 200 || tag == "" {
		t.Fatalf("%d %v", code, got)
	}
	if code, got := ask(t, h, phone, "PUT", "/v1/sync", `{"over":"","doc":`+string(doc("two"))+`}`); code != http.StatusConflict || got["code"] != "changed" {
		t.Errorf("%d %v", code, got)
	}
	if code, got := ask(t, h, phone, "GET", "/v1/sync", ""); code != 200 || got["tag"] != tag || got["by"] != "Mac" || got["doc"] == nil {
		t.Errorf("%d %v", code, got)
	}
	if code, got := ask(t, h, phone, "GET", "/v1/sync?after="+tag, ""); code != 200 || got["tag"] != tag || got["doc"] != nil {
		t.Errorf("%d %v", code, got)
	}
	if code, _ := ask(t, h, Device{}, "GET", "/v1/sync", ""); code != http.StatusForbidden {
		t.Error(code)
	}

	// It waits for the next one.
	done := make(chan map[string]any)
	go func() {
		_, got := ask(t, h, phone, "GET", "/v1/sync?wait=20&after="+tag, "")
		done <- got
	}()
	time.Sleep(20 * time.Millisecond)
	_, next := ask(t, h, mac, "PUT", "/v1/sync", `{"over":"`+tag+`","doc":`+string(doc("three"))+`}`)
	select {
	case got := <-done:
		if got["tag"] != next["tag"] || got["doc"] == nil {
			t.Errorf("%v, not %v", got, next)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("it does not hear of the change")
	}
	// A number that is too large is no reason to answer at once.
	ctx, stop := context.WithTimeout(context.WithValue(t.Context(), callerKey{}, phone), 50*time.Millisecond)
	defer stop()
	began := time.Now()
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/v1/sync?wait=99999999999999999999&after="+next["tag"].(string), nil).WithContext(ctx))
	if d := time.Since(began); d < 40*time.Millisecond {
		t.Errorf("it waited %v", d)
	}
	// One that was removed while it waited gets nothing.
	delete(names, phone.Pin)
	for _, after := range []any{tag, next["tag"]} {
		if code, _ := ask(t, h, phone, "GET", fmt.Sprint("/v1/sync?after=", after), ""); code != http.StatusForbidden {
			t.Error(code)
		}
	}
	// Where the files are stays here.
	if err := os.WriteFile(filepath.Join(s.dir, indexName), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for range 3 {
		if code, got := ask(t, h, mac, "GET", "/v1/sync", ""); code != http.StatusInternalServerError || got["error"] != errTrouble.Error() {
			t.Errorf("%d %v", code, got)
		}
	}
	if len(logged) != 1 {
		t.Errorf("logged %q", logged)
	}
}

func TestOneLink(t *testing.T) {
	s := made(t, t.TempDir())
	names := map[string]string{mac.Pin: mac.Name, phone.Pin: phone.Name}
	h := served(s, names)
	link := func(by Device) string {
		_, got := ask(t, h, by, "GET", "/v1/sync", "")
		return fmt.Sprint(got["link"], got["link_name"])
	}
	write := func(by Device) int {
		i, _ := s.Info()
		code, _ := ask(t, h, by, "PUT", "/v1/sync", `{"link":true,"over":"`+i.Tag+`","doc":`+string(doc("x"))+`}`)
		return code
	}
	if code := write(mac); code != http.StatusConflict {
		t.Errorf("a link that is none writes: %d", code)
	}
	if code, got := ask(t, h, mac, "PUT", "/v1/sync/link", `{}`); code != 200 || got["link"] != LinkYou {
		t.Fatalf("%d %v", code, got)
	}
	if code := write(mac); code != 200 {
		t.Error(code)
	}
	if got := link(phone); got != "otherMac" {
		t.Error(got)
	}
	if code, _ := ask(t, h, phone, "PUT", "/v1/sync/link", `{}`); code != http.StatusConflict {
		t.Errorf("it takes the place without a word: %d", code)
	}
	if code, _ := ask(t, h, phone, "DELETE", "/v1/sync/link", ``); code != 200 || link(mac) != "you<nil>" {
		t.Errorf("another device ends it: %d %s", code, link(mac))
	}
	if code, _ := ask(t, h, phone, "PUT", "/v1/sync/link", `{"over":"Mac"}`); code != 200 || link(mac) != "otherPhone" {
		t.Errorf("%d %s", code, link(mac))
	}
	if code := write(mac); code != http.StatusConflict {
		t.Errorf("the old link still writes: %d", code)
	}
	if got, err := Open(s.dir).Link(); err != nil || got != phone.Pin {
		t.Errorf("after a restart: %q %v", got, err)
	}
	// A link that was removed here is none.
	delete(names, phone.Pin)
	if got := link(mac); got != "<nil>" {
		t.Error(got)
	}
	if code, _ := ask(t, h, mac, "PUT", "/v1/sync/link", `{}`); code != 200 || link(mac) != "you<nil>" {
		t.Errorf("%d %s", code, link(mac))
	}
	if code, _ := ask(t, h, mac, "DELETE", "/v1/sync/link", ``); code != 200 || link(mac) != "<nil>" {
		t.Errorf("%d %s", code, link(mac))
	}
}
