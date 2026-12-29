package synchome

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/irisariuan/snake-core/shared/control"
	"github.com/irisariuan/snake-core/shared/internal/testport"
	"github.com/irisariuan/snake-core/shared/snakeypair"
	"github.com/irisariuan/snakey-protocol/snakey/pair"
)

func identity(t *testing.T) (*control.Config, string) {
	t.Helper()
	c := &control.Config{}
	if err := c.Fill("x"); err != nil {
		t.Fatal(err)
	}
	pin, err := c.Pin()
	if err != nil {
		t.Fatal(err)
	}
	return c, pin
}

// home is a home device in which the devices named may sync, and their sides.
// change changes who may.
func home(t *testing.T, names ...string) (all map[string]*Client, change func(names ...string)) {
	t.Helper()
	s := made(t, t.TempDir())
	conf, pin := identity(t)
	conf.On = true
	conf.Port = testport.Free(t, 1)
	all = map[string]*Client{}
	pins := map[string]string{}
	for _, n := range names {
		own, p := identity(t)
		pins[n] = p
		tls, err := control.Computer{Pin: pin, Cert: own.Cert, Key: own.Key}.TLS()
		if err != nil {
			t.Fatal(err)
		}
		all[n] = NewClient(tls, func(ctx context.Context) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "tcp", fmt.Sprint("127.0.0.1:", conf.Port))
		})
		t.Cleanup(all[n].Close)
	}
	var mu sync.Mutex
	in := map[string]bool{}
	mux := http.NewServeMux()
	s.Routes(mux, Options{
		Caller: func(ctx context.Context) (Device, bool) {
			d, ok := control.Caller(ctx)
			return Device{d.Name, d.Pin}, ok
		},
		Name: func(pin string) string {
			mu.Lock()
			defer mu.Unlock()
			for n, p := range pins {
				if p == pin && in[n] {
					return n
				}
			}
			return ""
		},
	})
	srv := control.New(control.Options{Handler: mux})
	t.Cleanup(srv.Close)
	change = func(names ...string) {
		t.Helper()
		c := conf.Clone()
		mu.Lock()
		clear(in)
		for _, n := range names {
			in[n] = true
		}
		mu.Unlock()
		for _, n := range names {
			c.Controllers = append(c.Controllers, control.Controller{Name: n, Pin: pins[n]})
		}
		c.On = len(names) > 0
		if err := srv.Apply(c); err != nil {
			t.Fatal(err)
		}
	}
	change(names...)
	return all, change
}

func TestClient(t *testing.T) {
	all, change := home(t, "Mac", "Phone")
	mac, phone := all["Mac"], all["Phone"]
	ctx := t.Context()
	a, err := mac.Get(ctx, "", 0)
	if err != nil || a.Tag != "" || a.Doc != nil {
		t.Fatalf("%+v %v", a, err)
	}
	first, err := mac.Put(ctx, "", doc("one"), AsDevice)
	if err != nil || first.Tag == "" {
		t.Fatal(first, err)
	}
	if _, err := phone.Put(ctx, "", doc("two"), AsDevice); !errors.Is(err, ErrChanged) {
		t.Error(err)
	}
	if a, err = phone.Get(ctx, "", 0); err != nil || !bytes.Equal(a.Doc, doc("one")) || a.Tag != first.Tag || a.Line == "" || a.By != "Mac" {
		t.Errorf("%+v %v", a, err)
	}
	if a, err = phone.Get(ctx, first.Tag, time.Millisecond); err != nil || a.Doc != nil || a.Tag != first.Tag {
		t.Errorf("no other one: %+v %v", a, err)
	}
	got := make(chan Answer, 1)
	go func() { a, _ := phone.Get(ctx, first.Tag, 20*time.Second); got <- a }()
	time.Sleep(50 * time.Millisecond)
	if _, err := mac.Put(ctx, first.Tag, doc("three"), AsDevice); err != nil {
		t.Fatal(err)
	}
	if a := <-got; !bytes.Equal(a.Doc, doc("three")) {
		t.Errorf("%+v", a)
	}
	if _, err := mac.Put(ctx, "", make([]byte, MaxData+1), AsDevice); !errors.Is(err, ErrTooLarge) {
		t.Error(err)
	}
	if a, err := mac.SetLink(ctx, ""); err != nil || a.Link != LinkYou {
		t.Errorf("%+v %v", a, err)
	}
	if _, err := phone.SetLink(ctx, ""); !errors.Is(err, ErrLinked) {
		t.Error(err)
	}
	if a, err := phone.SetLink(ctx, "Mac"); err != nil || a.Link != LinkYou {
		t.Errorf("%+v %v", a, err)
	}
	if _, err := mac.Put(ctx, "", doc("four"), AsOnlyLink); !errors.Is(err, ErrLinked) {
		t.Error(err)
	}
	if a, err := mac.Get(ctx, "", 0); err != nil || a.Link != LinkOther {
		t.Errorf("%+v %v", a, err)
	} else if _, err := mac.Put(ctx, a.Tag, doc("four"), AsLink); err != nil {
		t.Error(err)
	} else if _, err := phone.Put(ctx, a.Tag, doc("five"), AsOnlyLink); !errors.Is(err, ErrLinked) {
		t.Error(err)
	} else if a, err := mac.Get(ctx, "", 0); err != nil || a.Link != LinkYou {
		t.Errorf("%+v %v", a, err)
	}
	if err := phone.DropLink(ctx); err != nil {
		t.Error(err)
	}
	change("Mac")
	if _, err := phone.Get(ctx, "", 0); !errors.Is(err, ErrNotHere) { // on the open connection
		t.Error(err)
	}
	phone.Close()
	if _, err := phone.Get(ctx, "", 0); !errors.Is(err, ErrNotHere) { // on a new one
		t.Error(err)
	}
	phone.Close()
	large := doc(strings.Repeat("x", 2<<20))
	if _, err := phone.Put(ctx, "", large, AsDevice); !errors.Is(err, ErrNotHere) {
		t.Error(err)
	}
	if _, err := phone.over(ctx, givePath); !errors.Is(err, ErrNotHere) {
		t.Error(err)
	}
	change()
	if _, err := mac.Get(ctx, "", 0); err == nil || errors.Is(err, ErrNotHere) || strings.Contains(err.Error(), "https://") {
		t.Error(err)
	}
}

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for range 500 {
		if ok() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("not yet: " + what)
}

func TestKeyHandOver(t *testing.T) {
	const key = `{"id":"k","secret":"very secret"}`
	all, change := home(t, "Mac", "Phone", "PC")
	mac, phone, pc := all["Mac"], all["Phone"], all["PC"]
	ctx := t.Context()
	if _, err := phone.TakeKey(ctx, "Phone"); err == nil || !strings.Contains(err.Error(), ErrNobody.Error()) {
		t.Fatal(err)
	}
	var waits snakeypair.Waits
	defer waits.Close(errors.New("closed"))
	offered := func(by *Client, want string) {
		t.Helper()
		eventually(t, "key_from "+want, func() bool {
			a, err := by.Get(ctx, "", 0)
			return err == nil && a.KeyFrom == want
		})
	}
	start := func() snakeypair.Status {
		t.Helper()
		st, err := mac.GiveKey(ctx, &waits, key)
		if err != nil || len(st.Enter) != snakeypair.EntryCount {
			t.Fatal(st, err)
		}
		offered(phone, "Mac")
		return st
	}
	take := func(c *Client, name string, st snakeypair.Status, other bool) (string, error) {
		t.Helper()
		j, err := c.TakeKey(ctx, name)
		if err != nil {
			t.Fatal(err)
		}
		icons := append([]snakeypair.ColorIcon{}, st.Enter...)
		if other {
			icons[0].Color = (icons[0].Color + 1) % 5
		}
		p, err := j.AnswerControl(snakeypair.Verdict{Entered: icons})
		return p.Ticket, err
	}
	state := func(st snakeypair.Status, want string) snakeypair.Status {
		t.Helper()
		var now snakeypair.Status
		eventually(t, want, func() bool {
			now, _ = waits.Status(pair.SyncKey, st.ID)
			return now.State == want
		})
		return now
	}

	st := start()
	offered(mac, "") // not to itself
	if _, err := mac.TakeKey(ctx, "Mac"); err == nil {
		t.Error("a device takes its own key")
	}
	var other snakeypair.Waits
	if st, err := pc.GiveKey(ctx, &other, key); !errors.Is(err, ErrBusy) || len(st.Enter) > 0 {
		t.Error("two at once:", st, err)
	}
	other.Close(errors.New("closed"))
	if got, err := take(phone, "Phone", st, false); err != nil || got != key {
		t.Fatalf("%q %v", got, err)
	}
	if now := state(st, snakeypair.StateDone); now.Device != "Phone" {
		t.Errorf("%+v", now)
	}
	offered(phone, "")

	// One guess only.
	st = start()
	if got, err := take(pc, "PC", st, true); err == nil || got != "" {
		t.Fatalf("%q %v", got, err)
	}
	state(st, snakeypair.StateFailed)
	offered(phone, "")

	// The person stops it, or the home device goes off meanwhile.
	st = start()
	waits.Stop(pair.SyncKey)
	offered(phone, "")
	st = start()
	j, err := phone.TakeKey(ctx, "Phone")
	if err != nil {
		t.Fatal(err)
	}
	change()
	if _, err := j.AnswerControl(snakeypair.Verdict{Entered: st.Enter}); err == nil {
		t.Error("the key went through a home device that is off")
	}
}

// A device that says nothing, or may not sync here any more, holds nobody up.
func TestHandOverHeldUp(t *testing.T) {
	was, wasEvery := takerSpeaks, checkEvery
	t.Cleanup(func() { takerSpeaks, checkEvery = was, wasEvery }) // after the servers end
	takerSpeaks, checkEvery = 100*time.Millisecond, 50*time.Millisecond
	all, change := home(t, "Mac", "Phone", "PC")
	mac, phone, pc := all["Mac"], all["Phone"], all["PC"]
	from := func(want string) {
		t.Helper()
		eventually(t, "key_from "+want, func() bool { a, err := phone.Get(t.Context(), "", 0); return err == nil && a.KeyFrom == want })
	}
	var waits snakeypair.Waits
	defer waits.Close(errors.New("closed"))
	st, err := mac.GiveKey(t.Context(), &waits, "key")
	if err != nil {
		t.Fatal(err)
	}
	silent, err := pc.over(t.Context(), "/v1/sync/key/take")
	if err != nil {
		t.Fatal(err)
	}
	defer silent.Close()
	from("Mac") // again
	j, err := phone.TakeKey(t.Context(), "Phone")
	if err != nil {
		t.Fatal(err)
	}
	if p, err := j.AnswerControl(snakeypair.Verdict{Entered: st.Enter}); err != nil || p.Ticket != "key" {
		t.Fatal(p.Ticket, err)
	}

	if st, err = mac.GiveKey(t.Context(), &waits, "key"); err != nil {
		t.Fatal(err)
	}
	from("Mac")
	if j, err = phone.TakeKey(t.Context(), "Phone"); err != nil {
		t.Fatal(err)
	}
	change("Phone", "PC") // no Mac
	eventually(t, "the Mac hears that it is refused", func() bool {
		now, _ := waits.Status(pair.SyncKey, st.ID)
		return now.State == snakeypair.StateFailed
	})
	if _, err := j.AnswerControl(snakeypair.Verdict{Entered: st.Enter}); err == nil {
		t.Error("joined with a removed device")
	}
	change("Mac", "Phone", "PC")
	g, err := mac.over(t.Context(), givePath)
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	from("Mac")
	change("Phone", "PC")
	from("")
	if _, err := g.Read(make([]byte, 1)); err == nil {
		t.Error("a removed device still waits")
	}
}

// What two devices say is limited, and nothing is left when they end.
func TestHandOverEnds(t *testing.T) {
	all, change := home(t, "Mac", "Phone")
	mac, phone := all["Mac"], all["Phone"]
	joined := func() (giver, taker net.Conn) {
		t.Helper()
		giver, err := mac.over(t.Context(), "/v1/sync/key/give")
		if err != nil {
			t.Fatal(err)
		}
		if taker, err = phone.over(t.Context(), "/v1/sync/key/take"); err != nil {
			t.Fatal(err)
		}
		return giver, taker
	}
	g, p := joined()
	before := runtime.NumGoroutine()
	go p.Write(make([]byte, 2*mostSaid))
	if n, _ := io.Copy(io.Discard, g); n != mostSaid {
		t.Errorf("passed on %d", n)
	}
	g.Close()
	p.Close()
	g, p = joined()
	b := make([]byte, 10)
	p.Write([]byte("x")) // the one that takes the key speaks first
	if _, err := io.ReadFull(g, b[:1]); err != nil {
		t.Fatal(err)
	}
	go g.Write([]byte("last words"))
	if _, err := io.ReadFull(p, b); err != nil || string(b) != "last words" {
		t.Errorf("%q %v", b, err)
	}
	p.Close()
	if _, err := g.Read(b); err == nil {
		t.Error("open on one side")
	}
	g.Close()
	// One that is gone or speaks too early does not wait any more; the same
	// device takes its own place.
	for _, end := range []func(net.Conn){func(c net.Conn) { c.Close() }, func(c net.Conn) { c.Write([]byte("x")) }} {
		c, err := mac.over(t.Context(), "/v1/sync/key/give")
		if err != nil {
			t.Fatal(err)
		}
		end(c)
		eventually(t, "gone", func() bool { a, err := phone.Get(t.Context(), "", 0); return err == nil && a.KeyFrom == "" })
		c.Close()
	}
	old, err := mac.over(t.Context(), "/v1/sync/key/give")
	if err != nil {
		t.Fatal(err)
	}
	g, p = joined()
	if _, err := old.Read(b); err == nil {
		t.Error("the earlier one still waits")
	}
	old.Close()
	change() // off
	if _, err := p.Read(b); err == nil {
		t.Error("still joined")
	}
	g.Close()
	p.Close()
	mac.Close()
	phone.Close()
	eventually(t, "no goroutine left", func() bool { return runtime.NumGoroutine() <= before })
}

// Somebody else at the home device's address does not keep it from the next way.
func TestNextWay(t *testing.T) {
	all, _ := home(t, "Phone")
	phone := all["Phone"]
	there := phone.ways[0]
	other := httptest.NewTLSServer(http.NotFoundHandler())
	defer other.Close()
	portal := func(ctx context.Context) (net.Conn, error) {
		return new(net.Dialer).DialContext(ctx, "tcp", other.Listener.Addr().String())
	}
	nowhere := func(context.Context) (net.Conn, error) { return nil, errors.New("nowhere") }
	for _, first := range []func(context.Context) (net.Conn, error){portal, nowhere} {
		phone.ways = []func(context.Context) (net.Conn, error){first, there}
		if _, err := phone.Get(t.Context(), "", 0); err != nil {
			t.Error(err)
		}
		phone.Close()
	}
	phone.ways = []func(context.Context) (net.Conn, error){nowhere, portal}
	if _, err := phone.Get(t.Context(), "", 0); err == nil || !strings.Contains(err.Error(), "nowhere") {
		t.Error(err)
	}
}
