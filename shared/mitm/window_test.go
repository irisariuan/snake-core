package mitm

import (
	"context"
	"crypto/tls"
	"io"
	"net/http"
	"sync/atomic"
	"testing"
	"time"
)

// An answer that the app does not read stays at the site but for the window,
// and the others on its connection go on.
func TestWindow(t *testing.T) {
	const window = 256 << 10
	var wrote atomic.Int64
	site := func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/big" {
			io.WriteString(w, "small")
			return
		}
		part := make([]byte, 16<<10)
		for range 1024 {
			if _, err := w.Write(part); err != nil {
				return
			}
			w.(http.Flusher).Flush()
			wrote.Add(int64(len(part)))
		}
	}
	stalled := func(w Window) int64 {
		wrote.Store(0)
		c := throughRelay(t, "h2", site, func(app, up *tls.Conn) {
			if app.Handshake() == nil && up.Handshake() == nil {
				(&HTTP{App: app, Site: up, Proto: "h2", Host: "site.test", Window: w,
					Exchange: func() Exchange { return blockPath("") }}).Relay()
			}
		})
		// The app takes little itself.
		c.Transport.(*http.Transport).HTTP2 = &http.HTTP2Config{MaxReceiveBufferPerStream: 64 << 10}
		c.Transport.(*http.Transport).MaxConnsPerHost = 1
		resp, err := c.Get("https://site.test/big")
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		for last := int64(-1); last != wrote.Load(); time.Sleep(200 * time.Millisecond) {
			last = wrote.Load()
		}
		n := wrote.Load()
		other, err := c.Get("https://site.test/other")
		if err != nil {
			t.Fatal(err)
		}
		if b, _ := io.ReadAll(other.Body); string(b) != "small" {
			t.Fatalf("%q", b)
		}
		other.Body.Close()
		if w > 0 { // many that stand still leave room for others
			for range 12 {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				req, _ := http.NewRequestWithContext(ctx, "GET", "https://site.test/big", nil)
				resp, err := c.Do(req)
				if err != nil {
					t.Fatal(err)
				}
				defer resp.Body.Close()
			}
			time.Sleep(300 * time.Millisecond) // until their windows are full
			if other, err = c.Get("https://site.test/other"); err != nil {
				t.Fatal(err)
			}
			other.Body.Close()
		}
		if all, err := io.Copy(io.Discard, resp.Body); err != nil || all != 16<<20 {
			t.Fatalf("%d %v", all, err)
		}
		return n
	}
	small, usual := stalled(window), stalled(0)
	t.Logf("%d KB went out with the window, %d KB without", small>>10, usual>>10)
	if small > window+512<<10 || usual < 4<<20 {
		t.Errorf("%d and %d bytes left the site", small, usual)
	}
}
