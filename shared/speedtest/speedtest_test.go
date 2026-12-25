package speedtest

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"
)

func TestRate(t *testing.T) {
	if _, err := Rate(bytes.NewReader(make([]byte, 1000))); err == nil {
		t.Error("too little counted")
	}
	broken := errors.New("broken off")
	if _, err := Rate(io.MultiReader(bytes.NewReader(make([]byte, 1000)), failing{broken})); err != broken {
		t.Error(err)
	}
	if mbps, err := Rate(io.MultiReader(bytes.NewReader(make([]byte, 4<<20)), failing{broken})); err != nil || mbps <= 0 {
		t.Error(mbps, err)
	}
	if mbps, err := Rate(io.MultiReader(bytes.NewReader(make([]byte, 1000)), failing{context.DeadlineExceeded})); err != nil || mbps < Slowest {
		t.Error("a download that hardly moves:", mbps, err)
	}
	if _, err := Rate(failing{context.DeadlineExceeded}); err == nil {
		t.Error("no download, but a speed")
	}
}

type failing struct{ err error }

func (f failing) Read([]byte) (int, error) { return 0, f.err }

func TestMeasure(t *testing.T) {
	status := http.StatusOK
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.UserAgent() != "test" {
			t.Errorf("agent %q", r.UserAgent())
		}
		w.WriteHeader(status)
		w.Write(make([]byte, 2<<20))
	}))
	defer srv.Close()
	dialed := 0
	dial := func(ctx context.Context, network, _ string) (net.Conn, error) {
		dialed++
		return (&net.Dialer{}).DialContext(ctx, network, srv.Listener.Addr().String())
	}
	if mbps, err := Measure(t.Context(), dial, "http://speed.example/", "test"); err != nil || mbps <= 0 || dialed != 1 {
		t.Error(mbps, err, dialed)
	}
	status = http.StatusTooManyRequests
	if _, err := Measure(t.Context(), dial, "http://speed.example/", "test"); err == nil {
		t.Error("a refusal was measured")
	}
	late := func(context.Context, string, string) (net.Conn, error) { return nil, os.ErrDeadlineExceeded }
	if mbps, err := Measure(t.Context(), late, "http://speed.example/", "test"); err != nil || mbps != Slowest {
		t.Error("no answer in time:", mbps, err)
	}
	noName := func(context.Context, string, string) (net.Conn, error) {
		return nil, &net.OpError{Op: "dial", Err: &net.DNSError{Err: "i/o timeout", Name: "speed.example", IsTimeout: true}}
	}
	if _, err := Measure(t.Context(), noName, "http://speed.example/", "test"); err == nil {
		t.Error("a name without an address was measured")
	}
	silent := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	defer silent.Close()
	short, stop := context.WithTimeout(t.Context(), 300*time.Millisecond)
	defer stop()
	if mbps, err := Measure(short, (&net.Dialer{}).DialContext, silent.URL, "test"); err != nil || mbps != Slowest {
		t.Error("an answer without contents:", mbps, err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := Measure(ctx, dial, "http://speed.example/", "test"); err == nil {
		t.Error("one given up was measured")
	}
}
