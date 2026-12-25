// Package speedtest measures how fast downloads through a tunnel are, for
// policies that choose their tunnel by speed (package choose).
package speedtest

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"time"
)

// URL is what is downloaded unless the program says otherwise: 5 MB.
const URL = "https://speed.cloudflare.com/__down?bytes=5000000"

// Limits of one measurement.
const (
	Timeout  = 30 * time.Second
	MaxBytes = 50 << 20
	// MinBytes is the least that says anything.
	MinBytes = 256 << 10
	// Slowest is the speed, in Mbit/s, of a download that hardly moves.
	Slowest = 0.01
)

// Dial opens a TCP connection through the tunnel.
type Dial func(ctx context.Context, network, addr string) (net.Conn, error)

// Measure downloads url over connections of dial and returns the speed in
// Mbit/s, timed from the first bytes of the content, so that connecting does
// not count. Without an answer in time it is Slowest: a tunnel can let small
// checks through and nothing else. At most MaxBytes are read. agent is the User-Agent.
func Measure(ctx context.Context, dial Dial, url, agent string) (float64, error) {
	ctx, cancel := context.WithTimeout(ctx, Timeout)
	defer cancel()
	tr := &http.Transport{
		DialContext:         dial,
		TLSHandshakeTimeout: 10 * time.Second,
		DisableKeepAlives:   true,
		DisableCompression:  true,
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return 0, err
	}
	req.Header.Set("User-Agent", agent)
	resp, err := (&http.Client{Transport: tr}).Do(req)
	if err != nil {
		// A name that cannot be looked up says nothing about the tunnel: the
		// router asks for it outside of it.
		var dns *net.DNSError
		if errors.As(err, &dns) {
			return 0, err
		}
		var t net.Error
		if errors.As(err, &t) && t.Timeout() {
			return Slowest, nil
		}
		return 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 0, fmt.Errorf("speed test HTTP %d", resp.StatusCode)
	}
	mbps, err := Rate(resp.Body)
	if errors.Is(err, context.DeadlineExceeded) {
		return Slowest, nil // the answer began, and nothing came of it
	}
	return mbps, err
}

// Rate reads r, up to MaxBytes, and returns how fast it came, in Mbit/s,
// timed from the first bytes. One that breaks off after MinBytes still gives
// a usable figure, and so does one that ran out of time after any: that slow
// it is.
func Rate(r io.Reader) (float64, error) {
	buf := make([]byte, 64<<10)
	var n int64
	var start time.Time
	var failed error
	for n < MaxBytes {
		k, err := r.Read(buf)
		if k > 0 {
			if start.IsZero() {
				start = time.Now()
			} else {
				n += int64(k)
			}
		}
		if err != nil {
			if err != io.EOF {
				failed = err
			}
			break
		}
	}
	if errors.Is(failed, context.DeadlineExceeded) && !start.IsZero() {
		return max(mbps(n, start), Slowest), nil
	}
	if n < MinBytes {
		if failed != nil {
			return 0, failed
		}
		return 0, fmt.Errorf("speed test: only %d bytes", n)
	}
	return mbps(n, start), nil
}

func mbps(n int64, start time.Time) float64 {
	return float64(n) * 8 / max(time.Since(start), time.Microsecond).Seconds() / 1e6
}
