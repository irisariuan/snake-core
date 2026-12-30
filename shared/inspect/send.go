package inspect

import (
	"context"
	"io"
	"net/http"
	"time"

	"github.com/irisariuan/snake-core/shared/protobuf"
)

// sendFor is how long sending a request again may take, with its answer.
const sendFor = 2 * time.Minute

// Send sends a request that a person wrote, as it is: no rule changes it nor
// its answer. It is an event of its own (Event.Again), whose number Send
// returns at once; how it ends is seen there. trip carries it to the site, the
// way that a request of the same app (or device) would go, and must not
// follow redirects. o says whose it is (Origin).
func (h *Hub) Send(d Draft, o Options, trip func(*http.Request) (*http.Response, error)) (id uint64, err error) {
	if !h.Content() {
		return 0, errNotOn
	}
	f := h.protoOf(d.From)
	if d.BodyFormat == BodyProtobuf && f == protobuf.None {
		return 0, errNoOrigin // its text is not to be sent as it is
	}
	ctx, cancel := context.WithTimeout(context.Background(), sendFor)
	req, err := d.request(ctx, f)
	if err != nil {
		cancel()
		return 0, err
	}
	o.Hub, o.Again, o.Rules, o.Host = h, true, nil, req.URL.Hostname()
	o.Plain = req.URL.Scheme == "http"
	if p := req.URL.Port(); p != "" && p != ports[req.URL.Scheme] {
		o.Host = req.URL.Host
	}
	x := Begin(o)
	x.Request(req, o.Host)
	x.mu.Lock()
	x.wrote(d.Body, f, true)
	x.publishLocked(x.gen)
	x.mu.Unlock()
	go func() {
		defer cancel()
		defer func() {
			// Whatever the answer holds, only this request is lost.
			if recover() != nil {
				x.Finish(errSend)
			}
		}()
		resp, err := trip(req)
		_ = req.Body.Close() // it may not have got as far as being sent
		x.mu.Lock()
		x.wrote(d.Body, f, true) // all of it, also when little was read
		x.mu.Unlock()
		if err != nil {
			x.Finish(err)
			return
		}
		x.mu.Lock()
		x.ev.Proto = protoOf(resp)
		x.mu.Unlock()
		x.Response(resp, o.Host)
		if resp.Body != nil {
			if resp.StatusCode == http.StatusSwitchingProtocols {
				// Nobody asked for that, and it has no end.
				_ = resp.Body.Close()
				x.Finish(nil)
				return
			}
			// Only the viewer reads it, which keeps no more than it wants.
			_, err = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
		}
		x.Finish(err)
	}()
	return x.ev.ID, nil
}

func protoOf(resp *http.Response) string {
	if resp.ProtoMajor == 2 {
		return "h2"
	}
	return "http/1.1"
}
