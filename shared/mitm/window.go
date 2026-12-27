package mitm

import (
	"net"
	"net/http"

	"golang.org/x/net/http2"
)

// Window is how many bytes of one HTTP/2 message may wait in memory for the
// side that is to get them, such as a download that the app paused. 0: what
// net/http and x/net/http2 take, up to 4 MB of an answer.
type Window int

// windowsPerConn is how many messages of one connection can stand still
// before the others on it do too.
const windowsPerConn = 16

func (w Window) config() *http.HTTP2Config {
	if w <= 0 {
		return nil
	}
	return &http.HTTP2Config{MaxReceiveBufferPerStream: int(w), MaxReceiveBufferPerConnection: windowsPerConn * int(w)}
}

// client is an HTTP/2 connection to a site.
func (w Window) client(site net.Conn) (*http2.ClientConn, error) {
	t := &http2.Transport{}
	if c := w.config(); c != nil {
		var err error
		if t, err = http2.ConfigureTransports(&http.Transport{HTTP2: c}); err != nil {
			return nil, err
		}
	}
	t.DisableCompression = true
	return t.NewClientConn(site)
}
