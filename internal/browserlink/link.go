// Package browserlink connects Snake's extension in Chrome and Firefox to the
// helper. The browser starts the snake program (cmd/snake) for it and talks to
// it over stdin and stdout ("native messaging"), after it has found the
// program and the extensions that may use it in a file of the person's
// account. The Snake app writes that file when they allow the browser.
//
// Each message is handed to one call of the helper (POST /v1/browser) and to
// no other: whatever a browser sends, it reaches nothing else.
package browserlink

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"
)

// FirefoxID is the extension's id in Firefox (gecko.id in its manifest).
const FirefoxID = "snake@ariuan.com"

// Codes of a failed answer, by which the extension says what to do.
const (
	CodeNoHelper = "helper" // the helper does not run
	CodeOff      = "off"    // routing is stopped
	CodeOld      = "old"    // the helper is older than the extension
	CodeRefused  = "refused"
)

const (
	// maxIn bounds a message of the extension. Chrome lets it send 64 MiB.
	maxIn = 1 << 18
	// maxOut: Chrome takes at most 1 MB from the program.
	maxOut = 1 << 20
	// limit: an add waits until the tunnels are open, as a save does.
	limit = 90 * time.Second
)

// Started reports whether a browser started the program for the extension.
// Chrome gives the extension's address as the first argument, Firefox the
// path of the file and the extension's id. Neither is a command of snake.
func Started(args []string) bool {
	return len(args) > 0 && strings.HasPrefix(args[0], "chrome-extension://") ||
		len(args) == 2 && strings.HasSuffix(args[0], ".json") && args[1] == FirefoxID
}

// Run answers messages until the browser closes in. app is the browser's
// program ("": not known).
func Run(in io.Reader, out io.Writer, app string, dial func(context.Context) (net.Conn, error)) error {
	tr := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) { return dial(ctx) }}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: limit}
	for {
		msg, err := read(in)
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		if err := write(out, answer(client, msg, app)); err != nil {
			return err
		}
	}
}

func read(in io.Reader) ([]byte, error) {
	var n uint32
	if err := binary.Read(in, binary.NativeEndian, &n); err != nil {
		return nil, err
	}
	if n > maxIn {
		return nil, fmt.Errorf("a message of %d bytes is too long", n)
	}
	b := make([]byte, n)
	if _, err := io.ReadFull(in, b); err != nil {
		return nil, io.ErrUnexpectedEOF
	}
	return b, nil
}

func write(out io.Writer, b []byte) error {
	// In one piece: Windows' pipes and the browser get it whole.
	_, err := out.Write(append(binary.NativeEndian.AppendUint32(nil, uint32(len(b))), b...))
	return err
}

func failed(id json.RawMessage, code, msg string) []byte {
	b, _ := json.Marshal(map[string]any{"id": id, "code": code, "error": msg})
	return b
}

// answer passes a message on: {"id":1,"ask":{…}} is answered with
// {"id":1,"view":{…}}, or {"id":1,"code":"off","error":"…"}.
func answer(client *http.Client, msg []byte, app string) []byte {
	var q struct {
		ID  json.RawMessage            `json:"id"`
		Ask map[string]json.RawMessage `json:"ask"`
	}
	if err := json.Unmarshal(msg, &q); err != nil || q.Ask == nil {
		return failed(q.ID, CodeRefused, "the extension's message cannot be read")
	}
	// Which browser this is is not for the extension to say. The helper
	// takes a key in any case, so all spellings go.
	for k := range q.Ask {
		if strings.EqualFold(k, "app") {
			delete(q.Ask, k)
		}
	}
	q.Ask["app"], _ = json.Marshal(app)
	// As it came: Marshal makes an & six times as long, and the helper takes
	// no more than maxIn.
	var body bytes.Buffer
	enc := json.NewEncoder(&body)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(q.Ask); err != nil {
		return failed(q.ID, CodeRefused, err.Error())
	}
	resp, err := client.Post("http://snake/v1/browser", "application/json", &body)
	if timeout := net.Error(nil); errors.As(err, &timeout) && timeout.Timeout() {
		return failed(q.ID, CodeRefused, "") // it runs, and may have done it
	}
	if err != nil {
		return failed(q.ID, CodeNoHelper, "Snake's helper does not answer")
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxOut))
	if err != nil {
		return failed(q.ID, CodeNoHelper, "Snake's helper does not answer")
	}
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusServiceUnavailable:
		return failed(q.ID, CodeOff, "Snake is off")
	case http.StatusNotFound:
		return failed(q.ID, CodeOld, "this Snake is older than its extension")
	default:
		var e struct{ Error string }
		if json.Unmarshal(b, &e) != nil || e.Error == "" {
			e.Error = resp.Status
		}
		return failed(q.ID, CodeRefused, e.Error)
	}
	all, err := json.Marshal(struct {
		ID   json.RawMessage `json:"id"`
		View json.RawMessage `json:"view"`
	}{q.ID, b})
	if err != nil || len(all) > maxOut {
		return failed(q.ID, CodeRefused, "the helper's answer cannot be read")
	}
	return all
}
