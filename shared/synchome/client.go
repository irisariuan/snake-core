package synchome

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/irisariuan/snake-core/shared/snakeypair"
	"github.com/irisariuan/snakey-protocol/snakey/pair"
)

// callWait is how long a call may take, on top of what it waits for a change.
const callWait = time.Minute

// Client is a device's side of the API.
type Client struct {
	tls  *tls.Config
	ways []func(context.Context) (net.Conn, error)
	http *http.Client
}

// NewClient makes one. conf has the device's key and that of the home device
// (control.Computer.TLS). ways connect to it: the next one is tried when one leads
// nowhere, or to somebody else.
func NewClient(conf *tls.Config, ways ...func(context.Context) (net.Conn, error)) *Client {
	c := &Client{tls: conf, ways: ways}
	c.http = &http.Client{Transport: &http.Transport{
		DialTLSContext:  func(ctx context.Context, _, _ string) (net.Conn, error) { return c.connect(ctx) },
		IdleConnTimeout: time.Minute,
		// A removed device is refused before it sends a document: while it does,
		// it would not hear why.
		ExpectContinueTimeout: 5 * time.Second,
	}}
	return c
}

// Close ends the connections that are not in use: they may lead another way
// than new ones would.
func (c *Client) Close() { c.http.CloseIdleConnections() }

// wayWait is how long a way may take when there is another one.
const wayWait = 5 * time.Second

// connect returns the error of the first way: that is the usual one.
func (c *Client) connect(ctx context.Context) (net.Conn, error) {
	var first error
	for i, way := range c.ways {
		try, stop := ctx, context.CancelFunc(func() {})
		if i < len(c.ways)-1 {
			try, stop = context.WithTimeout(ctx, wayWait)
		}
		conn, err := c.connectBy(try, way)
		stop()
		if err == nil {
			return conn, nil
		}
		first = cmp.Or(first, err)
		if ctx.Err() != nil {
			break
		}
	}
	return nil, first
}

func (c *Client) connectBy(ctx context.Context, way func(context.Context) (net.Conn, error)) (net.Conn, error) {
	conn, err := way(ctx)
	if err != nil {
		return nil, err
	}
	t := tls.Client(conn, c.tls)
	if err := t.HandshakeContext(ctx); err != nil {
		conn.Close()
		// Without what it is made of: until here anyone may have answered, so
		// it is no word of the home device (notHere).
		return nil, errors.New(err.Error())
	}
	return t, nil
}

// Get returns the document and what is known about it. With after, the tag of
// the one that the device has, it waits up to wait for another one and returns
// no Doc if there is none.
func (c *Client) Get(ctx context.Context, after string, wait time.Duration) (Answer, error) {
	path := "/v1/sync"
	if after != "" || wait > 0 {
		wait = min(max(wait, 0), longestWait)
		path += "?after=" + url.QueryEscape(after) + "&wait=" + strconv.Itoa(int(wait/time.Second))
	}
	var a Answer
	return a, c.call(ctx, "GET", path, nil, wait+callWait, &a)
}

// Put puts doc in the place of the version with the tag over. ErrChanged:
// another device was faster. asLink: only while this device is the link.
func (c *Client) Put(ctx context.Context, over string, doc json.RawMessage, asLink bool) (Info, error) {
	if len(doc) > MaxData {
		return Info{}, ErrTooLarge
	}
	var i Info
	return i, c.call(ctx, "PUT", "/v1/sync", map[string]any{"over": over, "doc": doc, "link": asLink}, callWait, &i)
}

// SetLink makes this device the link to iCloud. over is the name of the one
// that is it now, as the person was asked.
func (c *Client) SetLink(ctx context.Context, over string) (Answer, error) {
	var a Answer
	return a, c.call(ctx, "PUT", "/v1/sync/link", map[string]any{"over": over}, callWait, &a)
}

// DropLink: this device is the link no more.
func (c *Client) DropLink(ctx context.Context) error {
	return c.call(ctx, "DELETE", "/v1/sync/link", nil, callWait, &Answer{})
}

// notHere: the home device itself refused this device's key. It does that right
// after the handshake, in which it showed its own.
func notHere(err error) bool {
	var op *net.OpError // of crypto/tls
	return errors.As(err, &op) && op.Op == "remote error"
}

func (c *Client) call(ctx context.Context, method, path string, send any, most time.Duration, to any) error {
	ctx, stop := context.WithTimeout(ctx, most)
	defer stop()
	var body io.Reader
	if send != nil {
		b, err := json.Marshal(send)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, "https://home"+path, body)
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Expect", "100-continue")
	}
	resp, err := c.http.Do(req)
	if notHere(err) {
		return ErrNotHere
	}
	if err != nil {
		var u *url.Error // its address means nothing to a person
		if errors.As(err, &u) {
			err = u.Err
		}
		return fmt.Errorf("cannot reach the home device: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return refusal(resp)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, MaxData+64<<10))
	if err != nil {
		return fmt.Errorf("the home device broke off: %w", err)
	}
	if json.Unmarshal(b, to) != nil {
		return errors.New("the home device sent something that is not an answer")
	}
	return nil
}

// refusal is the error that the home device answered with.
func refusal(resp *http.Response) error {
	var f struct{ Error, Code string }
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<10))
	json.Unmarshal(b, &f)
	switch resp.StatusCode {
	case http.StatusConflict:
		for code, err := range map[string]error{"changed": ErrChanged, "link": ErrLinked, "nobody": ErrNobody, "busy": ErrBusy} {
			if f.Code == code {
				return err
			}
		}
	case http.StatusForbidden:
		return ErrNotHere
	case http.StatusRequestEntityTooLarge:
		return ErrTooLarge
	}
	return fmt.Errorf("the home device refused: %s", cmp.Or(f.Error, resp.Status))
}

// over makes a connection with a call that goes over to the hand-over.
func (c *Client) over(ctx context.Context, path string) (net.Conn, error) {
	ctx, stop := context.WithTimeout(ctx, callWait)
	defer stop()
	conn, err := c.connect(ctx)
	if err != nil {
		return nil, fmt.Errorf("cannot reach the home device: %w", err)
	}
	cut := context.AfterFunc(ctx, func() { conn.Close() })
	r := bufio.NewReader(conn)
	resp, err := askOver(ctx, conn, r, path)
	if notHere(err) {
		err = ErrNotHere
	}
	if !cut() || err != nil {
		conn.Close()
		return nil, cmp.Or(err, context.Cause(ctx))
	}
	if resp.StatusCode != http.StatusSwitchingProtocols || resp.Header.Get("Upgrade") != upgrade {
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(10 * time.Second)) // for the rest of it
		return nil, refusal(resp)
	}
	return buffered{conn, r}, nil
}

func askOver(ctx context.Context, conn net.Conn, r *bufio.Reader, path string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, "POST", "https://home"+path, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", upgrade)
	if err := req.Write(conn); err != nil {
		return nil, fmt.Errorf("the home device broke off: %w", err)
	}
	resp, err := http.ReadResponse(r, req)
	if err != nil {
		return nil, fmt.Errorf("the home device broke off: %w", err)
	}
	return resp, nil
}

// GiveKey hands key over to another device that syncs at this home device, once
// the person entered there the icons that the status shows. The home device
// passes on what the two say, and cannot read it.
func (c *Client) GiveKey(ctx context.Context, waits *snakeypair.Waits, key string) (snakeypair.Status, error) {
	// Before any icons are there to see.
	first, err := c.over(ctx, givePath)
	if err != nil {
		return snakeypair.Status{}, err
	}
	ln := &takers{c: c, waiting: first}
	ln.ctx, ln.stop = context.WithCancel(context.Background())
	o := snakeypair.WaitOptions{Listener: ln, Kind: pair.SyncKey, Self: "device"}
	st, err := waits.Start(o, func() error { return nil }, func(d pair.Device, _ string) (string, string, func(), error) {
		name := strings.TrimSpace(d.Name)
		if name == "" || !snakeypair.GoodName(name) {
			name = "device"
		}
		return name, key, func() {}, nil
	})
	if err != nil {
		ln.Close()
	}
	return st, err
}

// TakeKey joins the device that waits to hand over the key. The person enters
// its icons here, then Joining.AnswerControl has the key as Ticket. name is what
// this device is called there.
func (c *Client) TakeKey(ctx context.Context, name string) (*snakeypair.Joining, error) {
	return snakeypair.JoinSyncKey(ctx, snakeypair.JoinOptions{
		Name: name,
		Dial: func(ctx context.Context, _ string) (net.Conn, error) { return c.over(ctx, "/v1/sync/key/take") },
	})
}

// takers are the devices that the home device joins with this one, one after
// another.
type takers struct {
	c    *Client
	ctx  context.Context
	stop context.CancelFunc

	mu      sync.Mutex
	waiting net.Conn
}

// againAfter is how long it waits to connect again when the home device ended a
// connection before another device came.
const againAfter = time.Second

const givePath = "/v1/sync/key/give"

// refused is an error that trying again does not help: it ends the wait.
type refused struct{ error }

func (refused) Is(target error) bool { return target == net.ErrClosed }

func (t *takers) Accept() (net.Conn, error) {
	for {
		conn, err := t.next()
		if err != nil {
			return nil, err
		}
		// The other device speaks first.
		_, err = conn.(buffered).r.(*bufio.Reader).Peek(1)
		t.mu.Lock()
		t.waiting = nil
		t.mu.Unlock()
		if err == nil {
			return conn, nil
		}
		conn.Close()
		select {
		case <-time.After(againAfter):
		case <-t.ctx.Done():
		}
	}
}

// next is a connection that waits at the home device.
func (t *takers) next() (net.Conn, error) {
	t.mu.Lock()
	conn := t.waiting // GiveKey's
	t.mu.Unlock()
	if conn != nil {
		return conn, nil
	}
	if t.ctx.Err() != nil {
		return nil, net.ErrClosed
	}
	conn, err := t.c.over(t.ctx, givePath)
	if errors.Is(err, ErrBusy) || errors.Is(err, ErrNotHere) {
		return nil, refused{err}
	}
	if err != nil {
		return nil, err
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.ctx.Err() != nil {
		conn.Close()
		return nil, net.ErrClosed
	}
	t.waiting = conn
	return conn, nil
}

func (t *takers) Close() error {
	t.stop()
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.waiting != nil {
		t.waiting.Close()
	}
	return nil
}

func (t *takers) Addr() net.Addr { return &net.TCPAddr{} }
