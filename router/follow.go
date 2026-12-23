package router

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/irisariuan/snake-core/shared/follow"
)

// ErrTooOld: the router's snake does not know the call.
var ErrTooOld = errors.New("this router's snake is too old for other devices to follow its policies: update it")

// Follow sends a request of package follow and returns the reply, which the
// caller checks (the function that follow.Ask gives).
func (c *Client) Follow(ctx context.Context, q follow.Request) (follow.Reply, error) {
	var rep follow.Reply
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second) // the policies can be long, and a change is applied first
	defer cancel()
	b, err := json.Marshal(q)
	if err != nil {
		return rep, err
	}
	req, err := http.NewRequestWithContext(ctx, "POST", "http://"+c.addr.String()+follow.Path, bytes.NewReader(b))
	if err != nil {
		return rep, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Snake-Client", "1")
	resp, err := (&http.Client{Transport: c.once.Transport}).Do(req)
	if err != nil {
		return rep, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, follow.MaxBody+1))
	if err != nil {
		return rep, err
	}
	switch {
	case resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusUnauthorized:
		// An older router asks for its token on paths it does not know.
		return rep, ErrTooOld
	case resp.StatusCode != http.StatusOK:
		var e struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(body, &e) != nil || e.Error == "" || len(e.Error) > 300 {
			e.Error = resp.Status
		}
		return rep, fmt.Errorf("the router refused (%d): %s", resp.StatusCode, e.Error)
	case len(body) > follow.MaxBody:
		return rep, errors.New("the router's answer is too long")
	}
	return rep, json.Unmarshal(body, &rep)
}
