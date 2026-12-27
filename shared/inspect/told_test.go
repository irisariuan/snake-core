package inspect

import (
	"testing"
	"time"
)

func TestTold(t *testing.T) {
	var h Hub
	h.Told(Event{ID: 9, Host: "a.example", Path: "/off", Browser: &Browser{}})
	if n := len(h.ring); n != 0 {
		t.Errorf("%d events while contents are not kept", n)
	}
	h.SetContent(true)
	h.asked.Store(0)
	at := time.Now()
	h.publish(Event{ID: 1, Host: "a.example", Path: "/x", Time: at}, false, 0, 0)
	h.Told(Event{ID: 1, Host: "a.example", Path: "/x", Time: at.Add(time.Second), Browser: &Browser{}})
	h.Told(Event{ID: 2, Host: "a.example", Path: "/y", Time: at, Browser: &Browser{}})
	h.Told(Event{ID: 3, Host: "a.example", Path: "/y", Time: at, Browser: &Browser{}})
	if h.Watching() {
		t.Error("telling is not watching")
	}
	if n := len(h.After(0).Events); n != 3 {
		t.Errorf("%d events, want the proxy's and two told", n)
	}
}
