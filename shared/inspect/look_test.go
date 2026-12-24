package inspect

import "testing"

// Once contents are not kept, only requests that a rule was for stay.
func TestLook(t *testing.T) {
	h := &Hub{}
	h.SetContent(true)
	h.publish(Event{ID: 1, Path: "/reset?token=a", RespBody: "x"}, false, h.gen, h.gen)
	h.publish(Event{ID: 2, Path: "/ads", RespBody: "y", Matches: []Match{{Rule: "ads"}}}, false, h.gen, h.gen)
	if l := h.Look(0); len(l.Events) != 2 || !h.Watching() {
		t.Fatalf("%+v", l)
	}
	h.SetContent(false)
	if l := h.Look(0); len(l.Events) != 1 || l.Events[0].ID != 2 || h.Watching() {
		t.Fatalf("%+v", l)
	}
	if _, there := h.Event(1); there || h.size != h.ring[0].size() {
		t.Fatal("the other one is still there")
	}
}
