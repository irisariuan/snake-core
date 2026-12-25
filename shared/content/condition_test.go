package content

import (
	"net/http"
	"testing"
)

func TestConditions(t *testing.T) {
	is := func(s string) *string { return &s }
	for _, c := range []struct {
		query string
		c     Condition
		want  bool
	}{
		{"id=1", Condition{"id", is("1")}, true},
		{"id=10", Condition{"id", is("1")}, false},
		{"xid=1", Condition{"id", is("1")}, false},
		{"id=2&&id=1", Condition{"id", is("1")}, true},
		{"id", Condition{"id", nil}, true},
		{"id", Condition{"id", is("")}, true},
		{"ID=1", Condition{"id", nil}, false},
		{"", Condition{"id", nil}, false},
		{"q=a+b%26", Condition{"q", is("a b&")}, true},
		{"%69d=1", Condition{"id", is("1")}, true},
		{"q=100%;x", Condition{"q", is("100%;x")}, true},
		{"q=abcab", Condition{"q", is("a*ab")}, true},
		{"q=ab", Condition{"q", is("ab*b")}, false},
		{"q=xaybz", Condition{"q", is("*a*b*")}, true},
		{"q=xbya", Condition{"q", is("*a*b*")}, false},
	} {
		if got := c.c.inQuery(ParseQuery(c.query)); got != c.want {
			t.Errorf("%s %+v: %v", c.query, c.c, got)
		}
	}
	r := &Rule{Asked: []Condition{{"X-A", is("1")}, {"X-B", nil}}, Answered: []Condition{{"Content-Type", is("text/html*")}}}
	q := Request{Host: "a.test", Path: "/", Header: http.Header{"X-A": {"2", " 1"}, "X-B": {""}}, Status: 200, Answer: http.Header{"Content-Type": {"text/html; charset=utf-8"}}}
	if !r.covers(q) {
		t.Error("it has all of them")
	}
	q.Answer = nil
	if r.covers(q) {
		t.Error("the answer has not")
	}
	if q.Status = AnyStatus; !r.covers(q) {
		t.Error("the answer is not known yet")
	}
	if delete(q.Header, "X-B"); r.covers(q) {
		t.Error("the request has not")
	}
}
