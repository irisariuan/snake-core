package engine

import (
	"context"
	"net"
	"strings"
	"testing"
	"time"
)

// rawQuery is a DNS query for name (A).
func rawQuery(id byte, name string) []byte {
	q := []byte{7, id, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0}
	for _, l := range strings.Split(name, ".") {
		q = append(append(q, byte(len(l))), l...)
	}
	return append(q, 0, 0, 1, 0, 1)
}

// A lookup whose first datagram is lost is asked again, and only an answer to
// its own question counts.
func TestExchangeAsksAgain(t *testing.T) {
	q := rawQuery(1, "a.example")
	reply := func(q []byte, last byte) []byte {
		a := append([]byte(nil), q...)
		a[2] |= 0x80
		return append(a, last)
	}
	a, b := net.Pipe()
	defer b.Close()
	asked := make(chan int, 1)
	go func() {
		buf := make([]byte, 512)
		for n := 1; ; n++ {
			if _, err := b.Read(buf); err != nil {
				return
			}
			if n == 1 {
				continue // lost
			}
			b.Write(q)                                 // its own question
			b.Write(reply(rawQuery(1, "b.example"), 1))   // the id of this one by chance
			b.Write(reply(rawQuery(2, "a.example"), 2))   // another id
			b.Write(reply(rawQuery(1, "A.example"), 'x')) // some resolvers change the case
			asked <- n
			return
		}
	}()
	began := time.Now()
	got := New(nil).exchange(context.Background(), "udp", q, func(context.Context) (net.Conn, error) { return a, nil })
	if len(got) != len(q)+1 || got[len(got)-1] != 'x' {
		t.Fatalf("answer %q", got)
	}
	if n, d := <-asked, time.Since(began); n != 2 || d > 2*time.Second {
		t.Errorf("asked %d times, %v", n, d)
	}
	refused := []byte{7, 1, 0x81, 1, 0, 0, 0, 0, 0, 0, 0, 0} // FORMERR without the question
	if !answers(q, refused) || answers(q, refused[:11]) || answers(q[:14], reply(q, 0)) {
		t.Error("short messages")
	}
}
