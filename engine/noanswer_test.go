package engine

import (
	"net"
	"testing"
	"time"
)

// A record is marked NoAnswer when the program sent something and
// nothing came back in time; an answer that does come takes it back;
// a connection with nothing asked is never marked.
func TestNoAnswer(t *testing.T) {
	old := NoAnswerAfter
	NoAnswerAfter = 50 * time.Millisecond
	defer func() { NoAnswerAfter = old }()

	e := &Engine{}
	noAnswer := func(seq uint64) bool {
		for _, r := range e.Records() {
			if r.seq == seq {
				return r.NoAnswer
			}
		}
		t.Fatalf("record %d not kept", seq)
		return false
	}
	pair := func() (seq uint64, app, far net.Conn, done chan struct{}) {
		seq = e.record(Record{Time: time.Now(), Via: "direct"})
		appIn, in := net.Pipe()
		out, farOut := net.Pipe()
		w := &answerWatch{e: e, seq: seq}
		done = make(chan struct{})
		go func() {
			relay(&watched{Conn: in, onRead: w.asked}, &watched{Conn: out, onRead: w.answered}, halfClosedIdle)
			w.stop()
			close(done)
		}()
		return seq, appIn, farOut, done
	}

	// Asked, silent far side, then a late answer.
	seq, app, far, done := pair()
	go far.Read(make([]byte, 16))
	app.Write([]byte("hello"))
	time.Sleep(20 * time.Millisecond)
	if noAnswer(seq) {
		t.Fatal("marked before the time")
	}
	time.Sleep(80 * time.Millisecond)
	if !noAnswer(seq) {
		t.Fatal("not marked after the time")
	}
	go app.Read(make([]byte, 16))
	far.Write([]byte("late"))
	time.Sleep(20 * time.Millisecond)
	if noAnswer(seq) {
		t.Fatal("still marked after the answer")
	}
	app.Close()
	far.Close()
	<-done

	// Answered in time.
	seq, app, far, done = pair()
	go func() { b := make([]byte, 16); far.Read(b); far.Write([]byte("ok")) }()
	app.Write([]byte("hello"))
	app.Read(make([]byte, 16))
	time.Sleep(100 * time.Millisecond)
	if noAnswer(seq) {
		t.Fatal("marked although answered")
	}
	app.Close()
	far.Close()
	<-done

	// Nothing asked: an idle connection is not a silent server.
	seq, app, far, done = pair()
	time.Sleep(100 * time.Millisecond)
	if noAnswer(seq) {
		t.Fatal("marked although nothing was asked")
	}
	// Asked, then given up before the time: says nothing.
	go far.Read(make([]byte, 16))
	app.Write([]byte("x"))
	app.Close()
	far.Close()
	<-done
	time.Sleep(100 * time.Millisecond)
	if noAnswer(seq) {
		t.Fatal("marked after the program gave up early")
	}
}
