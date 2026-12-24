package extension

import (
	"context"
	"sync"
	"testing"
	"time"
)

func TestRoom(t *testing.T) {
	r := NewRoom(10)
	if r.Take(t.Context(), 8) != nil {
		t.Fatal("empty")
	}
	short, cancel := context.WithTimeout(t.Context(), 10*time.Millisecond)
	defer cancel()
	got := make(chan error, 1)
	go func() { // it waits behind a larger one that gives up
		time.Sleep(5 * time.Millisecond)
		got <- r.Take(t.Context(), 2)
	}()
	if r.Take(short, 5) == nil {
		t.Error("there was no room")
	}
	if err := <-got; err != nil {
		t.Error(err)
	}
	r.Give(10)
	var all sync.WaitGroup
	for i := range 200 {
		all.Go(func() {
			ctx, cancel := context.WithTimeout(t.Context(), time.Duration(i%7)*time.Millisecond)
			defer cancel()
			if n := i%10 + 1; r.Take(ctx, n) == nil {
				time.Sleep(time.Millisecond)
				r.Give(n)
			}
		})
	}
	all.Wait()
	if r.left != 10 || len(r.wait) != 0 {
		t.Errorf("%d left, %d wait", r.left, len(r.wait))
	}
}
