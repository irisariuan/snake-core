package mobile

import (
	"bytes"
	"testing"
)

func TestAppendBatch(t *testing.T) {
	big := bytes.Repeat([]byte{7}, 300)
	bufs := [][]byte{append([]byte{0, 0}, 1, 2), append([]byte{0, 0}, big...)}
	got := appendBatch(nil, bufs, 2)
	want := append([]byte{0, 2, 1, 2, 1, 44}, big...)
	if !bytes.Equal(got, want) {
		t.Fatalf("appendBatch = %v, want %v", got, want)
	}
}
