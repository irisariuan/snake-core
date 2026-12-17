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

func TestAppendBatchSkipsOversized(t *testing.T) {
	got := appendBatch(nil, [][]byte{make([]byte, 0x10000), {4}}, 0)
	if want := []byte{0, 1, 4}; !bytes.Equal(got, want) {
		t.Fatalf("appendBatch = %v, want %v", got, want)
	}
}
