package platform

import (
	"bytes"
	"os"
	"testing"
	"time"
)

func TestChanDevice(t *testing.T) {
	var got [][]byte
	d := NewChanDevice("test", 1500, 4, func(p []byte) { got = append(got, append([]byte(nil), p...)) })
	for i := byte(1); i <= 3; i++ {
		if !d.Inject([]byte{i, i, i}) {
			t.Fatalf("packet %d dropped", i)
		}
	}
	bufs := [][]byte{make([]byte, 100), make([]byte, 100), make([]byte, 100), make([]byte, 100)}
	sizes := make([]int, 4)
	n, err := d.Read(bufs, sizes, 16)
	if err != nil || n != 3 {
		t.Fatalf("Read = %d, %v; want 3 packets", n, err)
	}
	for i := 0; i < 3; i++ {
		want := bytes.Repeat([]byte{byte(i + 1)}, 3)
		if sizes[i] != 3 || !bytes.Equal(bufs[i][16:19], want) {
			t.Errorf("packet %d = %v (size %d), want %v", i, bufs[i][16:19], sizes[i], want)
		}
	}

	// A full queue drops instead of blocking the caller.
	for i := 0; i < 4; i++ {
		d.Inject([]byte{9})
	}
	if d.Inject([]byte{9}) {
		t.Error("a packet was taken with the queue full")
	}
	if d.Inject(make([]byte, 5000)) {
		t.Error("an oversized packet was taken")
	}

	if n, err := d.Write([][]byte{append(make([]byte, 16), 7, 8)}, 16); n != 1 || err != nil {
		t.Fatalf("Write = %d, %v", n, err)
	}
	if len(got) != 1 || !bytes.Equal(got[0], []byte{7, 8}) {
		t.Errorf("out got %v, want [[7 8]]", got)
	}

	// Close wakes a waiting reader.
	d2 := NewChanDevice("test", 1500, 4, func([]byte) {})
	res := make(chan error, 1)
	go func() { _, err := d2.Read(bufs, sizes, 0); res <- err }()
	time.Sleep(20 * time.Millisecond)
	d2.Close()
	select {
	case err := <-res:
		if err != os.ErrClosed {
			t.Errorf("Read after Close = %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("Read did not return after Close")
	}
	if d2.Inject([]byte{1}) {
		t.Error("a closed device took a packet")
	}
}

// A closed device drops a packet before taking a buffer for it.
func TestChanDeviceInjectAfterClose(t *testing.T) {
	d := NewChanDevice("t", 1500, 4, func([]byte) {})
	d.Close()
	allocs := testing.AllocsPerRun(100, func() {
		if d.Inject(make([]byte, 0, 1)[:1]) {
			t.Fatal("a closed device took a packet")
		}
	})
	if allocs > 0 {
		t.Fatalf("Inject on a closed device allocated %v times per call", allocs)
	}
}
