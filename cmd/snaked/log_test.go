package main

import (
	"errors"
	"io"
	"strings"
	"testing"
)

// A file that cannot be opened for a moment costs only the lines of that moment.
func TestLogOpensAgain(t *testing.T) {
	var first, next strings.Builder
	tries := 0
	l := &cappedLog{w: &first, size: logLimit, limit: logLimit, anew: func() (io.Writer, error) {
		if tries++; tries < 3 {
			return nil, errors.New("in use")
		}
		return &next, nil
	}}
	for _, s := range []string{"a", "b", "c", "d"} {
		if _, err := l.Write([]byte(s)); err != nil {
			t.Fatal(err)
		}
	}
	if first.String() != "" || next.String() != "cd" || tries != 3 {
		t.Errorf("%q, %q after %d tries", first.String(), next.String(), tries)
	}
}
