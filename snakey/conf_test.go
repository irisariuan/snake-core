package snakey

import (
	"strings"
	"testing"
)

func TestExplainMamba(t *testing.T) {
	got := explainMamba("Mamba (mamba): mamba: context deadline exceeded\nViper (quic): timeout")
	if !strings.HasPrefix(got, "Mamba (mamba): the server did not answer Mamba within 5 seconds.") || !strings.HasSuffix(got, "\nViper (quic): timeout") {
		t.Fatalf("%q", got)
	}
	if explainMamba("other") != "other" {
		t.Fatal("changed another problem")
	}
}
