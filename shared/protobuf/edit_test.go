package protobuf

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"strings"
	"testing"
)

const most = 1 << 20

func TestText(t *testing.T) {
	for _, c := range []struct{ body, text string }{
		{"", ""},
		{"\x0a\x05snake", "1: \"snake\"\n"},
		{"\x08\x96\x01", "1: 150\n"},
		{"\x08\xff\xff\xff\xff\xff\xff\xff\xff\xff\x01", "1: -1\n"},
		{"\x1a\x04\x08\x01\x10\x02", "3: {\n  1: 1\n  2: 2\n}\n"},
		{"\x0a\x00", "1: \"\"\n"},
		{"\x0a\x02\x0a\xff", "1: hex 0a ff\n"},
		{"\x09\x00\x00\x00\x00\x00\x00\xf8\x3f", "1: double 1.5\n"},
		{"\x0d\x00\x00\xc0\x3f\x15\x07\x00\x00\x00", "1: float 1.5\n2: fixed32 7\n"},
		{"\x0b\x10\x05\x0c", "1: group {\n  2: 5\n}\n"},
		{"\x0a\x0aa\"\\\n\t\xe2\x80\xae..", "1: \"a\\\"\\\\\\n\\t\\u{202e}..\"\n"},
		// Its length is written longer than it has to be.
		{"\x12\x04\x0a\x81\x00\x41", "2: hex 0a 81 00 41\n"},
	} {
		got, ok := Message.Text([]byte(c.body), "", most)
		if !ok || got != c.text {
			t.Errorf("%q: %q %v", c.body, got, ok)
		}
		if b, err := Message.Bytes(got); err != nil || string(b) != c.body {
			t.Errorf("%q: back %q %v", c.body, b, err)
		}
	}
	long := append([]byte{0x0a, 0xac, 0x02}, bytes.Repeat([]byte{0}, 300)...)
	if s, ok := Message.Text(long, "", most); !ok || !strings.HasPrefix(s, "1: base64 AAAA") {
		t.Errorf("%q", s)
	} else if b, err := Message.Bytes(s); err != nil || !bytes.Equal(b, long) {
		t.Error(err)
	}
	for _, bad := range []string{"\x0a\x05sn", "\x08\x81\x00", "plain text"} {
		if s, ok := Message.Text([]byte(bad), "", most); ok {
			t.Errorf("%q: %q", bad, s)
		}
	}
	if _, ok := Message.Text([]byte("\x0a\x05snake"), "", 5); ok {
		t.Error("too long")
	}
}

func TestFrames(t *testing.T) {
	var z bytes.Buffer
	w := gzip.NewWriter(&z)
	_, _ = w.Write([]byte("\x08\x05"))
	_ = w.Close()
	zipped := "\x01\x00\x00\x00" + string(rune(z.Len())) + z.String()
	one, plain, none := "\x00\x00\x00\x00\x07\x0a\x05snake", "\x00\x00\x00\x00\x02\x08\x05", "\x00\x00\x00\x00\x00"
	for _, c := range []struct {
		f                Format
		body, text, back string
	}{
		{GRPC, one, "1: \"snake\"\n", one},
		{GRPC, none, "", none},
		{GRPC, zipped, "1: 5\n", plain},
		{GRPC, one + zipped, "1: \"snake\"\n--- message\n1: 5\n", one + plain},
		{GRPC, none + none + one, "--- message\n--- message\n--- message\n1: \"snake\"\n", none + none + one},
		{GRPC, one + "\x80\x00\x00\x00\x10grpc-status: 0\r\n", "1: \"snake\"\n--- trailers\ngrpc-status: 0", one + "\x80\x00\x00\x00\x10grpc-status: 0\r\n"},
		{GRPC, "\x80\x00\x00\x00\x10grpc-status: 0\r\n", "--- trailers\ngrpc-status: 0", "\x80\x00\x00\x00\x10grpc-status: 0\r\n"},
		{Connect, one + "\x02\x00\x00\x00\x02{}", "1: \"snake\"\n--- end\n{}", one + "\x02\x00\x00\x00\x02{}"},
		{GRPCWebText, base64.StdEncoding.EncodeToString([]byte(one)), "1: \"snake\"\n", base64.StdEncoding.EncodeToString([]byte(one))},
	} {
		got, ok := c.f.Text([]byte(c.body), "gzip", most)
		if !ok || got != c.text {
			t.Errorf("%q: %q %v", c.body, got, ok)
		}
		for _, s := range []string{got, strings.ReplaceAll(got, "\n", "\r\n"), strings.ReplaceAll(got, "\n", "\r")} {
			if b, err := c.f.Bytes(s); err != nil || string(b) != c.back {
				t.Errorf("%q: back %q %v", s, b, err)
			}
		}
	}
	if _, ok := GRPC.Text([]byte(zipped), "br", most); ok {
		t.Error("an encoding nobody knows")
	}
}

func TestWritten(t *testing.T) {
	for text, want := range map[string]string{
		"1:5 2: true // a yes\n// no\n3: {}":        "\x08\x05\x10\x01\x1a\x00",
		"1: “snake”":                                "\x0a\x05snake",
		`1: "a “b” // c"`:                           "\x0a\x0ea “b” // c",
		"1: hex\n2: hex 0aff // two\n3: {1: hex 0}": "",
		"1: { 2: hex 0a }":                          "\x0a\x03\x12\x01\x0a",
		"1: fixed64 -1":                             "\x09\xff\xff\xff\xff\xff\xff\xff\xff",
	} {
		got, err := Message.Bytes(text)
		if want == "" {
			if err == nil || !strings.HasPrefix(err.Error(), "line 3 ") {
				t.Errorf("%q: %v", text, err)
			}
			continue
		}
		if err != nil || string(got) != want {
			t.Errorf("%q: %q %v", text, got, err)
		}
	}
	for text, line := range map[string]string{
		"1: 5\nx": "2", "0: 1": "1", "1 5": "1", "1: \"a\n\"": "1", "\n1: {\n2: 5\n": "2", "1: }": "1", "1: 99999999999999999999": "1",
		"1: fixed32 4294967296": "1", "1: \"\\q\"": "1", "1: \"\\u{d800}\"": "1", "1: \"\\u": "1", "1: 5\r\n\r\n1: x": "3", "--- message\n1: 5": "1",
	} {
		if b, err := Message.Bytes(text); err == nil || !strings.HasPrefix(err.Error(), "line "+line+" ") {
			t.Errorf("%q: %q %v", text, b, err)
		}
	}
	if _, err := GRPC.Bytes("1: 5\n--- message\n2: 5\n3: x"); err == nil || !strings.HasPrefix(err.Error(), "line 4 ") {
		t.Error(err)
	}
	if _, err := GRPC.Bytes("1: 5\n--- end\n{}"); err == nil || !strings.HasPrefix(err.Error(), "line 2 ") {
		t.Error(err)
	}
	if _, err := Message.Bytes(strings.Repeat("1: {", 1000)); err == nil {
		t.Error("too deep")
	}
}

// What is written as a text makes the same bytes again.
func FuzzText(f *testing.F) {
	for _, s := range []string{"\x0a\x05snake", "\x0b\x10\x05\x0c", "\x1a\x04\x08\x01\x10\x02", "\x0a\x02\x0a\xff"} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		s, ok := Message.Text(b, "", most)
		if !ok {
			if exact(b) {
				t.Fatalf("%q is not written", b)
			}
			return
		}
		if again, err := Message.Bytes(s); err != nil || !bytes.Equal(again, b) {
			t.Fatalf("%q: %q %q %v", b, s, again, err)
		}
		_, _ = GRPC.Bytes(string(b))
	})
}

func TestFormatOfJSON(t *testing.T) {
	if f := FormatOf("application/json+protobuf; charset=UTF-8"); f != None {
		t.Error(f)
	}
	if f := FormatOf("application/vnd.a+protobuf"); f != Message {
		t.Error(f)
	}
}
