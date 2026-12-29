package policysync

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"
)

// madeElsewhere is a document that another program sealed as SyncSeal.swift
// does: raw DEFLATE, then ChaCha20-Poly1305 with nonce, contents and tag in a
// row, bound to "document " and the key's id. The key is 0, 1, 2 .. 31.
const madeElsewhere = `{"format":9,"sealed":{"data":"AAECAwQFBgcICQoLxHfJCms2sQRI5umdOkjwK0L4AhBlWvAE6Spt5Yu7xJOEt0sV1hPw6kM4DerFgZkIcpIAHalvO9aKrisCZp3OccllOly54A924SmcE9u3znl96W86wFQf/lojf5/so/xn8grLsWWnaytYmoHArkoNAT/7aq+GOenC8DbbsOd/eSpSRXoQMbUmr4XwMpw=","key":"0b7a1f8e-5a43-4c7e-9d0e-3f2f6a1c9b55"}}`

func TestOpenDoc(t *testing.T) {
	var secret []byte
	for i := range byte(KeySize) {
		secret = append(secret, i)
	}
	k, err := KeyOf("0b7a1f8e-5a43-4c7e-9d0e-3f2f6a1c9b55", secret)
	if err != nil {
		t.Fatal(err)
	}
	d, id, err := Keys{NewKey(), k}.OpenDoc([]byte(madeElsewhere))
	if err != nil || id != k.ID || d.Count != 3 || len(d.Policies) != 1 || d.Policies[0].text("name") != "Work" {
		t.Fatal(d, id, err)
	}
	if _, _, err := (Keys{NewKey()}).OpenDoc([]byte(madeElsewhere)); !errors.Is(err, ErrNoKey) {
		t.Error("without the key:", err)
	}
	other := k
	other.secret = NewKey().secret
	if _, _, err := (Keys{other}).OpenDoc([]byte(madeElsewhere)); !errors.Is(err, ErrUnreadable) {
		t.Error("with another key of that name:", err)
	}
	plain, _ := d.Data()
	for _, c := range []struct {
		doc  string
		want error
	}{
		{string(plain), ErrInTheOpen},
		{strings.Replace(madeElsewhere, `"format":9`, `"format":10`, 1), ErrNewer},
		{`{"format":9,"sealed":{"key":"` + k.ID + `","data":"AAAA"}}`, ErrUnreadable},
		{`[]`, ErrUnreadable},
		{``, ErrUnreadable},
	} {
		if _, _, err := (Keys{k}).OpenDoc([]byte(c.doc)); !errors.Is(err, c.want) {
			t.Errorf("%.40s: %v, want %v", c.doc, err, c.want)
		}
	}
}

func TestSealDoc(t *testing.T) {
	a, b := NewKey(), NewKey()
	a.ID, b.ID = "a", "b"
	k := Keys{b, a}
	vault, err := k.Seal([]byte("tunnels"), "b")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name, key string
		vault     *Sealed
		keys      Keys
		want      string
		err       error
	}{
		{"the first by id", "", nil, k, "a", nil},
		{"that of before", "b", nil, k, "b", nil},
		{"that of the tunnels", "", &vault, k, "b", nil},
		{"tunnels of a key that is not here", "", &vault, Keys{a}, "a", nil},
		{"tunnels that were taken out", "", removed(), k, "a", nil},
		{"one that is not here", "c", nil, k, "", ErrNoKey},
		{"no key at all", "", nil, nil, "", ErrNoKey},
	} {
		d := &Doc{Format: Format, ID: "d", Count: 2, Policies: []Fields{{"uid": "p", "name": "A policy that is secret"}}, Vault: c.vault}
		out, err := c.keys.SealDoc(d, c.key)
		if !errors.Is(err, c.err) {
			t.Errorf("%s: %v", c.name, err)
		}
		if err != nil {
			continue
		}
		var parts map[string]json.RawMessage
		if json.Unmarshal(out, &parts); len(parts) != 2 || bytes.Contains(out, []byte("policy")) {
			t.Errorf("%s: %s", c.name, out)
		}
		back, id, err := c.keys.OpenDoc(out)
		if err != nil || id != c.want || !back.same(d) {
			t.Errorf("%s: %+v with %q: %v", c.name, back, id, err)
		}
	}
	if _, err := k.SealDoc(&Doc{Format: 8}, ""); !errors.Is(err, ErrUnreadable) {
		t.Error("another format:", err)
	}
	if _, err := k.SealDoc(&Doc{Format: Format, DefaultProfile: strings.Repeat("a", mostOpened)}, ""); !errors.Is(err, ErrTooLong) {
		t.Error("one that no device opens:", err)
	}
	// What is sealed as one thing does not open as another.
	doc, _ := k.SealDoc(&Doc{Format: Format}, "a")
	var o outside
	json.Unmarshal(doc, &o)
	if _, err := k.Open(*o.Sealed); !errors.Is(err, ErrUnreadable) {
		t.Error("a document opened as tunnels:", err)
	}
	if got, err := k.Open(vault); err != nil || string(got) != "tunnels" {
		t.Error(string(got), err)
	}
	again, _ := k.Seal([]byte("tunnels"), "b")
	if again.same(&vault) {
		t.Error("the same nonce twice")
	}
}

func TestKey(t *testing.T) {
	k := NewKey()
	if k.ID == NewKey().ID {
		t.Error("the same id twice")
	}
	data, err := json.Marshal(Keys{k})
	var back Keys
	if err != nil || json.Unmarshal(data, &back) != nil || len(back) != 1 || back[0].ID != k.ID || *back[0].secret != *k.secret {
		t.Fatal("saved and read:", back, err)
	}
	// Printed and logged in any way it does not show its secret.
	var log bytes.Buffer
	l := slog.New(slog.NewJSONHandler(&log, nil))
	l.Info("x", "key", k, "keys", Keys{k})
	in := struct{ keys Keys }{Keys{k}}
	for _, s := range []string{fmt.Sprintf("%v %+v %#v %s %x", k, k, k, Keys{k}, k), fmt.Sprintf("%v %+v", in, &in), log.String()} {
		for _, secret := range []string{fmt.Sprint(k.secret[:])[1:20], hex.EncodeToString(k.secret[:4]), base64.StdEncoding.EncodeToString(k.secret[:])[:8]} {
			if strings.Contains(s, secret) {
				t.Error("printed:", s)
			}
		}
	}
	for id, secret := range map[string][]byte{"": k.secret[:], "x": k.secret[1:], "a b": k.secret[:], strings.Repeat("a", 65): k.secret[:]} {
		if _, err := KeyOf(id, secret); err == nil {
			t.Errorf("%q is good", id)
		}
		if data, _ := json.Marshal(savedKey{id, secret}); json.Unmarshal(data, new(Key)) == nil {
			t.Errorf("read %q", id)
		}
	}
	if _, err := json.Marshal(Key{ID: "x"}); err == nil {
		t.Error("saved a key without its secret")
	}
}
