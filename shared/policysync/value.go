package policysync

import (
	"bytes"
	"encoding/json"
	"io"
	"maps"
	"math"
	"slices"
	"strings"
	"unicode"

	"github.com/irisariuan/snake-core/shared/config"
	"golang.org/x/text/unicode/norm"
)

// Fields are the JSON fields of a policy, a folder or another thing in the
// document. The sync works on them by name, so what a newer app adds to one
// survives a device that does not know it.
//
// A value is a string, bool, int64, float64, []any or Fields. A field that is
// null is not there; in a list it is nil.
// Values are shared between documents: put a new one in, never change one.
type Fields map[string]any

// readFields reads a JSON object.
func readFields(data []byte) (Fields, error) {
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	var m map[string]any
	if err := d.Decode(&m); err != nil {
		return nil, err
	}
	if _, err := d.Token(); err != io.EOF {
		return nil, ErrUnreadable
	}
	if !fits(m) {
		return nil, ErrUnreadable
	}
	return fieldsOf(m), nil
}

// fits says whether every number in it can be written again.
func fits(v any) bool {
	switch v := v.(type) {
	case json.Number:
		_, err := v.Float64()
		return err == nil
	case map[string]any:
		for _, x := range v {
			if !fits(x) {
				return false
			}
		}
	case []any:
		return !slices.ContainsFunc(v, func(x any) bool { return !fits(x) })
	}
	return true
}

func (f *Fields) UnmarshalJSON(data []byte) error {
	m, err := readFields(data)
	*f = m
	return err
}

func fieldsOf(m map[string]any) Fields {
	f := make(Fields, len(m))
	for k, v := range m {
		if v = valueOf(v); v != nil {
			f[k] = v
		}
	}
	return f
}

func valueOf(v any) any {
	switch v := v.(type) {
	case json.Number:
		if n, err := v.Int64(); err == nil {
			return n
		}
		n, _ := v.Float64()
		if n == math.Trunc(n) && math.Abs(n) < 1<<63 {
			return int64(n)
		}
		return n
	case map[string]any:
		return fieldsOf(v)
	case []any:
		out := make([]any, 0, len(v))
		for _, x := range v {
			out = append(out, valueOf(x))
		}
		return out
	}
	return v
}

// same compares two values; nil is one that is not there.
func same(a, b any) bool {
	switch a := a.(type) {
	case Fields:
		b, ok := b.(Fields)
		return ok && a.same(b)
	case []any:
		b, ok := b.([]any)
		return ok && slices.EqualFunc(a, b, same)
	}
	switch b.(type) {
	case Fields, []any:
		return false
	}
	return a == b
}

func (f Fields) same(o Fields) bool {
	return maps.EqualFunc(f, o, same)
}

func (f Fields) text(key string) string {
	s, _ := f[key].(string)
	return s
}

// has says whether the text is there, also an empty one.
func (f Fields) has(key string) bool {
	_, ok := f[key].(string)
	return ok
}

func (f Fields) fields(key string) Fields {
	o, _ := f[key].(Fields)
	return o
}

func (f Fields) texts(key string) []string { return texts(f[key]) }

func texts(v any) []string {
	list, _ := v.([]any)
	out := make([]string, 0, len(list))
	for _, x := range list {
		if s, ok := x.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

// list is nil for an empty one: what is empty is not in the document.
func list(all []string) any {
	if len(all) == 0 {
		return nil
	}
	out := make([]any, len(all))
	for i, s := range all {
		out[i] = s
	}
	return out
}

// put sets a value; nil takes it out.
func (f Fields) put(key string, v any) {
	if o, ok := v.(Fields); ok && len(o) == 0 {
		v = nil
	}
	if v == nil {
		delete(f, key)
	} else {
		f[key] = v
	}
}

func (f Fields) without(keys ...string) Fields {
	out := make(Fields, len(f))
	maps.Copy(out, f)
	for _, k := range keys {
		delete(out, k)
	}
	return out
}

// hasEntries says whether there is something in a value.
func hasEntries(v any) bool {
	switch v := v.(type) {
	case nil:
		return false
	case string:
		return v != ""
	case []any:
		return len(v) > 0
	case Fields:
		for _, x := range v {
			if hasEntries(x) {
				return true
			}
		}
		return false
	}
	return true
}

// nameKey is what names are compared by where "Work" and "work" are one.
func nameKey(s string) string {
	return norm.NFC.String(strings.ToLower(strings.ReplaceAll(trim(s), "İ", "i\u0307")))
}

func trim(s string) string {
	return strings.TrimFunc(s, func(r rune) bool { return r == '\t' || unicode.Is(unicode.Zs, r) })
}

// spelled writes the names in it one way: Apple's apps take a name for the
// same that writes its é in two parts. Not those of extensions: rules name
// them, and the core goes by their bytes.
func (f Fields) spelled() {
	for _, k := range []string{"name", "folder", "parent"} {
		if s, ok := f[k].(string); ok {
			f[k] = norm.NFC.String(s)
		}
	}
	for _, k := range []string{"lists", "mitm_lists"} {
		if all := f.texts(k); slices.ContainsFunc(all, func(s string) bool { return !norm.NFC.IsNormalString(s) }) {
			for i := range all {
				all[i] = norm.NFC.String(all[i])
			}
			f[k] = list(all)
		}
	}
	// A policy's text can name its lists.
	rules := f.texts("domains")
	used, _ := config.UsedLists(rules)
	to := map[string]string{}
	for _, n := range used {
		if one := norm.NFC.String(n); one != n {
			to[n] = one
		}
	}
	if len(to) > 0 {
		f["domains"] = list(config.RenameInRules(rules, to))
	}
}

type set map[string]bool

func setOf(all ...[]string) set {
	s := set{}
	for _, list := range all {
		for _, x := range list {
			s[x] = true
		}
	}
	return s
}

// insert says whether it is new.
func (s set) insert(x string) bool {
	if s[x] {
		return false
	}
	s[x] = true
	return true
}

func filter(all []string, keep func(string) bool) []string {
	out := make([]string, 0, len(all))
	for _, x := range all {
		if keep(x) {
			out = append(out, x)
		}
	}
	return out
}

func sorted[V any](m map[string]V) []string { return slices.Sorted(maps.Keys(m)) }
