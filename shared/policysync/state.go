package policysync

import (
	"bytes"
	"encoding/json"
	"errors"
	"maps"
	"reflect"
	"slices"
	"strings"
	"sync"

	"github.com/irisariuan/snake-core/shared/config"
	"github.com/irisariuan/snake-core/shared/match"
)

var (
	// ErrNoExits: the settings here are from before exits. Validate makes them
	// (config.Config.UseExits).
	ErrNoExits = errors.New("the settings of this device have no exits yet")
	// ErrExtensionsTooLarge: those of all devices together are more than the
	// core takes.
	ErrExtensionsTooLarge = errors.New("the extensions of all devices together are too many or too large")
)

// State is what a device keeps between two rounds of the sync. It stays on the
// device.
type State struct {
	// Base is what the devices shared after the last round; nil: there was
	// none yet.
	Base *Doc `json:"base,omitempty"`
	// Local is Base as it looked in this device's settings: what differs from
	// it now was changed here. Its tunnels go by this device's ids, and it has
	// the keys of all saved routers.
	Local *Doc `json:"local,omitempty"`
	// Links are this device's tunnels (their ids) by those of the document.
	Links map[string]string `json:"links,omitempty"`
	// Picked are links that say no more than that the person chose a tunnel of
	// this device in place of one it lacked.
	Picked map[string]string `json:"picked,omitempty"`
	// Vault is nil while this device does not share its tunnels.
	Vault *VaultState `json:"vault,omitempty"`
	// Saved are this device's tunnels (their ids) that the person saves for all
	// devices, and those that came from there.
	Saved []string `json:"saved,omitempty"`
	// Device is what the document calls this device.
	Device string `json:"device,omitempty"`
	// Counted is the highest number that this device gave a change (History).
	Counted int64 `json:"counted,omitempty"`
	// Own are the tunnels that an exit (its uid) used for this device alone.
	Own map[string][]string `json:"own,omitempty"`
	// Here is what was kept on this device.
	Here []Item `json:"here,omitempty"`
	// Lent are routers (keys) of profiles (uids) on all devices that a profile
	// kept here has in their place.
	Lent map[string][]string `json:"lent,omitempty"`
	// Held are policies on all devices whose changes here wait.
	Held map[string]Held `json:"held,omitempty"`
}

// Held is a policy that waits here, as it was in the document and here when
// that began.
type Held struct {
	Doc   Fields `json:"doc"`
	Local Fields `json:"local"`
	// Stars: its MITM rules are written as since format 10 (stars.go).
	Stars bool `json:"stars,omitempty"`
}

// release has policies that wait no more go on from where that began, so that
// what the others changed meanwhile meets what was changed here.
func (s *State) release(held set, c *config.Config, kept items) {
	if s.Base == nil || s.Local == nil {
		return
	}
	base, local := s.Base.clone(), s.Local.clone()
	for u, was := range s.Held {
		if held[u] || kept[item(policies, u)] || !slices.ContainsFunc(c.Policies, func(p config.Policy) bool { return p.UID == u }) {
			continue
		}
		i, k := find(base.Policies, "uid", u), find(local.Policies, "uid", u)
		if i >= 0 && k >= 0 {
			base.Policies[i], local.Policies[k] = was.Doc, was.Local
		}
	}
	s.Base, s.Local = base, local
}

// holding are those that wait now.
func (s *State) holding(held set) map[string]Held {
	if len(held) == 0 {
		return nil
	}
	doc, here := byKey(s.Base.clone().Policies, "uid"), byKey(s.Local.clone().Policies, "uid")
	out := map[string]Held{}
	for u := range held {
		if h, ok := s.Held[u]; ok {
			out[u] = h
		} else if doc[u] != nil && here[u] != nil {
			out[u] = Held{doc[u], here[u], true}
		}
	}
	return out
}

// Item is something of the settings that can be kept on this device, named as
// all devices name it.
type Item struct {
	Kind string `json:"kind"` // policy, profile, folder, list, mitm_list, extension or exit
	// Name is the uid of a policy, profile or exit, else the name. That of an
	// extension is its match.ExtensionKey.
	Name string `json:"name"`
}

type items map[Item]bool

var kindNames = [kinds]string{"policy", "profile", "folder", "list", "mitm_list", "extension", "exit"}

func item(k kind, name string) Item { return Item{kindNames[k], name} }

func (i Item) kind() kind { return kind(slices.Index(kindNames[:], i.Kind)) }

func itemsOf(all []Item) items {
	out := items{}
	for _, i := range all {
		if i.kind() >= 0 {
			out[i] = true
		}
	}
	return out
}

func (s items) list() []Item {
	return slices.SortedFunc(maps.Keys(s), func(a, b Item) int {
		return cmpItems(a, b)
	})
}

func cmpItems(a, b Item) int {
	if a.Kind != b.Kind {
		return bytes.Compare([]byte(a.Kind), []byte(b.Kind))
	}
	return bytes.Compare([]byte(a.Name), []byte(b.Name))
}

// at is the item of the document, or nil.
func (d *Doc) at(i Item) Fields {
	k := i.kind()
	if d == nil || k < 0 {
		return nil
	}
	for _, f := range *d.list(k) {
		n := f.text(k.key())
		if k == extensions {
			n = match.ExtensionKey(n)
		}
		if n == i.Name {
			return f
		}
	}
	return nil
}

// same says whether two documents say the same.
func (d *Doc) same(o *Doc) bool {
	if d == nil || o == nil {
		return d == o
	}
	for k := range kinds {
		if !slices.EqualFunc(*d.list(k), *o.list(k), Fields.same) {
			return false
		}
	}
	return d.Format == o.Format && d.ID == o.ID && d.Count == o.Count && d.Global.same(o.Global) && d.DNS.same(o.DNS) &&
		d.DefaultProfile == o.DefaultProfile && maps.Equal(d.Tunnels, o.Tunnels) && maps.Equal(d.Routers, o.Routers) && maps.Equal(d.Moved, o.Moved) && slices.Equal(d.Elsewhere, o.Elsewhere) && d.Vault.same(o.Vault)
}

func (s *Sealed) same(o *Sealed) bool {
	if s == nil || o == nil {
		return s == o
	}
	return s.Key == o.Key && bytes.Equal(s.Data, o.Data)
}

// nothing are words that mean nothing when they are off.
var nothing = []string{"all_traffic", "off", "own_dot", "own_doh", "mitm_auto"}

// fieldsFrom are the JSON fields of a value, without what is empty.
func fieldsFrom(v any) Fields {
	data, err := json.Marshal(v)
	if err != nil {
		return Fields{}
	}
	f, err := readFields(data)
	if err != nil {
		return Fields{}
	}
	return f.tidied()
}

func (f Fields) tidied() Fields {
	out := make(Fields, len(f))
	for k, v := range f {
		switch x := v.(type) {
		case bool:
			if !x && slices.Contains(nothing, k) {
				continue
			}
		case string:
			if x == "" {
				continue
			}
		case []any:
			if len(x) == 0 {
				continue
			}
			// A content rule with no sites is one that does not say any.
			all := slices.Clone(x)
			for i := range all {
				if o, ok := all[i].(Fields); ok {
					all[i] = o.tidied()
				}
			}
			v = all
		case Fields:
			v = x.tidied()
		}
		out.put(k, v)
	}
	return out
}

var (
	wordsLock sync.Mutex
	words     = map[reflect.Type]set{}
)

// wordsOf are the names of all JSON fields in t, at any depth.
func wordsOf(t reflect.Type) set {
	wordsLock.Lock()
	defer wordsLock.Unlock()
	if out := words[t]; out != nil {
		return out
	}
	out, seen := set{}, map[reflect.Type]bool{}
	var walk func(reflect.Type)
	walk = func(t reflect.Type) {
		switch t.Kind() {
		case reflect.Pointer, reflect.Slice, reflect.Array, reflect.Map:
			walk(t.Elem())
		case reflect.Struct:
			if seen[t] {
				return
			}
			seen[t] = true
			for i := range t.NumField() {
				f := t.Field(i)
				n, _, _ := strings.Cut(f.Tag.Get("json"), ",")
				if n == "" && f.IsExported() && !f.Anonymous {
					n = f.Name
				}
				if n != "" && n != "-" {
					out[n] = true
				}
				walk(f.Type)
			}
		}
	}
	walk(t)
	words[t] = out
	return out
}

// spelledAs: no field, at any depth, is one of the words but for its case. Go
// would read it as that word, also where the word itself was taken out because
// other devices have no say in it.
func (f Fields) spelledAs(words set) bool {
	var ok func(any) bool
	ok = func(v any) bool {
		switch v := v.(type) {
		case Fields:
			return v.spelledAs(words)
		case []any:
			return !slices.ContainsFunc(v, func(x any) bool { return !ok(x) })
		}
		return true
	}
	for k, v := range f {
		if !words[k] {
			for w := range words {
				if strings.EqualFold(k, w) {
					return false
				}
			}
		}
		if !ok(v) {
			return false
		}
	}
	return true
}

// into reads the fields as a thing of the settings. One left out could send
// traffic past a policy, so what cannot be read ends the round.
func into[T any](f Fields) (T, error) {
	var out T
	if !f.spelledAs(wordsOf(reflect.TypeFor[T]())) {
		return out, ErrUnreadable
	}
	data, err := json.Marshal(f)
	if err == nil {
		err = json.Unmarshal(data, &out)
	}
	if err != nil {
		return out, ErrUnreadable
	}
	return out, nil
}
