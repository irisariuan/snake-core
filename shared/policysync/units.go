package policysync

import (
	"maps"
	"regexp"
	"slices"
	"strings"

	"github.com/irisariuan/snake-core/shared/config"
)

// units are the parts of a policy (or an exit, folder, list, profile) that
// change on their own: two devices can change different ones of the same
// policy, and both changes stay. Fields that mean something only together
// are one part.
type units map[string]any

var (
	way       = []string{"action", "via", "via_fallback"}
	wayOfExit = []string{"kind", "router", "router_policy", "router_tunnel", "fallback"}
	leakParts = map[string]string{
		"dns_server": "dns", "dns_protocol": "dns", "dns_tls_name": "dns", "dns_doh_path": "dns",
		"block_dot": "dot", "own_dot": "dot", "block_doh": "doh", "own_doh": "doh",
	}
	// takes are the parts that say which traffic a policy takes.
	takes = []string{"all_traffic", "apps", "exclude_apps", "domains", "asns", "cidrs", "lists"}
	// opens are those that say what it opens of that.
	opens = []string{"mitm", "mitm_lists", "mitm_auto", "content"}
	tag   = regexp.MustCompile(`(?i)tag=`)
)

// nested are the fields whose entries are each a part.
var nested = []string{"at_routers", "exits"}

func unitsOf(f Fields) units {
	u := units{}
	add := func(part, field string, v any) {
		o, _ := u[part].(Fields)
		if o == nil {
			o = Fields{}
			u[part] = o
		}
		o[field] = v
	}
	// A policy from before exits has a router_policy of its own.
	_, isExit := f["kind"]
	if _, ok := f["router"]; ok {
		isExit = true
	}
	for k, v := range f {
		switch {
		case k == "leak":
			for field, v := range f.fields(k) {
				part := leakParts[field]
				if part == "" {
					part = field
				}
				add("leak/"+part, field, v)
			}
		case slices.Contains(nested, k):
			for key, v := range f.fields(k) {
				u[k+"/"+key] = v
			}
		case slices.Contains(way, k), isExit && slices.Contains(wayOfExit, k):
			add("way", k, v)
		default:
			u[plain(k)] = v
		}
	}
	return u
}

// plain is the part of a field that is on its own. One that is called like a
// group of others is told from that by a mark.
func plain(field string) string {
	group, _, in := strings.Cut(field, "/")
	if field == "way" || in && (group == "leak" || slices.Contains(nested, group)) || strings.HasPrefix(field, "=") {
		return "=" + field
	}
	return field
}

func (u units) fields() Fields {
	out := Fields{}
	inside := func(key string) Fields {
		o := out.fields(key)
		if o == nil {
			o = Fields{}
			out[key] = o
		}
		return o
	}
	for _, k := range sorted(u) {
		v := u[k]
		o, _ := v.(Fields)
		group, rest, in := strings.Cut(k, "/")
		switch {
		case k == "way":
			maps.Copy(out, o)
		case group == "leak" && in:
			maps.Copy(inside("leak"), o)
		case slices.Contains(nested, group) && in:
			inside(group)[rest] = v
		default:
			out[strings.TrimPrefix(k, "=")] = v
		}
	}
	return out
}

func (u units) put(part string, v any) {
	if v == nil {
		delete(u, part)
	} else {
		u[part] = v
	}
}

// isPlace says whether the part tells where the traffic goes.
func isPlace(part string) bool {
	return part == "way" || part == "other_routers" || part == "exit" || strings.HasPrefix(part, "at_routers/") || strings.HasPrefix(part, "exits/")
}

// goesDirect says whether the traffic goes out as it is somewhere; exits are
// those that do so.
func (u units) goesDirect(exits set) bool {
	for k, v := range u {
		if !isPlace(k) {
			continue
		}
		switch v := v.(type) {
		case string:
			if exits[v] {
				return true
			}
		case Fields:
			if a := v.text("action"); a == "direct" || a == "router_decides" {
				return true
			}
		}
	}
	return false
}

// inHiss: the rules are in version 2.
// A policy without rules of its own can have only its MITM tab in version 2.
func (u units) inHiss() bool {
	return config.IsHiss(texts(u["domains"])) || config.IsHiss(texts(u["mitm"]))
}

// form is how the rules say what a policy takes: in version 1, in version 2, or from
// version 2.2 on with its rule lists and apps in the text.
func (u units) form() int {
	switch {
	case config.IsNewer22(strings.Join(texts(u["domains"]), "\n")):
		return 3
	case u.inHiss():
		return 2
	}
	return 1
}

// usesTags: a site line for a tag of the policy's apps means nothing without
// them.
func (u units) usesTags() bool { return slices.ContainsFunc(texts(u["domains"]), tag.MatchString) }
