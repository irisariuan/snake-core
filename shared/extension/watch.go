package extension

import (
	"fmt"
	"maps"
	"net"
	"slices"
	"strconv"
	"strings"

	"github.com/irisariuan/snake-hiss/match"
)

// An extension that only watches (Source.Watch) is asked about all that it
// would be asked about, but what it answers changes nothing: connections and
// pages go on as if its rules were not there, also when it fails. It keeps its
// own values, as it would work differently without, and nothing of it gets to
// anyone else. What it would have done is in its log.

// Watches says whether an extension only watches.
func (h *Host) Watches(name string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	k := h.have[match.ExtensionKey(name)]
	return k != nil && k.watching()
}

func (k *known) watching() bool { return k.id != 0 && k.Watch }

// would notes what an extension that watches would have done.
func (h *Host) would(name, what string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if k := h.have[match.ExtensionKey(name)]; k != nil {
		k.would(h, what)
	}
}

func (k *known) would(h *Host, what string) {
	k.write(Line{Time: h.now(), Text: short("would " + what), Would: true})
}

// Missed notes that an extension that watches was not asked about a message, as
// there was no room to show it. It is written once in a minute.
func (h *Host) Missed(name string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if k := h.have[match.ExtensionKey(name)]; k != nil {
		h.minute(k)
		k.lose(h.now(), "too many messages at once: it was not asked about some")
	}
}

// onlyHere says whether nobody but the extension reads an area.
func onlyHere(area string) bool { return strings.HasPrefix(area, "own/") }

// site says what a connection is, in the log.
func (c Connection) site() string {
	site := c.Address
	if len(c.Names) > 0 {
		site = c.Names[0]
	}
	if c.Lookup {
		site = "the lookup of " + site
	} else {
		site = net.JoinHostPort(site, strconv.Itoa(c.Port))
	}
	if c.App != "" {
		site += " by " + c.App
	}
	return site
}

// wouldDecide is what a verdict would have done to c, "" for nothing.
func wouldDecide(c Connection, v Verdict) string {
	site := c.site()
	switch {
	case v.Block:
		return "block " + site
	case v.Yes:
		return "take " + site
	case v.Word != "":
		return fmt.Sprintf("say %q to %s", v.Word, site)
	}
	return ""
}

// wouldTouch is what a change would have done to m, "" for nothing.
func wouldTouch(m SocketMessage, c SocketChange) string {
	what := " a WebSocket message from " + m.URL
	if m.Sent {
		what = " a WebSocket message to " + m.URL
	}
	switch {
	case c.Block:
		return "block" + what
	case c.Text != nil:
		return "change" + what
	}
	return ""
}

// wouldChange is what a change would have done to m, "" for nothing.
func wouldChange(function string, m Message, c Change) string {
	what := "the request "
	if function == OnAnswer {
		what = "the answer to "
	}
	what += m.Method + " " + m.URL
	after := c.Message
	switch {
	case c.Block:
		return "block " + what
	case c.Reply:
		return fmt.Sprintf("answer %s itself, with status %d", what, after.Status)
	}
	var parts []string // as the script calls them: they are not translated
	if after.URL != m.URL {
		parts = append(parts, "url "+after.URL)
	}
	if after.Method != m.Method {
		parts = append(parts, "method "+after.Method)
	}
	if after.Status != m.Status {
		parts = append(parts, "status "+strconv.Itoa(after.Status))
	}
	names := map[string]bool{}
	for name, v := range after.Headers {
		names[name] = !slices.Equal(v, m.Headers[name])
	}
	for name := range m.Headers {
		if _, ok := after.Headers[name]; !ok {
			names[name] = true
		}
	}
	for _, name := range slices.Sorted(maps.Keys(names)) {
		if names[name] {
			parts = append(parts, "headers."+name)
		}
	}
	if after.Body != nil {
		parts = append(parts, "body")
	}
	if len(parts) == 0 {
		return ""
	}
	// The parts first: an address can be longer than a line.
	return "change " + strings.Join(parts, ", ") + " of " + what
}
